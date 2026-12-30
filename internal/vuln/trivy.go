package vuln

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// ExtractCache installe un bundle Trivy (tar, tar.gz ou zip) dans dest.
func ExtractCache(src, dest string) error {
	if err := os.RemoveAll(dest); err != nil {
		return err
	}
	if err := os.MkdirAll(dest, 0750); err != nil {
		return err
	}
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return fmt.Errorf("archive trop courte")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	switch {
	case magic[0] == 'P' && magic[1] == 'K':
		info, err := f.Stat()
		if err != nil {
			return err
		}
		return extractZip(f, info.Size(), dest)
	case magic[0] == 0x1f && magic[1] == 0x8b:
		zr, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer zr.Close()
		return extractTar(zr, dest)
	default:
		return extractTar(f, dest)
	}
}

func extractZip(r io.ReaderAt, size int64, dest string) error {
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return err
	}
	var written int64
	for i, f := range zr.File {
		if i > 100000 {
			return fmt.Errorf("archive trop volumineuse")
		}
		target, err := safeJoin(dest, f.Name)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0750); err != nil {
				return err
			}
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("lien symbolique refusé: %s", f.Name)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0750); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		n, err := writeFileLimited(target, rc, &written)
		rc.Close()
		if err != nil {
			return err
		}
		_ = n
	}
	return nil
}

func extractTar(r io.Reader, dest string) error {
	tr := tar.NewReader(r)
	var written int64
	n := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		n++
		if n > 100000 {
			return fmt.Errorf("archive trop volumineuse")
		}
		target, err := safeJoin(dest, hdr.Name)
		if err != nil {
			return err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0750); err != nil {
				return err
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := os.MkdirAll(filepath.Dir(target), 0750); err != nil {
				return err
			}
			if _, err := writeFileLimited(target, tr, &written); err != nil {
				return err
			}
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("lien refusé: %s", hdr.Name)
		}
	}
}

func writeFileLimited(target string, r io.Reader, total *int64) (int64, error) {
	const maxExtract = int64(4 << 30)
	remain := maxExtract - *total
	if remain <= 0 {
		return 0, fmt.Errorf("archive décompressée trop volumineuse")
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0640)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	// Un octet de plus que le plafond permet de détecter le dépassement sans lire au-delà si le fichier est plus court.
	n, err := io.Copy(out, io.LimitReader(r, remain+1))
	*total += n
	if *total > maxExtract {
		return n, fmt.Errorf("archive décompressée trop volumineuse")
	}
	return n, err
}

func safeJoin(dest, name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimPrefix(name, "/")
	clean := path.Clean(name)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("chemin interdit dans l'archive")
	}
	full := filepath.Join(dest, filepath.FromSlash(clean))
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return "", err
	}
	absFull, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	sep := string(os.PathSeparator)
	if absFull != absDest && !strings.HasPrefix(absFull, absDest+sep) {
		return "", fmt.Errorf("chemin interdit dans l'archive")
	}
	return absFull, nil
}

// TrivyFinding est une vulnérabilité rattachée à un fichier analysé.
type TrivyFinding struct {
	Target   string
	ID       string
	Pkg      string
	Version  string
	Severity string
	Title    string
}

// RunTrivy lance trivy en mode hors-ligne sur un répertoire et retourne un résumé.
func RunTrivy(ctx context.Context, binary, cacheDir, target string) (status, summary, detail string, err error) {
	status, summary, detail, _, err = RunTrivyFindings(ctx, binary, cacheDir, target)
	return status, summary, detail, err
}

// RunTrivyFindings fait la même analyse et conserve le fichier visé par chaque résultat.
func RunTrivyFindings(ctx context.Context, binary, cacheDir, target string) (status, summary, detail string, findings []TrivyFinding, err error) {
	if binary == "" {
		binary, err = exec.LookPath("trivy")
		if err != nil {
			return "", "", "", nil, fmt.Errorf("binaire trivy introuvable")
		}
	}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, binary, "fs", "--skip-db-update", "--cache-dir", cacheDir, "--format", "json", "--quiet", target)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil && stdout.Len() == 0 {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", "", "", nil, fmt.Errorf("trivy: %s", msg)
	}
	return summarizeTrivy(stdout.Bytes())
}

func summarizeTrivy(raw []byte) (status, summary, detail string, findings []TrivyFinding, err error) {
	var doc struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID  string `json:"VulnerabilityID"`
				PkgName          string `json:"PkgName"`
				InstalledVersion string `json:"InstalledVersion"`
				Severity         string `json:"Severity"`
				Title            string `json:"Title"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", "", "", nil, fmt.Errorf("sortie Trivy illisible: %w", err)
	}
	var lines []string
	for _, res := range doc.Results {
		for _, v := range res.Vulnerabilities {
			findings = append(findings, TrivyFinding{
				Target: res.Target, ID: v.VulnerabilityID, Pkg: v.PkgName,
				Version: v.InstalledVersion, Severity: v.Severity, Title: v.Title,
			})
			lines = append(lines, fmt.Sprintf("%s %s %s %s — %s", v.Severity, v.VulnerabilityID, v.PkgName, v.InstalledVersion, v.Title))
		}
	}
	if len(lines) == 0 {
		return "clean", "Trivy : aucune vulnérabilité", "", findings, nil
	}
	limit := len(lines)
	if limit > 40 {
		limit = 40
	}
	text := strings.Join(lines[:limit], "\n")
	if len(lines) > limit {
		text += fmt.Sprintf("\n… %d de plus", len(lines)-limit)
	}
	return "findings", fmt.Sprintf("Trivy : %d vulnérabilité(s)", len(lines)), text, findings, nil
}
