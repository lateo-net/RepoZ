package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

// FS stocke les artefacts sur le filesystem local.
type FS struct {
	root string // <data_dir>/data
}

// New crée le répertoire racine des artefacts si besoin.
func New(root string) (*FS, error) {
	if err := os.MkdirAll(root, 0750); err != nil {
		return nil, err
	}
	return &FS{root: root}, nil
}

// Root retourne le répertoire racine des artefacts.
func (f *FS) Root() string { return f.root }

// RepoDir retourne le répertoire d'un dépôt.
func (f *FS) RepoDir(repoName string) string {
	return filepath.Join(f.root, repoName)
}

// EnsureRepo crée le répertoire d'un dépôt.
func (f *FS) EnsureRepo(repoName string) error {
	if err := ValidateRepoName(repoName); err != nil {
		return err
	}
	return os.MkdirAll(f.RepoDir(repoName), 0750)
}

// RemoveRepo supprime récursivement les fichiers d'un dépôt.
func (f *FS) RemoveRepo(repoName string) error {
	if err := ValidateRepoName(repoName); err != nil {
		return err
	}
	return os.RemoveAll(f.RepoDir(repoName))
}

// AbsPath résout un chemin relatif sûr vers le fichier sur disque.
func (f *FS) AbsPath(repoName, rel string) (string, error) {
	if err := ValidateRepoName(repoName); err != nil {
		return "", err
	}
	clean, err := CleanRelPath(rel)
	if err != nil {
		return "", err
	}
	full := filepath.Join(f.RepoDir(repoName), filepath.FromSlash(clean))
	// Double contrôle : le chemin résolu doit rester sous le dépôt.
	repoAbs, err := filepath.Abs(f.RepoDir(repoName))
	if err != nil {
		return "", err
	}
	fullAbs, err := filepath.Abs(full)
	if err != nil {
		return "", err
	}
	sep := string(os.PathSeparator)
	if fullAbs != repoAbs && !strings.HasPrefix(fullAbs, repoAbs+sep) {
		return "", fmt.Errorf("chemin hors du dépôt")
	}
	return fullAbs, nil
}

// Put écrit un artefact et retourne taille + SHA-256.
func (f *FS) Put(repoName, rel string, r io.Reader) (size int64, sum string, err error) {
	dst, err := f.AbsPath(repoName, rel)
	if err != nil {
		return 0, "", err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0750); err != nil {
		return 0, "", err
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".upload-*")
	if err != nil {
		return 0, "", err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		if err != nil {
			_ = os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), r)
	if err != nil {
		return 0, "", err
	}
	if err = tmp.Sync(); err != nil {
		return 0, "", err
	}
	if err = tmp.Close(); err != nil {
		return 0, "", err
	}
	if err = os.Rename(tmpName, dst); err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// Open ouvre un artefact en lecture.
func (f *FS) Open(repoName, rel string) (*os.File, error) {
	p, err := f.AbsPath(repoName, rel)
	if err != nil {
		return nil, err
	}
	return os.Open(p)
}

// Remove supprime un artefact.
func (f *FS) Remove(repoName, rel string) error {
	p, err := f.AbsPath(repoName, rel)
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// TrashPath retourne l'emplacement de corbeille d'un artefact.
func (f *FS) TrashPath(id int64) string {
	return filepath.Join(filepath.Dir(f.root), "trash", strconv.FormatInt(id, 10))
}

// MoveToTrash déplace un artefact vers la corbeille. Un fichier déjà absent n'est pas une erreur.
func (f *FS) MoveToTrash(repoName, rel string, id int64) error {
	src, err := f.AbsPath(repoName, rel)
	if err != nil {
		return err
	}
	dst := f.TrashPath(id)
	if err := os.MkdirAll(filepath.Dir(dst), 0750); err != nil {
		return err
	}
	_ = os.Remove(dst)
	if err := os.Rename(src, dst); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// RestoreFromTrash remet un artefact à son chemin d'origine.
func (f *FS) RestoreFromTrash(repoName, rel string, id int64) error {
	dst, err := f.AbsPath(repoName, rel)
	if err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		return fmt.Errorf("un fichier occupe déjà ce chemin")
	}
	src := f.TrashPath(id)
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("fichier absent de la corbeille")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0750); err != nil {
		return err
	}
	return os.Rename(src, dst)
}

// RemoveTrash efface la copie placée en corbeille, si elle existe.
func (f *FS) RemoveTrash(id int64) error {
	err := os.Remove(f.TrashPath(id))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// HashFile calcule le SHA-256 d'un fichier existant.
func HashFile(path string) (size int64, sum string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// ValidateRepoName refuse les noms de dépôt dangereux.
func ValidateRepoName(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("nom de dépôt invalide")
	}
	for i, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if !ok {
			return fmt.Errorf("nom de dépôt invalide")
		}
		if i == 0 && (r == '.' || r == '-' || r == '_') {
			return fmt.Errorf("nom de dépôt invalide")
		}
	}
	if name == "." || name == ".." {
		return fmt.Errorf("nom de dépôt invalide")
	}
	return nil
}

// CleanRelPath normalise un chemin relatif et refuse le path traversal.
func CleanRelPath(rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	rel = strings.ReplaceAll(rel, "\\", "/")
	rel = strings.TrimPrefix(rel, "/")
	if rel == "" {
		return "", fmt.Errorf("chemin vide")
	}
	if strings.ContainsRune(rel, 0) {
		return "", fmt.Errorf("chemin invalide")
	}
	clean := path.Clean(rel)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("chemin invalide")
	}
	for _, seg := range strings.Split(clean, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return "", fmt.Errorf("chemin invalide")
		}
	}
	return clean, nil
}

// SplitPath sépare un chemin relatif en (path, filename).
func SplitPath(rel string) (dir, filename string, err error) {
	clean, err := CleanRelPath(rel)
	if err != nil {
		return "", "", err
	}
	dir, filename = path.Split(clean)
	dir = strings.TrimSuffix(dir, "/")
	if filename == "" {
		return "", "", fmt.Errorf("nom de fichier manquant")
	}
	return dir, filename, nil
}
