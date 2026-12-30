package vuln

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/repoz/repoz/internal/store"
)

// MaxRecords borne un import pour rester utilisable sur une instance isolée.
const MaxRecords = 200000

// Parse lit une liste OSV, NVD, GitHub Advisory ou un format simple et retourne les enregistrements.
func Parse(filename string, r io.Reader) (format string, records []store.Vuln, err error) {
	raw, err := io.ReadAll(io.LimitReader(r, 512<<20))
	if err != nil {
		return "", nil, err
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return "", nil, err
		}
		raw, err = io.ReadAll(io.LimitReader(zr, 512<<20))
		_ = zr.Close()
		if err != nil {
			return "", nil, err
		}
	}
	if len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' {
		return parseZip(raw)
	}
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 {
		return "", nil, fmt.Errorf("fichier vide")
	}
	if trim[0] == '{' || trim[0] == '[' {
		return parseJSON(trim)
	}
	return parseSimple(trim)
}

func parseZip(raw []byte) (string, []store.Vuln, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return "", nil, err
	}
	var all []store.Vuln
	format := "osv"
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return "", nil, err
		}
		body, err := io.ReadAll(io.LimitReader(rc, 32<<20))
		rc.Close()
		if err != nil {
			return "", nil, err
		}
		fmtName, recs, err := parseJSON(body)
		if err != nil {
			continue
		}
		format = fmtName
		all = append(all, recs...)
		if len(all) > MaxRecords {
			return "", nil, fmt.Errorf("import limité à %d enregistrements", MaxRecords)
		}
	}
	if len(all) == 0 {
		return "", nil, fmt.Errorf("aucune entrée JSON dans l'archive")
	}
	return format, all, nil
}

func parseJSON(raw []byte) (string, []store.Vuln, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return "", nil, fmt.Errorf("JSON vide")
	}
	if raw[0] == '[' {
		var simple []simpleRecord
		if err := json.Unmarshal(raw, &simple); err == nil && looksSimple(simple) {
			return "simple", fromSimple(simple), nil
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		tok, err := dec.Token()
		if err != nil {
			return "", nil, err
		}
		if d, ok := tok.(json.Delim); !ok || d != '[' {
			return "", nil, fmt.Errorf("tableau JSON attendu")
		}
		var all []store.Vuln
		for dec.More() {
			var obj json.RawMessage
			if err := dec.Decode(&obj); err != nil {
				return "", nil, err
			}
			recs, err := parseOne(obj)
			if err != nil {
				return "", nil, err
			}
			all = append(all, recs...)
			if len(all) > MaxRecords {
				return "", nil, fmt.Errorf("import limité à %d enregistrements", MaxRecords)
			}
		}
		return "osv", all, nil
	}
	if bytes.Contains(raw, []byte(`"ghsa_id"`)) {
		recs, err := parseOne(raw)
		return "ghsa", recs, err
	}
	if bytes.Contains(raw, []byte(`"CVE_Items"`)) || bytes.Contains(raw, []byte(`"vulnerabilities"`)) {
		recs, err := parseNVD(raw)
		return "nvd", recs, err
	}
	// NDJSON : un objet par ligne.
	if bytes.Count(raw, []byte("\n")) > 0 && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{")) {
		var all []store.Vuln
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 64*1024), 32<<20)
		lines := 0
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			lines++
			recs, err := parseOne(line)
			if err != nil {
				if lines == 1 {
					break
				}
				return "", nil, err
			}
			all = append(all, recs...)
			if len(all) > MaxRecords {
				return "", nil, fmt.Errorf("import limité à %d enregistrements", MaxRecords)
			}
		}
		if lines > 1 && len(all) > 0 {
			return "osv", all, nil
		}
	}
	recs, err := parseOne(raw)
	return "osv", recs, err
}

func parseOne(raw []byte) ([]store.Vuln, error) {
	if recs, ok := parseGHSA(raw); ok {
		return recs, nil
	}
	var doc osvDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if doc.ID == "" || len(doc.Affected) == 0 {
		return nil, fmt.Errorf("entrée OSV sans id ou sans paquet affecté")
	}
	return fromOSV(doc), nil
}

// parseGHSA lit le format d'export GitHub Advisory (ghsa_id + vulnerabilities).
func parseGHSA(raw []byte) ([]store.Vuln, bool) {
	var doc struct {
		GHSAID          string `json:"ghsa_id"`
		CVEID           string `json:"cve_id"`
		Summary         string `json:"summary"`
		Description     string `json:"description"`
		Severity        string `json:"severity"`
		Vulnerabilities []struct {
			Package struct {
				Ecosystem string `json:"ecosystem"`
				Name      string `json:"name"`
			} `json:"package"`
			VulnerableVersionRange string `json:"vulnerable_version_range"`
			FirstPatchedVersion    any    `json:"first_patched_version"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.GHSAID == "" || len(doc.Vulnerabilities) == 0 {
		return nil, false
	}
	id := doc.GHSAID
	if doc.CVEID != "" {
		id = doc.CVEID
	}
	summary := doc.Summary
	if summary == "" {
		summary = doc.Description
	}
	summary = clip(summary, 400)
	severity := strings.ToUpper(doc.Severity)
	var out []store.Vuln
	for _, v := range doc.Vulnerabilities {
		eco := NormEco(v.Package.Ecosystem)
		name := NormPackage(eco, v.Package.Name)
		if eco == "" || name == "" {
			continue
		}
		introduced, fixed, exact := parseGHSARange(v.VulnerableVersionRange)
		if patched := ghsaPatched(v.FirstPatchedVersion); patched != "" {
			fixed = patched
			exact = ""
		}
		if introduced == "" && fixed == "" && exact == "" {
			continue
		}
		out = append(out, store.Vuln{
			VulnID: id, Ecosystem: eco, Package: name,
			Introduced: introduced, Fixed: fixed, ExactVersion: exact,
			Severity: severity, Summary: summary,
		})
	}
	return out, len(out) > 0
}

func ghsaPatched(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case map[string]any:
		if s, ok := t["identifier"].(string); ok {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// parseGHSARange lit une plage GitHub du type ">= 1.0.0, < 1.2.3".
func parseGHSARange(spec string) (introduced, fixed, exact string) {
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		switch {
		case strings.HasPrefix(part, ">="):
			introduced = strings.TrimSpace(part[2:])
		case strings.HasPrefix(part, ">"):
			introduced = strings.TrimSpace(part[1:])
		case strings.HasPrefix(part, "<="):
			fixed = strings.TrimSpace(part[2:])
		case strings.HasPrefix(part, "<"):
			fixed = strings.TrimSpace(part[1:])
		case strings.HasPrefix(part, "="):
			exact = strings.TrimSpace(part[1:])
		case part != "":
			exact = part
		}
	}
	return introduced, fixed, exact
}

type osvDoc struct {
	ID       string        `json:"id"`
	Summary  string        `json:"summary"`
	Details  string        `json:"details"`
	Affected []osvAffected `json:"affected"`
	Severity []struct {
		Score string `json:"score"`
	} `json:"severity"`
}

type osvAffected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Ranges []struct {
		Events []struct {
			Introduced string `json:"introduced"`
			Fixed      string `json:"fixed"`
		} `json:"events"`
	} `json:"ranges"`
	Versions []string `json:"versions"`
}

func fromOSV(doc osvDoc) []store.Vuln {
	summary := doc.Summary
	if summary == "" {
		summary = doc.Details
	}
	summary = clip(summary, 400)
	severity := ""
	if len(doc.Severity) > 0 {
		severity = clip(doc.Severity[0].Score, 32)
	}
	var out []store.Vuln
	for _, aff := range doc.Affected {
		eco := NormEco(aff.Package.Ecosystem)
		name := NormPackage(eco, aff.Package.Name)
		if name == "" || eco == "" {
			continue
		}
		if len(aff.Versions) > 0 {
			for _, ver := range aff.Versions {
				out = append(out, store.Vuln{
					VulnID: doc.ID, Ecosystem: eco, Package: name,
					ExactVersion: ver, Severity: severity, Summary: summary,
				})
			}
		}
		for _, rg := range aff.Ranges {
			var introduced, fixed string
			for _, ev := range rg.Events {
				if ev.Introduced != "" {
					introduced = ev.Introduced
				}
				if ev.Fixed != "" {
					fixed = ev.Fixed
				}
			}
			if introduced == "" && fixed == "" {
				continue
			}
			out = append(out, store.Vuln{
				VulnID: doc.ID, Ecosystem: eco, Package: name,
				Introduced: introduced, Fixed: fixed, Severity: severity, Summary: summary,
			})
		}
	}
	return out
}

func parseNVD(raw []byte) ([]store.Vuln, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE nvdCVE `json:"cve"`
		} `json:"vulnerabilities"`
		CVEItems []nvd11Item `json:"CVE_Items"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var cves []nvdCVE
	for _, v := range doc.Vulnerabilities {
		cves = append(cves, v.CVE)
	}
	for _, item := range doc.CVEItems {
		cves = append(cves, item.cve())
	}
	var out []store.Vuln
	for _, cve := range cves {
		out = append(out, fromNVD(cve)...)
		if len(out) > MaxRecords {
			return nil, fmt.Errorf("import limité à %d enregistrements", MaxRecords)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("aucune CVE exploitable (paquet et version) dans ce fichier NVD")
	}
	return out, nil
}

type nvdCVE struct {
	ID           string `json:"id"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V31 []struct {
			CVSSData struct {
				BaseSeverity string `json:"baseSeverity"`
			} `json:"cvssData"`
		} `json:"cvssMetricV31"`
	} `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []struct {
				Criteria   string `json:"criteria"`
				Vulnerable bool   `json:"vulnerable"`
			} `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

// nvd11Item est une entrée du flux NVD 1.1.
type nvd11Item struct {
	CVE struct {
		Meta struct {
			ID string `json:"ID"`
		} `json:"CVE_data_meta"`
		Description struct {
			Data []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"description_data"`
		} `json:"description"`
	} `json:"cve"`
	Configurations struct {
		Nodes []struct {
			CPEMatch []struct {
				Vulnerable bool   `json:"vulnerable"`
				URI        string `json:"cpe23Uri"`
			} `json:"cpe_match"`
		} `json:"nodes"`
	} `json:"configurations"`
	Impact struct {
		BaseMetricV3 struct {
			CVSSV3 struct {
				BaseSeverity string `json:"baseSeverity"`
			} `json:"cvssV3"`
		} `json:"baseMetricV3"`
	} `json:"impact"`
}

func (item nvd11Item) cve() nvdCVE {
	cve := nvdCVE{ID: item.CVE.Meta.ID}
	for _, d := range item.CVE.Description.Data {
		cve.Descriptions = append(cve.Descriptions, struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		}{Lang: d.Lang, Value: d.Value})
	}
	if sev := item.Impact.BaseMetricV3.CVSSV3.BaseSeverity; sev != "" {
		cve.Metrics.V31 = append(cve.Metrics.V31, struct {
			CVSSData struct {
				BaseSeverity string `json:"baseSeverity"`
			} `json:"cvssData"`
		}{CVSSData: struct {
			BaseSeverity string `json:"baseSeverity"`
		}{BaseSeverity: sev}})
	}
	var node struct {
		CPEMatch []struct {
			Criteria   string `json:"criteria"`
			Vulnerable bool   `json:"vulnerable"`
		} `json:"cpeMatch"`
	}
	for _, n := range item.Configurations.Nodes {
		node.CPEMatch = nil
		for _, m := range n.CPEMatch {
			node.CPEMatch = append(node.CPEMatch, struct {
				Criteria   string `json:"criteria"`
				Vulnerable bool   `json:"vulnerable"`
			}{Criteria: m.URI, Vulnerable: m.Vulnerable})
		}
		cve.Configurations = append(cve.Configurations, struct {
			Nodes []struct {
				CPEMatch []struct {
					Criteria   string `json:"criteria"`
					Vulnerable bool   `json:"vulnerable"`
				} `json:"cpeMatch"`
			} `json:"nodes"`
		}{Nodes: []struct {
			CPEMatch []struct {
				Criteria   string `json:"criteria"`
				Vulnerable bool   `json:"vulnerable"`
			} `json:"cpeMatch"`
		}{node}})
	}
	return cve
}

func fromNVD(cve nvdCVE) []store.Vuln {
	if cve.ID == "" {
		return nil
	}
	summary := ""
	for _, d := range cve.Descriptions {
		if d.Lang == "en" || summary == "" {
			summary = d.Value
		}
	}
	severity := ""
	if len(cve.Metrics.V31) > 0 {
		severity = cve.Metrics.V31[0].CVSSData.BaseSeverity
	}
	var out []store.Vuln
	for _, cfg := range cve.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				eco, name, ver, ok := parseCPE(m.Criteria)
				if !ok {
					continue
				}
				out = append(out, store.Vuln{
					VulnID: cve.ID, Ecosystem: eco, Package: NormPackage(eco, name),
					ExactVersion: ver, Severity: strings.ToUpper(severity), Summary: clip(summary, 400),
				})
			}
		}
	}
	return out
}

func parseCPE(criteria string) (eco, name, version string, ok bool) {
	parts := strings.Split(criteria, ":")
	if len(parts) < 6 || parts[0] != "cpe" {
		return "", "", "", false
	}
	vendor, product, ver := parts[3], parts[4], parts[5]
	if product == "" || product == "*" || ver == "" || ver == "*" || ver == "-" {
		return "", "", "", false
	}
	switch strings.ToLower(vendor) {
	case "python", "pypi", "pypa":
		eco = "pypi"
	case "debian", "debian_linux":
		eco = "debian"
	case "npm", "nodejs":
		eco = "npm"
	case "redhat", "fedoraproject":
		eco = "rpm"
	default:
		return "", "", "", false
	}
	return eco, product, ver, true
}

type simpleRecord struct {
	ID        string `json:"id"`
	Ecosystem string `json:"ecosystem"`
	Package   string `json:"package"`
	Version   string `json:"version"`
	Severity  string `json:"severity"`
	Summary   string `json:"summary"`
}

func looksSimple(rows []simpleRecord) bool {
	if len(rows) == 0 {
		return false
	}
	return rows[0].Package != "" && rows[0].ID != ""
}

func fromSimple(rows []simpleRecord) []store.Vuln {
	var out []store.Vuln
	for _, row := range rows {
		eco := NormEco(row.Ecosystem)
		name := NormPackage(eco, row.Package)
		if eco == "" || name == "" || row.ID == "" || row.Version == "" {
			continue
		}
		out = append(out, store.Vuln{
			VulnID: row.ID, Ecosystem: eco, Package: name,
			ExactVersion: row.Version, Severity: strings.ToUpper(row.Severity), Summary: clip(row.Summary, 400),
		})
	}
	return out
}

func parseSimple(raw []byte) (string, []store.Vuln, error) {
	var out []store.Vuln
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			return "", nil, fmt.Errorf("ligne invalide (écosystème paquet version identifiant) : %s", clip(line, 120))
		}
		eco := NormEco(fields[0])
		name := NormPackage(eco, fields[1])
		sev := ""
		if len(fields) >= 5 {
			sev = strings.ToUpper(fields[4])
		}
		out = append(out, store.Vuln{
			VulnID: fields[3], Ecosystem: eco, Package: name, ExactVersion: fields[2], Severity: sev,
		})
		if len(out) > MaxRecords {
			return "", nil, fmt.Errorf("import limité à %d enregistrements", MaxRecords)
		}
	}
	if len(out) == 0 {
		return "", nil, fmt.Errorf("aucune entrée dans la liste")
	}
	return "simple", out, nil
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	return s[:n]
}
