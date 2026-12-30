package vuln

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/repoz/repoz/internal/store"
)

func TestCompare(t *testing.T) {
	if Compare("pypi", "1.9", "1.10") >= 0 {
		t.Fatal("1.9 devrait précéder 1.10")
	}
	if Compare("pypi", "1.0a1", "1.0") >= 0 {
		t.Fatal("une préversion PEP 440 précède la version finale")
	}
	if Compare("pypi", "1.0.dev1", "1.0a1") >= 0 {
		t.Fatal("une version de développement précède la préversion")
	}
	if Compare("pypi", "1.0", "1.0.post1") >= 0 {
		t.Fatal("une post-version suit la version finale")
	}
	if Compare("pypi", "1.0", "1.0.0") != 0 {
		t.Fatal("1.0 et 1.0.0 sont équivalents en PEP 440")
	}
	if Compare("debian", "1.0~rc1", "1.0") >= 0 {
		t.Fatal("le tilde Debian précède la version finale")
	}
	if Compare("debian", "1.0-1", "1.0-2") >= 0 {
		t.Fatal("la révision Debian 1 précède 2")
	}
	if Compare("rpm", "1.0~rc1", "1.0") >= 0 {
		t.Fatal("le tilde RPM précède la version finale")
	}
	if Compare("npm", "1.0.0-alpha", "1.0.0") >= 0 {
		t.Fatal("une préversion SemVer précède la version finale")
	}
	if !Affected("pypi", "", "0", "1.2.0", "1.0.0") {
		t.Fatal("1.0.0 est avant le correctif 1.2.0")
	}
	if Affected("pypi", "", "0", "1.2.0", "1.2.0") {
		t.Fatal("la version corrigée n'est plus affectée")
	}
	if !Affected("pypi", "1.0.0", "", "", "1.0") {
		t.Fatal("correspondance exacte 1.0 / 1.0.0")
	}
}

func TestIdentify(t *testing.T) {
	deb, ok := Identify("deb", "foo_1.2-3_amd64.deb")
	if !ok || deb.Ecosystem != "debian" || deb.Name != "foo" || deb.Version != "1.2-3" {
		t.Fatalf("deb: %+v %v", deb, ok)
	}
	rpm, ok := Identify("rpm", "foo-1.0-1.x86_64.rpm")
	if !ok || rpm.Ecosystem != "rpm" || rpm.Name != "foo" || rpm.Version != "1.0" {
		t.Fatalf("rpm: %+v %v", rpm, ok)
	}
	whl, ok := Identify("pip", "demo-1.0.0-py3-none-any.whl")
	if !ok || whl.Ecosystem != "pypi" || whl.Name != "demo" || whl.Version != "1.0.0" {
		t.Fatalf("wheel: %+v %v", whl, ok)
	}
	conda, ok := Identify("conda", "demo-1.0-0.conda")
	if !ok || conda.Ecosystem != "conda" || conda.Name != "demo" || conda.Version != "1.0" {
		t.Fatalf("conda: %+v %v", conda, ok)
	}
	crate, ok := Identify("cargo", "demo-1.2.3.crate")
	if !ok || crate.Ecosystem != "cargo" || crate.Name != "demo" || crate.Version != "1.2.3" {
		t.Fatalf("cargo: %+v %v", crate, ok)
	}
	nupkg, ok := Identify("nuget", "Demo.Lib.1.2.3.nupkg")
	if !ok || nupkg.Ecosystem != "nuget" || nupkg.Name != "demo.lib" || nupkg.Version != "1.2.3" {
		t.Fatalf("nuget: %+v %v", nupkg, ok)
	}
}

func TestParseSimpleAndOSV(t *testing.T) {
	format, recs, err := Parse("liste.txt", strings.NewReader("pypi demo 1.0.0 CVE-2024-0001 HIGH\n"))
	if err != nil || format != "simple" || len(recs) != 1 || recs[0].Package != "demo" || recs[0].Severity != "HIGH" {
		t.Fatalf("simple: %s %+v %v", format, recs, err)
	}

	osv := `{
		"id": "GHSA-demo",
		"summary": "exemple",
		"severity": [{"score": "HIGH"}],
		"affected": [{
			"package": {"ecosystem": "PyPI", "name": "Demo"},
			"ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}]
		}]
	}`
	format, recs, err = Parse("osv.json", strings.NewReader(osv))
	if err != nil || format != "osv" || len(recs) != 1 {
		t.Fatalf("osv: %s %+v %v", format, recs, err)
	}
	if recs[0].Package != "demo" || recs[0].Fixed != "1.2.0" || recs[0].Severity != "HIGH" {
		t.Fatalf("osv normalisé: %+v", recs[0])
	}
	if !Affected("pypi", recs[0].ExactVersion, recs[0].Introduced, recs[0].Fixed, "1.0.0") {
		t.Fatal("1.0.0 devrait correspondre à l'intervalle OSV")
	}
	if Affected("pypi", recs[0].ExactVersion, recs[0].Introduced, recs[0].Fixed, "1.2.0") {
		t.Fatal("1.2.0 est le correctif")
	}

	ghsa := `{
		"ghsa_id": "GHSA-xxxx-yyyy-zzzz",
		"cve_id": "CVE-2024-0002",
		"summary": "exemple github",
		"severity": "high",
		"vulnerabilities": [{
			"package": {"ecosystem": "pip", "name": "Demo"},
			"vulnerable_version_range": ">= 1.0.0, < 1.2.0",
			"first_patched_version": "1.2.0"
		}]
	}`
	format, recs, err = Parse("ghsa.json", strings.NewReader(ghsa))
	if err != nil || format != "ghsa" || len(recs) != 1 {
		t.Fatalf("ghsa: %s %+v %v", format, recs, err)
	}
	if recs[0].VulnID != "CVE-2024-0002" || recs[0].Package != "demo" || recs[0].Fixed != "1.2.0" {
		t.Fatalf("ghsa normalisé: %+v", recs[0])
	}
	if !Affected("pypi", recs[0].ExactVersion, recs[0].Introduced, recs[0].Fixed, "1.0.0") {
		t.Fatal("1.0.0 devrait être dans la plage GHSA")
	}
}

func TestMatchRepository(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open("sqlite", "file:"+filepath.Join(dir, "meta.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	rp := &store.Repository{Name: "pypi", Type: "pip", CreatedBy: "test"}
	if err := st.CreateRepository(t.Context(), rp); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertArtifact(t.Context(), &store.Artifact{
		RepositoryID: rp.ID, Filename: "demo-1.0.0-py3-none-any.whl", SHA256: "abc", Uploader: "test",
	}); err != nil {
		t.Fatal(err)
	}
	_, recs, err := Parse("l.txt", strings.NewReader("pypi demo 1.0.0 CVE-2024-0001 HIGH\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceVulnList(t.Context(), "demo", "simple", recs); err != nil {
		t.Fatal(err)
	}
	hits, err := MatchRepository(t.Context(), st, *rp)
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 1 || hits[0].VulnID != "CVE-2024-0001" {
		t.Fatalf("hits: %+v", hits)
	}
	if err := st.DeleteVulnList(t.Context(), "demo"); err != nil {
		t.Fatal(err)
	}
	left, err := st.FindVulns(t.Context(), "pypi", "demo")
	if err != nil || len(left) != 0 {
		t.Fatalf("cascade: %+v %v", left, err)
	}
}

func TestExtractCacheRejectsEscape(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "bundle.zip")
	f, err := os.Create(src)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("../evil.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("non")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "cache")
	if err := ExtractCache(src, dest); err == nil {
		t.Fatal("le chemin ../ aurait dû être refusé")
	}
	if _, err := os.Stat(filepath.Join(dir, "evil.txt")); !os.IsNotExist(err) {
		t.Fatal("fichier sorti de l'archive")
	}

	var buf bytes.Buffer
	zw = zip.NewWriter(&buf)
	w, err = zw.Create("db/ok.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("ok"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	good := filepath.Join(dir, "good.zip")
	if err := os.WriteFile(good, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := ExtractCache(good, dest); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dest, "db", "ok.txt"))
	if err != nil || string(body) != "ok" {
		t.Fatalf("extraction: %q %v", body, err)
	}
}
