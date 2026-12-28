package scan

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/repoz/repoz/internal/storage"
	"github.com/repoz/repoz/internal/store"
)

func TestScanFilesystem(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open("sqlite", "file:"+filepath.Join(dir, "meta.db")+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	repo := &store.Repository{Name: "libs", Type: "raw", CreatedBy: "admin", AntivirusEnabled: false}
	if err := st.CreateRepository(ctx, repo); err != nil {
		t.Fatal(err)
	}
	files, err := storage.New(filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(files.RepoDir("libs"), "manuel.bin")
	if err := os.MkdirAll(filepath.Dir(dest), 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("depose-a-la-main"), 0640); err != nil {
		t.Fatal(err)
	}
	ignored := filepath.Join(files.RepoDir("libs"), "cache")
	if err := os.MkdirAll(ignored, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ignored, ".repoz-ignore"), []byte(""), 0640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ignored, "skip.bin"), []byte("non"), 0640); err != nil {
		t.Fatal(err)
	}

	report, err := ScanFilesystem(ctx, st, files, nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if report.Added != 1 {
		t.Fatalf("ajoutés: %d", report.Added)
	}
	art, err := st.GetArtifact(ctx, repo.ID, "", "manuel.bin")
	if err != nil || art.Size != int64(len("depose-a-la-main")) {
		t.Fatalf("%+v %v", art, err)
	}

	if err := os.Remove(dest); err != nil {
		t.Fatal(err)
	}
	report, err = ScanFilesystem(ctx, st, files, nil, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if report.Removed != 1 {
		t.Fatalf("retirés: %d", report.Removed)
	}
}
