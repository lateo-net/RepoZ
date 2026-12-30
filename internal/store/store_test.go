package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestSQLiteUsersReposACL(t *testing.T) {
	dir := t.TempDir()
	dsn := "file:" + filepath.Join(dir, "meta.db") + "?_pragma=foreign_keys(1)"
	st, err := Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	u := &User{Username: "ada", DisplayName: "Ada", Source: "local", PasswordHash: "x", IsAdmin: false}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserGroups(ctx, u.ID, []string{"devs", "devs"}, "local"); err != nil {
		t.Fatal(err)
	}
	groups, err := st.UserGroupNames(ctx, u.ID)
	if err != nil || len(groups) != 1 || groups[0] != "devs" {
		t.Fatalf("groupes: %v %v", groups, err)
	}

	repo := &Repository{Name: "libs", Type: "raw", CreatedBy: "ada", AntivirusEnabled: true}
	if err := st.CreateRepository(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPermission(ctx, &Permission{
		RepositoryID: repo.ID, PrincipalType: "group", PrincipalName: "devs", Role: "write",
	}); err != nil {
		t.Fatal(err)
	}
	role, err := st.EffectiveRole(ctx, repo.ID, "ada", []string{"Devs"})
	if err != nil || role != "write" {
		t.Fatalf("rôle %q %v", role, err)
	}

	art := &Artifact{RepositoryID: repo.ID, Path: "pkg", Filename: "a.bin", Size: 3, SHA256: "abc", Uploader: "ada"}
	if err := st.UpsertArtifact(ctx, art); err != nil {
		t.Fatal(err)
	}
	art.Size = 4
	art.SHA256 = "def"
	if err := st.UpsertArtifact(ctx, art); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetArtifact(ctx, repo.ID, "pkg", "a.bin")
	if err != nil || got.Size != 4 || got.SHA256 != "def" {
		t.Fatalf("%+v %v", got, err)
	}
	list, total, err := st.ListArtifacts(ctx, repo.ID, ArtifactListOptions{Limit: 10})
	if err != nil || total != 1 || len(list) != 1 {
		t.Fatalf("liste %d %d %v", total, len(list), err)
	}
	if err := st.AppendAudit(ctx, "ada", "test", "ok"); err != nil {
		t.Fatal(err)
	}
	audit, err := st.ListAudit(ctx, 10)
	if err != nil || len(audit) != 1 || audit[0].Action != "test" {
		t.Fatalf("%+v %v", audit, err)
	}
	if err := st.AppendAudit(ctx, "system", "scan.infected", "libs/bad.bin"); err != nil {
		t.Fatal(err)
	}
	infected, err := st.ListAuditByAction(ctx, "scan.infected", 5)
	if err != nil || len(infected) != 1 || infected[0].Detail != "libs/bad.bin" {
		t.Fatalf("%+v %v", infected, err)
	}
}

func TestPostgresUsersReposACL(t *testing.T) {
	dsn := os.Getenv("REPOZ_TEST_POSTGRES")
	if dsn == "" {
		t.Skip("REPOZ_TEST_POSTGRES absent")
	}
	st, err := Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ctx := context.Background()
	name := "ada-" + filepath.Base(t.TempDir())
	u := &User{Username: name, DisplayName: "Ada", Source: "local", PasswordHash: "x"}
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.SetUserGroups(ctx, u.ID, []string{"devs"}, "local"); err != nil {
		t.Fatal(err)
	}
	repo := &Repository{Name: "libs-" + name, Type: "raw", CreatedBy: name, AntivirusEnabled: true}
	if err := st.CreateRepository(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPermission(ctx, &Permission{
		RepositoryID: repo.ID, PrincipalType: "group", PrincipalName: "devs", Role: "write",
	}); err != nil {
		t.Fatal(err)
	}
	role, err := st.EffectiveRole(ctx, repo.ID, name, []string{"devs"})
	if err != nil || role != "write" {
		t.Fatalf("rôle %q %v", role, err)
	}
	art := &Artifact{RepositoryID: repo.ID, Filename: "a.bin", Size: 3, SHA256: "abc", Uploader: name}
	if err := st.UpsertArtifact(ctx, art); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertPeer(ctx, &PeerStatus{Name: "pair", URL: "https://pair.lan", ArtifactCount: 1}); err != nil {
		t.Fatal(err)
	}
	peers, err := st.ListPeers(ctx)
	if err != nil || len(peers) == 0 {
		t.Fatalf("pairs: %v %v", peers, err)
	}
	if err := st.UpsertReplication(ctx, &ReplicationStatus{
		PeerName: "pair", Repo: repo.Name, Path: "a.bin", SHA256: "abc", Status: "pulled",
	}); err != nil {
		t.Fatal(err)
	}
}

func TestJobsAndBackup(t *testing.T) {
	dir := t.TempDir()
	dsn := "file:" + filepath.Join(dir, "meta.db") + "?_pragma=foreign_keys(1)"
	st, err := Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	admin := &User{Username: "admin", DisplayName: "Admin", Source: "local", PasswordHash: "hash", IsAdmin: true}
	if err := st.CreateUser(ctx, admin); err != nil {
		t.Fatal(err)
	}
	repo := &Repository{Name: "libs", Type: "raw", Description: "avant", CreatedBy: "admin", AntivirusEnabled: true}
	if err := st.CreateRepository(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertArtifact(ctx, &Artifact{RepositoryID: repo.ID, Filename: "a.bin", Size: 3, SHA256: "abc", Uploader: "admin"}); err != nil {
		t.Fatal(err)
	}

	job := &Job{Kind: "fs.scan", Status: "running", Actor: "admin", Message: "en cours"}
	if err := st.CreateJob(ctx, job); err != nil || job.ID == 0 {
		t.Fatalf("création tâche: %+v %v", job, err)
	}
	active, err := st.ActiveJob(ctx)
	if err != nil || active == nil || active.ID != job.ID {
		t.Fatalf("tâche active: %+v %v", active, err)
	}
	if err := st.FailInterruptedJobs(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetJob(ctx, job.ID)
	if err != nil || got.Status != "failed" {
		t.Fatalf("tâche interrompue: %+v %v", got, err)
	}

	backup, err := st.ExportBackup(ctx)
	if err != nil || backup.Version != 1 || len(backup.Repositories) != 1 {
		t.Fatalf("export: %+v %v", backup, err)
	}
	repo.Description = "après"
	if err := st.UpdateRepository(ctx, repo); err != nil {
		t.Fatal(err)
	}
	if err := st.ImportBackup(ctx, backup); err != nil {
		t.Fatal(err)
	}
	restored, err := st.GetRepositoryByName(ctx, "libs")
	if err != nil || restored.Description != "avant" {
		t.Fatalf("restauration: %+v %v", restored, err)
	}
	arts, err := st.ListAllArtifacts(ctx, restored.ID)
	if err != nil || len(arts) != 1 || arts[0].SHA256 != "abc" {
		t.Fatalf("artefacts: %+v %v", arts, err)
	}
}
