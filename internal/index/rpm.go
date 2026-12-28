package index

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// RebuildRPM régénère repodata/ avec createrepo_c (ou createrepo) s'il est installé.
func RebuildRPM(ctx context.Context, repoDir string) error {
	bin, err := exec.LookPath("createrepo_c")
	if err != nil {
		bin, err = exec.LookPath("createrepo")
	}
	if err != nil {
		return fmt.Errorf("createrepo_c est absent : déposez repodata/ vous-même, ou installez createrepo_c")
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "--update", ".")
	cmd.Dir = repoDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := string(out)
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("createrepo_c: %s", msg)
	}
	return nil
}
