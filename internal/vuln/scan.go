package vuln

import (
	"context"
	"fmt"
	"strings"

	"github.com/repoz/repoz/internal/store"
)

// Hit est une correspondance entre un artefact et une vulnérabilité importée.
type Hit struct {
	ArtifactID int64
	Path       string
	VulnID     string
	Severity   string
	Summary    string
	Version    string
}

// MatchRepository rapproche les artefacts identifiables avec les listes importées.
func MatchRepository(ctx context.Context, st store.Store, repo store.Repository) ([]Hit, error) {
	arts, err := st.ListAllArtifacts(ctx, repo.ID)
	if err != nil {
		return nil, err
	}
	var hits []Hit
	seen := map[string][]store.Vuln{}
	for _, a := range arts {
		pkg, ok := Identify(repo.Type, a.Filename)
		if !ok {
			continue
		}
		key := pkg.Ecosystem + "\x00" + pkg.Name
		recs, ok := seen[key]
		if !ok {
			recs, err = st.FindVulns(ctx, pkg.Ecosystem, pkg.Name)
			if err != nil {
				return nil, err
			}
			seen[key] = recs
		}
		for _, rec := range recs {
			if !Affected(pkg.Ecosystem, rec.ExactVersion, rec.Introduced, rec.Fixed, pkg.Version) {
				continue
			}
			hits = append(hits, Hit{
				ArtifactID: a.ID,
				Path:       a.RelPath(),
				VulnID:     rec.VulnID,
				Severity:   rec.Severity,
				Summary:    rec.Summary,
				Version:    pkg.Version,
			})
		}
	}
	return hits, nil
}

// FormatHits résume des correspondances pour l'affichage.
func FormatHits(hits []Hit) (status, summary, detail string) {
	if len(hits) == 0 {
		return "clean", "aucune correspondance", ""
	}
	var b strings.Builder
	limit := len(hits)
	if limit > 40 {
		limit = 40
	}
	for i := 0; i < limit; i++ {
		h := hits[i]
		fmt.Fprintf(&b, "%s %s %s %s", h.Path, h.VulnID, h.Version, h.Severity)
		if h.Summary != "" {
			fmt.Fprintf(&b, " — %s", h.Summary)
		}
		b.WriteByte('\n')
	}
	if len(hits) > limit {
		fmt.Fprintf(&b, "… %d de plus\n", len(hits)-limit)
	}
	return "findings", fmt.Sprintf("%d correspondance(s)", len(hits)), b.String()
}
