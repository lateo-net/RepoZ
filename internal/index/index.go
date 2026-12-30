package index

import (
	"fmt"
	"strings"
	"time"

	"github.com/repoz/repoz/internal/store"
)

// IsGenerated indique si le chemin est un index produit par RepoZ.
func IsGenerated(repoType, rel string) bool {
	switch repoType {
	case "pip":
		return strings.HasPrefix(rel, "simple/") && strings.HasSuffix(rel, "/index.html")
	case "deb":
		return isDebIndex(rel)
	case "rpm":
		return strings.HasPrefix(rel, "repodata/")
	case "conda":
		return rel == "repodata.json" || strings.HasSuffix(rel, "/repodata.json") ||
			rel == "current_repodata.json" || strings.HasSuffix(rel, "/current_repodata.json") ||
			rel == "channeldata.json"
	default:
		return false
	}
}

// Supported indique si RepoZ sait régénérer l'index de ce type.
// npm, cargo et nuget sont servis à la demande : ils n'écrivent pas de fichier d'index.
func Supported(repoType string) bool {
	switch repoType {
	case "pip", "deb", "rpm", "conda":
		return true
	default:
		return false
	}
}

// Build retourne les fichiers d'index à écrire pour pip et deb.
// RPM est traité à part : RebuildRPM écrit directement sur le disque.
func Build(repoType string, arts []store.Artifact) (map[string][]byte, error) {
	switch repoType {
	case "pip":
		return BuildPip(arts), nil
	case "deb":
		return BuildDeb(arts, time.Time{}, nil), nil
	default:
		return nil, fmt.Errorf("pas d'index généré pour le type %s", repoType)
	}
}
