package authz

import (
	"context"

	"github.com/repoz/repoz/internal/auth"
	"github.com/repoz/repoz/internal/store"
)

const (
	RoleRead  = "read"
	RoleWrite = "write"
	RoleAdmin = "admin"
)

func rank(role string) int {
	switch role {
	case RoleAdmin:
		return 3
	case RoleWrite:
		return 2
	case RoleRead:
		return 1
	default:
		return 0
	}
}

// Allows indique si `have` satisfait le rôle demandé.
func Allows(have, need string) bool {
	return rank(have) >= rank(need)
}

// Checker évalue les ACL par dépôt.
type Checker struct {
	store store.Store
}

// New construit un évaluateur d'autorisations.
func New(st store.Store) *Checker {
	return &Checker{store: st}
}

// Role retourne le rôle effectif d'une identité sur un dépôt.
// Les administrateurs globaux ont le rôle admin partout.
// Un dépôt public accorde la lecture aux anonymes.
func (c *Checker) Role(ctx context.Context, id *auth.Identity, repo *store.Repository) (string, error) {
	if repo == nil {
		return "", nil
	}
	// Un jeton limité à un dépôt ne conserve pas l'administration globale.
	if id != nil && id.IsAdmin && !(id.ViaToken && id.TokenRepoID != nil) {
		return RoleAdmin, nil
	}
	if id != nil && id.TokenRepoID != nil && *id.TokenRepoID != repo.ID {
		// Jeton scopé à un autre dépôt.
		if repo.IsPublic {
			return RoleRead, nil
		}
		return "", nil
	}

	var username string
	var groups []string
	if id != nil {
		username = id.Username
		groups = id.Groups
	}

	role, err := c.store.EffectiveRole(ctx, repo.ID, username, groups)
	if err != nil {
		return "", err
	}

	// Un jeton scopé ne peut pas dépasser write (l'admin de dépôt reste possible si ACL).
	if id != nil && id.ViaToken && id.TokenRepoID != nil && rank(role) > rank(RoleWrite) {
		role = RoleWrite
	}

	if role == "" && repo.IsPublic {
		return RoleRead, nil
	}
	return role, nil
}

// Can vérifie qu'une identité possède au moins le rôle demandé.
func (c *Checker) Can(ctx context.Context, id *auth.Identity, repo *store.Repository, need string) (bool, error) {
	role, err := c.Role(ctx, id, repo)
	if err != nil {
		return false, err
	}
	return Allows(role, need), nil
}
