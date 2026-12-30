package store

import "time"

// User représente un compte local ou provisionné depuis Active Directory.
type User struct {
	ID           int64
	Username     string
	DisplayName  string
	IsAdmin      bool
	Source       string // local | ad
	PasswordHash string
	CreatedAt    time.Time
}

// Group représente un groupe local ou AD.
type Group struct {
	ID     int64
	Name   string
	Source string
}

// Repository décrit un dépôt de binaires.
type Repository struct {
	ID               int64
	Name             string
	Type             string
	Description      string
	IsPublic         bool
	AntivirusEnabled bool
	CreatedBy        string
	CreatedAt        time.Time
}

// Permission est une ACL dépôt (utilisateur ou groupe).
type Permission struct {
	ID            int64
	RepositoryID  int64
	PrincipalType string // user | group
	PrincipalName string
	Role          string // read | write | admin
}

// Artifact décrit un fichier stocké dans un dépôt.
type Artifact struct {
	ID           int64
	RepositoryID int64
	Path         string
	Filename     string
	Size         int64
	SHA256       string
	Uploader     string
	UploadedAt   time.Time
	Metadata     string
	DeletedAt    time.Time
}

// Deleted indique si l'artefact est dans la corbeille.
func (a Artifact) Deleted() bool {
	return !a.DeletedAt.IsZero()
}

// RelPath retourne le chemin relatif dans le dépôt (path/filename).
func (a Artifact) RelPath() string {
	if a.Path == "" {
		return a.Filename
	}
	return a.Path + "/" + a.Filename
}

// Token est un jeton d'API (seul le hash est persisté).
type Token struct {
	ID           int64
	UserID       int64
	Name         string
	TokenHash    string
	RepositoryID *int64
	ExpiresAt    *time.Time
	CreatedAt    time.Time
}

// AuditEntry journalise une action sensible.
type AuditEntry struct {
	ID     int64
	At     time.Time
	Actor  string
	Action string
	Detail string
}

// VulnList est un lot de vulnérabilités importé par un administrateur.
type VulnList struct {
	ID         int64
	Name       string
	Format     string
	ImportedAt time.Time
	Records    int
}

// VulnListDeletion mémorise la suppression d'une liste, pour qu'un pair ne la réinjecte pas.
type VulnListDeletion struct {
	Name      string
	DeletedAt time.Time
}

// Vuln est une vulnérabilité affectant un paquet, soit par version exacte, soit par intervalle.
type Vuln struct {
	ID           int64
	ListID       int64
	VulnID       string
	Ecosystem    string
	Package      string
	Introduced   string
	Fixed        string
	ExactVersion string
	Severity     string
	Summary      string
}

// ScanResult est le compte-rendu d'une analyse (listes importées ou Trivy).
type ScanResult struct {
	ID           int64
	RepositoryID int64
	ArtifactID   *int64
	Scanner      string
	Status       string
	Summary      string
	Detail       string
	ScannedAt    time.Time
}

// ArtifactListOptions pagine et filtre la liste des artefacts.
type ArtifactListOptions struct {
	Prefix string
	Limit  int
	Offset int
}

// PeerStatus est le dernier état connu d'une instance pair.
type PeerStatus struct {
	Name          string
	URL           string
	LastSeen      time.Time
	LastError     string
	ArtifactCount int
}

// ReplicationStatus suit la copie d'un artefact depuis un pair.
type ReplicationStatus struct {
	PeerName  string
	Repo      string
	Path      string
	SHA256    string
	Status    string
	Detail    string
	UpdatedAt time.Time
}

// Job est une tâche de maintenance suivie dans l'interface.
type Job struct {
	ID         int64
	Kind       string
	Status     string
	Done       int
	Total      int
	Message    string
	Detail     string
	Actor      string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	FinishedAt time.Time
}
