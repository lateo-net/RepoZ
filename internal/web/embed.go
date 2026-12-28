// Package web embarque les templates HTML et les fichiers statiques dans le binaire.
package web

import "embed"

// FS contient templates/ et static/.
//
//go:embed templates/*.html static/*
var FS embed.FS
