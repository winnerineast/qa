package assets

import "embed"

//go:embed static/*
var staticFS embed.FS

// HasFS reports true when embedded assets exist.
func HasFS() bool {
	_, err := staticFS.ReadDir("static")
	return err == nil
}
