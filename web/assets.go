// Package webassets embeds the same frontend used by the standalone website.
// Build web/dist with npm run build before compiling Go binaries.
package webassets

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var assets embed.FS

func Files() (fs.FS, error) { return fs.Sub(assets, "dist") }
