package rules

import "embed"

// FS contains the built-in YAML rule packs and control mappings.
//
//go:embed *.yaml
var FS embed.FS
