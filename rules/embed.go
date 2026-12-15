package rules

import "embed"

//go:embed sigma/agentir/*.yml
var EmbeddedSigmaFS embed.FS
