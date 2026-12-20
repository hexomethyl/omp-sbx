// Package ompsbx embeds the image build contexts, provider profiles and
// engagement templates so the omp-sbx binary is self-contained.
package ompsbx

import "embed"

//go:embed images providers templates
var Assets embed.FS
