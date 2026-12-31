//go:build !linux

package hostcontext

import (
	"context"
	"koda.local/security-sbom-linux/internal/model"
)

func ModelProcesses(context.Context, []string) ([]model.ProcessLink, []model.Issue) { return nil, nil }
