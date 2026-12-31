package main

import (
	"context"
	"fmt"

	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/localfs"
)

func discoverSharedModels(ctx context.Context, dirs []string, out string) ([]domainbom.ModelDiscovery, error) {
	if len(dirs) > 12 {
		return nil, fmt.Errorf("at most twelve shared model directories are supported")
	}
	var found []domainbom.ModelDiscovery
	for i, dir := range dirs {
		if localfs.Within(dir, out) {
			return nil, fmt.Errorf("model BOM output must be outside the inspected shared directory")
		}
		plan, err := localfs.BuildSharedModels(ctx, dir)
		if err != nil {
			return nil, err
		}
		observation, err := domainbom.DiscoverModels(ctx, plan, fmt.Sprintf("shared-model-%d", i+1))
		if err != nil {
			return nil, err
		}
		found = append(found, observation)
	}
	return found, nil
}
