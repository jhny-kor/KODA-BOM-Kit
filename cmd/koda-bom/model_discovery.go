package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"runtime"

	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/hostcontext"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

// Keep the roots separate so an incomplete cache cannot be masked by a
// successful model discovery elsewhere. Never include absolute input paths.
type discoveryReport struct {
	Scope       string                              `json:"scope"`
	Diagnostics domainbom.ModelDiagnostics          `json:"diagnostics"`
	Artifacts   domainbom.ModelArtifactObservations `json:"artifacts"`
	Issues      []model.Issue                       `json:"issues,omitempty"`
}

func modelDiscoveryReports(discoveries []domainbom.ModelDiscovery) []discoveryReport {
	reports := make([]discoveryReport, 0, len(discoveries))
	for _, d := range discoveries {
		scope := d.Scope
		if scope == "" {
			scope = "scan-root"
		}
		reports = append(reports, discoveryReport{Scope: scope, Diagnostics: d.Diagnostics, Artifacts: d.Artifacts, Issues: d.Issues})
	}
	return reports
}

func (d *domainFlags) bindSharedModels(flags *flag.FlagSet) {
	if runtime.GOOS == "linux" {
		flags.BoolVar(&d.skipSharedModelDiscovery, "skip-shared-model-discovery", false, "skip automatic model metadata discovery on mounted Linux shares")
		flags.Var(&d.sharedModelDirs, "shared-model-dir", "inspect model metadata under an explicitly allowed mounted shared directory (repeatable, Linux only)")
	}
}

func (d domainFlags) standaloneDiscoveries(ctx context.Context, out string) ([]domainbom.ModelDiscovery, error) {
	if len(d.modelDirs) > 0 || len(d.sharedModelDirs) > 0 {
		local, err := d.discoverModelDirectories(ctx, out)
		if err != nil {
			return nil, err
		}
		if len(d.sharedModelDirs) == 0 {
			return local, nil
		}
		shared, err := discoverSharedModels(ctx, d.sharedModelDirs, out)
		return append(local, shared...), err
	}
	switch runtime.GOOS {
	case "windows", "darwin":
		options := assetInventoryOptions{nativeDiscovery: true, domain: d}
		return options.discoverNativeModelDirectories(ctx, out)
	case "linux":
		temp, err := localfs.ResolveLocal(os.TempDir())
		if err != nil {
			return nil, err
		}
		if out == "/" || temp == "/" {
			return nil, errors.New("automatic model discovery requires output and temporary directories below /")
		}
		patterns := excludeScanPath(nil, "/", out)
		patterns = excludeScanPath(patterns, "/", temp)
		patterns, err = d.hash.excludeInputs(patterns, "/")
		if err != nil {
			return nil, err
		}
		plan, err := localfs.Build(ctx, "/", patterns)
		if err != nil {
			return nil, err
		}
		host, err := domainbom.DiscoverModelsWithHashes(ctx, plan, "", d.discoveryHasher())
		if err != nil {
			return nil, err
		}
		if len(plan.Issues) > 0 {
			host.Issues = append(host.Issues, model.Issue{Collector: "ai-models", Status: "incomplete", Code: "model_filesystem_partial", Message: "Some host files could not be inspected during preflight"})
		}
		volumes, issues := scanVolumeModels(ctx, localfs.DefaultMaxFiles, patterns, d)
		host.Issues = append(host.Issues, issues...)
		found := append([]domainbom.ModelDiscovery{host}, volumes...)
		denied, err := localfs.RemoteMounts()
		if err != nil {
			return nil, err
		}
		denied = append(denied, out, temp)
		denied = append(denied, d.hash.protectedPaths...)
		links, procIssues := hostcontext.ModelProcesses(ctx, denied)
		found[0].Issues = append(found[0].Issues, procIssues...)
		shared, err := d.hostSharedModels(ctx, out, true)
		if err != nil {
			return nil, err
		}
		return associateRuntimeModels(append(found, shared...), links), ctx.Err()
	default:
		return nil, errors.New("automatic model discovery requires Linux, macOS or Windows")
	}
}
