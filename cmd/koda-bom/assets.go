package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"koda.local/security-sbom-linux/internal/assetimport"
	"koda.local/security-sbom-linux/internal/collect"
	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/obom"
	"koda.local/security-sbom-linux/internal/platforminventory"
)

func loadAssetEvidence(ctx context.Context, paths []string) ([]model.Asset, []model.Issue, error) {
	assets := []model.Asset{}
	issues := []model.Issue{}
	seen := map[string]model.Asset{}
	if len(paths) > 8 {
		return nil, nil, errors.New("at most eight asset evidence files are supported")
	}
	for i, path := range paths {
		found, limitations, err := assetimport.Load(ctx, path)
		if err != nil {
			return nil, nil, fmt.Errorf("asset evidence input %d: %w", i+1, err)
		}
		issues = append(issues, limitations...)
		for _, a := range found {
			if previous, ok := seen[a.ID]; ok {
				if !reflect.DeepEqual(previous, a) {
					return nil, nil, errors.New("asset evidence has conflicting observation identifiers")
				}
				continue
			}
			if len(assets) >= 8192 {
				return nil, nil, errors.New("combined asset evidence exceeds 8192 observations")
			}
			seen[a.ID] = a
			assets = append(assets, a)
		}
	}
	return assets, issues, nil
}

func writeAssets(dir string, assets []model.Asset) error {
	return collect.WriteJSON(dir, "assets.json", struct {
		Schema string        `json:"schema"`
		Assets []model.Asset `json:"assets"`
	}{Schema: "koda-asset-observations-v1", Assets: assets})
}

func appendHardwareSettings(snapshot *model.Context, assets []model.Asset) {
	for _, a := range assets {
		if a.Source != "sys/firmware/efi" || a.Properties["observationScope"] == "container-visible" {
			continue
		}
		for _, key := range []string{"secureBoot", "setupMode"} {
			if value := a.Properties[key]; value == "true" || value == "false" {
				snapshot.Settings = append(snapshot.Settings, model.Setting{Product: "UEFI", Name: key, Value: value, Path: a.Source, State: "observed"})
			}
		}
	}
}

func importAssetEvidence(args []string) int {
	return exportInventory(args, false)
}

type assetInventoryOptions struct {
	inputs                                                    stringsFlag
	output, format                                            string
	cyclonedx17, separateBOMs                                 bool
	domain                                                    domainFlags
	nativeDiscovery, skipModelDiscovery, skipServiceDiscovery bool
}

func exportInventory(args []string, native bool) int {
	command := "asset-import"
	outputDefault := ""
	if native {
		command = "platform-inventory"
		outputDefault = defaultOutputDir
	}
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	var options assetInventoryOptions
	flags.Var(&options.inputs, "asset-evidence", "local report path (repeatable)")
	flags.StringVar(&options.output, "output-dir", outputDefault, "parent directory for new results")
	flags.StringVar(&options.format, "format", "both", "both, cyclonedx, spdx")
	flags.BoolVar(&options.cyclonedx17, "cyclonedx-17", false, cyclonedx17Help)
	timeout := flags.Duration("timeout", 30*time.Minute, "maximum collection time, 0 disables the limit")
	if native {
		flags.BoolVar(&options.separateBOMs, "separate-boms", true, "write individual CycloneDX documents in boms/ and a merged bom.cdx.json")
		options.domain.bind(flags)
		flags.BoolVar(&options.skipModelDiscovery, "skip-model-discovery", false, "skip automatic local model store discovery")
		flags.BoolVar(&options.skipServiceDiscovery, "skip-service-discovery", false, "skip automatic local service discovery")
		flags.Var(&options.domain.modelDirs, "model-dir", "inspect an explicitly supplied local model directory (repeatable)")
	}
	bindAuthor(flags)
	if err := flags.Parse(args); err != nil {
		if native && errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || (!native && len(options.inputs) == 0) || options.output == "" ||
		!slices.Contains([]string{"both", "cyclonedx", "spdx"}, options.format) || *timeout < 0 {
		return 2
	}
	if !validCycloneDXSelection(options.format, options.cyclonedx17) {
		return 2
	}
	if native {
		options.domain.recordHashOptions(flags)
		if options.format == "spdx" {
			explicitSeparate := false
			flags.Visit(func(f *flag.Flag) { explicitSeparate = explicitSeparate || f.Name == "separate-boms" })
			options.separateBOMs = explicitSeparate && options.separateBOMs
			if options.separateBOMs || options.domain.set() || options.domain.hashOptionsSet {
				fmt.Fprintln(os.Stderr, "separate BOMs and domain evidence require CycloneDX output")
				return 2
			}
		}
		stopHashing, err := options.domain.startHashing(len(options.domain.modelDirs) > 0 || (!options.skipModelDiscovery && options.format != "spdx"))
		if err != nil {
			fmt.Fprintln(os.Stderr, "model hashing:", err)
			return 2
		}
		defer stopHashing()
		collect.DisableHTTP()
	}
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := scanContext(parent, *timeout)
	defer cancel()
	dir, status, err := exportAssetEvidence(ctx, options, native)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	fmt.Println(dir)
	if status == "partial" {
		return 3
	}
	return 0
}

func exportAssetEvidence(ctx context.Context, options assetInventoryOptions, native bool) (string, string, error) {
	start := time.Now().UTC()
	assets, issues, err := loadAssetEvidence(ctx, options.inputs)
	if err != nil {
		return "", "", err
	}
	options.nativeDiscovery = native
	var operations *platforminventory.RuntimeEvidence
	if native {
		observed, limitations, err := platforminventory.Collect(ctx)
		if err != nil {
			return "", "", err
		}
		certificates, runtimeEvidence, runtimeIssues := platforminventory.CollectRuntime(ctx)
		assets = append(assets, observed...)
		assets = append(assets, certificates...)
		issues = append(issues, limitations...)
		issues = append(issues, runtimeIssues...)
		operations = &runtimeEvidence
	}
	return publishAssetInventory(ctx, options, start, assets, issues, operations)
}

func publishAssetInventory(ctx context.Context, options assetInventoryOptions, start time.Time, assets []model.Asset, issues []model.Issue, operations *platforminventory.RuntimeEvidence) (string, string, error) {
	label := "external asset evidence"
	collector := "asset-import"
	prefix := "koda-sbom-assets-"
	limits := []string{"Imported reports are observations and may be incomplete or stale."}
	if operations != nil {
		label = "native platform evidence"
		collector = "platform-inventory"
		prefix = "." + prefix
		limits = append(limits, "Native inventory is limited to platform observations and explicitly supplied evidence.")
	}
	if len(assets) == 0 {
		issues = append(issues, model.Issue{Collector: collector, Code: "no_asset_evidence", Status: "incomplete", Message: "no components observed"})
	}
	out, err := localfs.ResolveLocal(options.output)
	if err != nil {
		return "", "", err
	}
	docs, discoveries, serviceIssues, err := options.collectDomainProfiles(ctx, out)
	if err != nil {
		return "", "", err
	}
	issues = append(issues, serviceIssues...)
	for _, found := range discoveries {
		issues = append(issues, found.Issues...)
	}
	if err := os.MkdirAll(out, 0700); err != nil {
		return "", "", err
	}
	dir, err := os.MkdirTemp(out, prefix+start.Format("20060102T150405Z")+"-")
	if err != nil {
		return "", "", err
	}
	complete := false
	defer func() {
		if !complete {
			os.RemoveAll(dir)
		}
	}()
	origin := sourceInfo{Type: "filesystem", Path: label}
	tool, toolIssues := collectionToolInfo(ctx)
	issues = append(issues, toolIssues...)
	status := collectionStatus(issues)
	coverage := collect.NewCollectionCoverage(status, origin.Type, len(assets), 0, 0, issues)
	inventory := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()},
		Source:     source.Description{Name: "local-filesystem", Metadata: source.DirectoryMetadata{Path: "."}},
		Descriptor: sbom.Descriptor{Name: "koda-bom", Version: version}}
	if err := collect.WriteSBOMsWithAssets(ctx, dir, options.format, inventory, status == "partial", &coverage, assets, options.cyclonedx17, collect.PhaseOperations); err != nil {
		return "", "", err
	}
	if err := writeAssets(dir, assets); err != nil {
		return "", "", err
	}
	report := summary{Schema: "koda-sbom-collection-v1", Status: status, Source: origin,
		Tool: tool, StartedAt: start.Format(time.RFC3339), FinishedAt: time.Now().UTC().Format(time.RFC3339), AssetCount: len(assets), Issues: issues,
		Completeness: &collectionCompleteness{Firmware: firmwareCompleteness(assets)}, Limitations: limits}
	if operations != nil {
		if options.separateBOMs || len(docs["aibom.cdx.json"]) > 0 {
			report.ModelDiscovery = modelDiscoveryReports(discoveries)
			report.Completeness.ModelArtifacts = modelArtifactCompleteness(discoveries, explicitModelHashes(docs["aibom.cdx.json"]))
		}
		if err := writePlatformInventory(ctx, dir, *operations, options, report, docs, start); err != nil {
			return "", "", err
		}
	}
	if err := collect.WriteJSON(dir, "collection.json", report); err != nil {
		return "", "", err
	}
	if err := collect.Checksums(dir); err != nil {
		return "", "", err
	}
	if options.separateBOMs {
		report.qualityScope = domainScope(options.domain, options.nativeDiscovery && !options.skipServiceDiscovery, false)
		if err := splitScanBOMs(ctx, dir, options.cyclonedx17, report); err != nil {
			return "", "", err
		}
	}
	if operations != nil {
		if err := ctx.Err(); err != nil {
			return "", "", err
		}
		final := filepath.Join(out, strings.TrimPrefix(filepath.Base(dir), "."))
		if _, err := os.Lstat(final); !os.IsNotExist(err) {
			return "", "", errors.New("result path already exists or is inaccessible")
		}
		if err := os.Rename(dir, final); err != nil {
			return "", "", err
		}
		dir = final
	}
	complete = true
	return dir, status, nil
}

func (options assetInventoryOptions) collectDomainProfiles(ctx context.Context, out string) (map[string][]byte, []domainbom.ModelDiscovery, []model.Issue, error) {
	docs, err := options.domain.generate(ctx, options.cyclonedx17)
	if err != nil {
		return nil, nil, nil, err
	}
	discoveries, err := options.discoverNativeModelDirectories(ctx, out)
	if err != nil {
		return nil, nil, nil, err
	}
	if docs == nil {
		docs = map[string][]byte{}
	}
	var serviceIssues []model.Issue
	if options.nativeDiscovery && !options.skipServiceDiscovery && options.format != "spdx" {
		serviceIssues, err = discoverNativeServices(ctx, docs, options.cyclonedx17)
		if err != nil {
			return nil, nil, nil, err
		}
	}
	if len(discoveries) > 0 {
		if err := domainbom.AddDiscoveredModels(ctx, docs, discoveries, options.cyclonedx17); err != nil {
			return nil, nil, nil, err
		}
		if len(docs["aibom.cdx.json"]) == 0 {
			if err := emptyDomainProfile(docs, "aibom", "no model identified in inspected model directories", options.cyclonedx17); err != nil {
				return nil, nil, nil, err
			}
		}
	}
	if options.separateBOMs {
		if err := completeDomainProfiles(docs, options.cyclonedx17); err != nil {
			return nil, nil, nil, err
		}
	}
	return docs, discoveries, serviceIssues, nil
}

func writePlatformInventory(ctx context.Context, dir string, operations platforminventory.RuntimeEvidence, options assetInventoryOptions, report summary, docs map[string][]byte, start time.Time) error {
	if err := collect.WriteJSON(dir, "platform-inventory.json", operations); err != nil {
		return err
	}
	if err := collect.AnnotateSBOMs(dir, [][2]string{{"koda:platform:inventory", operations.Platform}}, nil, collect.IntegrityResult{}); err != nil {
		return err
	}
	if options.format == "spdx" {
		return nil
	}
	if err := obom.WriteNative(ctx, dir, operations, report.StartedAt, report.Tool.Version, report.Status, options.cyclonedx17); err != nil {
		return err
	}
	if err := writeDomainBOMs(dir, docs, start, collect.PhaseOperations); err != nil {
		return err
	}
	return linkManufacturingBOM(dir)
}
