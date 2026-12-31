package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"koda.local/security-sbom-linux/internal/bomset"
	"koda.local/security-sbom-linux/internal/collect"
	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/filehash"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/obom"
)

type domainFlags struct {
	modelPage                                              domainbom.ModelDiscoveryOptions
	sharedModelDirs                                        stringsFlag
	skipSharedModelDiscovery                               bool
	saas, models, weights, provenance, products, modelDirs stringsFlag
	hash                                                   modelHashFlags
	hashOptionsSet                                         bool
	hasher                                                 *filehash.Session
}

func (d *domainFlags) bind(f *flag.FlagSet) {
	f.Var(&d.saas, "saas-evidence", "local OpenAPI 3 JSON or KODA service evidence (repeatable)")
	d.bindModels(f)
	f.Var(&d.provenance, "provenance", "local SLSA v1 build provenance or manufacturing workflow evidence (repeatable)")
	f.Var(&d.products, "provenance-artifact", "local build product for corresponding --provenance, use - for a physical product (repeatable)")
}

func (d *domainFlags) bindModels(f *flag.FlagSet) {
	f.Var(&d.models, "model-evidence", "model declaration for the corresponding --model-artifact (repeatable)")
	f.Var(&d.weights, "model-artifact", "local model artifact to hash in full (repeatable)")
	d.hash.bind(f)
}

func (d domainFlags) set() bool {
	return len(d.saas)+len(d.models)+len(d.weights)+len(d.provenance)+len(d.products)+len(d.modelDirs)+len(d.sharedModelDirs) > 0
}

func (d domainFlags) generate(ctx context.Context, dual bool) (map[string][]byte, error) {
	if !d.set() {
		return nil, nil
	}
	if len(d.models) > 0 && len(d.models) != len(d.weights) {
		return nil, errors.New("--model-evidence requires a corresponding --model-artifact for every declaration")
	}
	if len(d.products) > 0 && len(d.provenance) != len(d.products) {
		return nil, errors.New("--provenance and --provenance-artifact must be paired in order")
	}
	options := domainbom.Options{SaaS: d.saas, Include17: dual, ModelHasher: d.hasher}
	for i, artifact := range d.weights {
		m := domainbom.ModelInput{Artifact: artifact}
		if len(d.models) > 0 && d.models[i] != "-" {
			m.Evidence = d.models[i]
		}
		options.Models = append(options.Models, m)
	}
	for i, source := range d.provenance {
		input := domainbom.ProvenanceInput{Evidence: source}
		if len(d.products) > 0 && d.products[i] != "-" {
			input.Artifact = d.products[i]
		}
		options.Provenance = append(options.Provenance, input)
	}
	return domainbom.Generate(ctx, options)
}

func (d domainFlags) discoverModelDirectories(ctx context.Context, out string) ([]domainbom.ModelDiscovery, error) {
	if len(d.modelDirs) > 12 {
		return nil, errors.New("at most twelve model directories are supported")
	}
	var found []domainbom.ModelDiscovery
	for i, path := range d.modelDirs {
		root, err := localfs.ResolveLocal(path)
		if err != nil {
			return nil, err
		}
		patterns, err := d.hash.excludeInputs(nil, root)
		if err != nil {
			return nil, err
		}
		plan, err := localfs.Build(ctx, root, patterns)
		if err != nil {
			return nil, err
		}
		if localfs.Within(plan.Root, out) {
			return nil, errors.New("model BOM output must be outside the inspected directory")
		}
		scope := ""
		if len(d.modelDirs) > 1 {
			scope = fmt.Sprintf("target-%d", i+1)
		}
		observation, err := domainbom.DiscoverModelsWithOptions(ctx, plan, scope, d.discoveryHasher(), d.modelPage)
		if err != nil {
			return nil, err
		}
		found = append(found, observation)
	}
	return found, nil
}

func writeDomainBOMs(dir string, documents map[string][]byte, generated time.Time, phase string) (err error) {
	var written []string
	defer func() {
		if err != nil {
			for _, name := range written {
				os.Remove(filepath.Join(dir, name))
			}
		}
	}()
	// One timestamp for the whole set keeps the 1.6 and 1.7 companions identical.
	stamp, _ := json.Marshal(generated.UTC().Format(time.RFC3339))
	tools, _ := json.Marshal(map[string]any{"components": []map[string]string{{"type": "application", "name": "koda-bom", "version": version}}})
	for name, document := range documents {
		documentPhase := phase
		if strings.HasPrefix(name, "mbom") { // how a product was made, whatever host holds the evidence
			documentPhase = collect.PhasePostBuild
		}
		if document, err = stampDomainBOM(document, stamp, tools, documentPhase); err != nil {
			return err
		}
		file, createErr := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if createErr != nil {
			return createErr
		}
		written = append(written, name)
		n, writeErr := file.Write(document)
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if n != len(document) {
			return io.ErrShortWrite
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

// RawMessage leaves every other value unchanged (numbers stay exact). Besides the
// generation time and tool, the stamp names the author and lifecycle phase,
// gives the document a serial number and scopes its completeness claim.
func stampDomainBOM(document, stamp, tools []byte, phase string) ([]byte, error) {
	var doc, metadata map[string]json.RawMessage
	if err := json.Unmarshal(document, &doc); err != nil {
		return nil, err
	}
	if raw := doc["metadata"]; len(raw) > 0 {
		if err := json.Unmarshal(raw, &metadata); err != nil {
			return nil, err
		}
	}
	if metadata == nil {
		metadata = map[string]json.RawMessage{}
	}
	metadata["timestamp"], metadata["tools"] = stamp, tools
	if phase != "" {
		metadata["lifecycles"], _ = json.Marshal([]map[string]string{{"phase": phase}})
	}
	if model.SBOMAuthor != "" {
		metadata["authors"], _ = json.Marshal([]map[string]string{{"name": model.SBOMAuthor}})
	}
	doc["metadata"], _ = json.Marshal(metadata)
	// A completeness claim without a subject describes nothing: name the listed
	// components and services. An empty document keeps its unscoped claim.
	var listed []struct {
		Ref string `json:"bom-ref"`
	}
	var refs []string
	for _, field := range []string{"components", "services"} {
		if json.Unmarshal(doc[field], &listed) == nil {
			for _, item := range listed {
				if item.Ref != "" {
					refs = append(refs, item.Ref)
				}
			}
		}
		listed = nil
	}
	var compositions []map[string]json.RawMessage
	if len(refs) > 0 && json.Unmarshal(doc["compositions"], &compositions) == nil {
		for _, c := range compositions {
			if len(c["assemblies"]) == 0 {
				c["assemblies"], _ = json.Marshal(refs)
			}
		}
		doc["compositions"], _ = json.Marshal(compositions)
	}
	// Derived without the specification version: the 1.6 and 1.7 files are one BOM.
	if len(doc["serialNumber"]) == 0 {
		seed := sha256.New()
		for _, field := range []string{"metadata", "components", "services", "dependencies", "formulation"} {
			seed.Write(doc[field])
			seed.Write([]byte{0})
		}
		doc["serialNumber"], _ = json.Marshal(model.BOMSerial(hex.EncodeToString(seed.Sum(nil))))
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	return append(raw, '\n'), err
}

// Each offline command publishes a new directory only after all outputs and hashes exist.
func runBOMCommand(command string, args []string) int {
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	outputDefault := ""
	if command == "ai-bom" {
		outputDefault = defaultOutputDir
	}
	out := flags.String("output-dir", outputDefault, "parent directory for new results")
	dual := flags.Bool("cyclonedx-17", false, cyclonedx17Help)
	timeout := flags.Duration("timeout", 30*time.Minute, "maximum duration, 0 disables the limit")
	var input string
	var domain domainFlags
	if command == "domain-bom" || command == "ai-bom" { // split and merge keep the authors of their sources
		bindAuthor(flags)
	}
	switch command {
	case "bom-split":
		flags.StringVar(&input, "collection", "", "existing KODA collection directory containing sbom.cdx.json")
	case "bom-merge":
		flags.StringVar(&input, "set", "", "directory containing bom-set.json and separate BOMs")
	case "ai-bom":
		domain.bindModels(flags)
		domain.bindSharedModels(flags)
		flags.StringVar(&domain.modelPage.StartAfter, "model-start-after", "", "resume standalone model artifacts after a relative nextCursor in one --model-dir")
		flags.IntVar(&domain.modelPage.MaxModelReads, "model-metadata-read-limit", 0, "metadata read budget for one --model-dir (0 uses default, maximum 262144)")
		flags.Var(&domain.modelDirs, "model-dir", "inspect an installed local model directory (repeatable)")
	case "domain-bom":
		domain.bind(flags)
		flags.Var(&domain.modelDirs, "model-dir", "inspect a local model directory (repeatable)")
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if (domain.modelPage.StartAfter != "" || domain.modelPage.MaxModelReads != 0) && (len(domain.modelDirs) != 1 || len(domain.sharedModelDirs) != 0) {
		fmt.Fprintln(os.Stderr, "model paging requires one local --model-dir and no shared input")
		return 2
	}
	evidenceCommand := command == "domain-bom" || command == "ai-bom"
	if *out == "" || *timeout < 0 || flags.NArg() != 0 || (command == "domain-bom" && !domain.set()) || (!evidenceCommand && input == "") {
		flags.Usage()
		return 2
	}
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	ctx, cancel := scanContext(parent, *timeout)
	defer cancel()
	domain.recordHashOptions(flags)
	stopHashing, err := domain.startHashing(len(domain.modelDirs) != 0 || (command == "ai-bom" && !domain.set()))
	if err != nil {
		fmt.Fprintln(os.Stderr, command+":", err)
		return 2
	}
	defer stopHashing()
	dir, err := publishBOMCommand(ctx, command, input, *out, *dual, domain)
	if err != nil {
		fmt.Fprintln(os.Stderr, command+":", err)
		return 2
	}
	fmt.Println(dir)
	return 0
}

func publishBOMCommand(ctx context.Context, command, input, out string, dual bool, domain domainFlags) (string, error) {
	out, err := localfs.ResolveLocal(out)
	if err != nil {
		return "", err
	}
	if input != "" {
		input, err = localfs.ResolveLocal(input)
		if err != nil {
			return "", err
		}
		st, err := os.Stat(input)
		if err != nil || !st.IsDir() {
			return "", errors.New("source must be a readable local directory")
		}
		if localfs.Within(input, out) {
			return "", errors.New("output must be outside the source directory")
		}
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return "", err
	}
	staging, err := os.MkdirTemp(out, ".koda-"+command+"-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(staging)
	var quality summary
	quality.qualityScope = domainScope(domain, false, false)
	switch command {
	case "bom-split":
		err = splitArchivedBOMs(ctx, input, staging, dual)
	case "bom-merge":
		err = bomset.Merge(ctx, input, staging, dual)
	case "domain-bom", "ai-bom":
		var docs map[string][]byte
		docs, err = domain.generate(ctx, dual)
		if err == nil && (len(domain.modelDirs) > 0 || len(domain.sharedModelDirs) > 0 || (command == "ai-bom" && !domain.set())) {
			if docs == nil {
				docs = map[string][]byte{}
			}
			found, discoverErr := domain.standaloneDiscoveries(ctx, out)
			if discoverErr != nil {
				return "", discoverErr
			}
			for _, d := range found {
				quality.Issues = append(quality.Issues, d.Issues...)
			}
			quality.ModelDiscovery = modelDiscoveryReports(found)
			quality.Completeness = &collectionCompleteness{ModelArtifacts: modelArtifactCompleteness(found, 0)}
			if err = collect.WriteJSON(staging, "model-discovery.json", quality.ModelDiscovery); err != nil {
				return "", err
			}
			err = domainbom.AddDiscoveredModels(ctx, docs, found, dual)
			if err == nil && len(docs["aibom.cdx.json"]) == 0 {
				err = emptyDomainProfile(docs, "aibom", "no model identified in inspected paths", dual)
			}
		}
		if err == nil {
			err = writeDomainBOMs(staging, docs, time.Now(), collect.PhasePostBuild)
		}
	default:
		return "", errors.New("unknown BOM command")
	}
	if err != nil {
		return "", err
	}
	if command == "domain-bom" || command == "ai-bom" {
		quality.Status = collectionStatus(quality.Issues)
		if err = writeQuality(staging, staging, quality); err != nil {
			return "", err
		}
	}
	if err = collect.Checksums(staging); err != nil {
		return "", err
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	final := filepath.Join(out, filepath.Base(staging)[1:])
	if _, err = os.Lstat(final); !os.IsNotExist(err) {
		return "", errors.New("result path already exists or is inaccessible")
	}
	if err = os.Rename(staging, final); err != nil {
		return "", err
	}
	return final, nil
}

// Recover the OBOM for older live-host archives. Directory and image scans have no live graph.
func splitArchivedBOMs(ctx context.Context, input, staging string, dual bool) error {
	if _, err := os.Lstat(filepath.Join(input, "obom.cdx.json")); err == nil {
		return bomset.Split(ctx, input, staging, dual)
	} else if !os.IsNotExist(err) {
		return err
	}
	live, err := obom.ArchiveHasRuntime(input)
	if err != nil {
		return err
	}
	if !live {
		return bomset.Split(ctx, input, staging, dual)
	}
	operations, err := os.MkdirTemp(staging, ".operations-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(operations)
	if err = obom.Write(ctx, input, operations, dual); err != nil {
		return err
	}
	if err = collect.Checksums(operations); err != nil {
		return err
	}
	return bomset.Split(ctx, input, staging, dual, operations)
}

// Absence of inventory evidence leaves coverage unknown. Each domain receives a
// real, explicitly scoped CycloneDX document, even on hosts with no such evidence.
func completeDomainProfiles(docs map[string][]byte, dual bool) error {
	modelReason := "no model identified in admitted scan paths or supplied evidence"
	serviceReason := "no service inventory, OpenAPI evidence or proxy backend declaration found"
	for _, p := range []struct{ kind, reason string }{
		{"aibom", modelReason},
		{"saasbom", serviceReason},
		{"mbom", "no manufacturing or build provenance identified in scope"},
	} {
		if _, exists := docs[p.kind+".cdx.json"]; !exists {
			if err := emptyDomainProfile(docs, p.kind, p.reason, dual); err != nil {
				return err
			}
		}
	}
	return nil
}

func emptyDomainProfile(docs map[string][]byte, kind, reason string, dual bool) error {
	props := []map[string]string{
		{"name": "koda:domain:kind", "value": kind}, {"name": "koda:domain:status", "value": "no-evidence"}, {"name": "koda:domain:coverage", "value": reason},
	}
	doc := map[string]any{"bomFormat": "CycloneDX", "version": 1, "metadata": map[string]any{"properties": props}, "compositions": []map[string]string{{"aggregate": "unknown"}}}
	versions := []string{"1.6"}
	if dual {
		versions = append(versions, "1.7")
	}
	for _, v := range versions {
		doc["specVersion"] = v
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		name := kind + ".cdx.json"
		if v == "1.7" {
			name = kind + ".cdx-1.7.json"
		}
		docs[name] = append(raw, '\n')
	}
	return nil
}

// Stage the split set, merged graph and extended checksum manifest together.
// Reuse the already verified hashes of the primary inventory, which may be multi-GB.
func splitScanBOMs(ctx context.Context, dir string, dual bool, report summary) (err error) {
	stage, err := os.MkdirTemp(dir, ".bom-products-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	set := filepath.Join(stage, "boms")
	if err = os.Mkdir(set, 0700); err != nil {
		return err
	}
	if err = bomset.Split(ctx, dir, set, dual); err != nil {
		return err
	}
	if err = collect.Checksums(set); err != nil {
		return err
	}
	if err = bomset.Merge(ctx, set, stage, dual); err != nil {
		return err
	}
	if err = writeQuality(stage, set, report); err != nil {
		return err
	}
	if err = collect.Checksums(stage); err != nil {
		return err
	}
	readSums := func(dir string) ([]string, error) {
		b, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
		if err != nil {
			return nil, err
		}
		return strings.Split(strings.TrimSpace(string(b)), "\n"), nil
	}
	existing, err := readSums(dir)
	if err != nil {
		return err
	}
	extra, err := readSums(stage)
	if err != nil {
		return err
	}
	lines := append(existing, extra...)
	sort.Strings(lines)
	sumFile := filepath.Join(stage, "root-checksums")
	if err = os.WriteFile(sumFile, []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		return err
	}
	names := []string{"boms", "bom.cdx.json", "collection-quality.json", "collection-quality.html"}
	if dual {
		names = append(names, "bom.cdx-1.7.json")
	}
	var published []string
	defer func() {
		if err != nil {
			for _, path := range published {
				os.RemoveAll(path)
			}
		}
	}()
	for _, name := range names {
		if err = ctx.Err(); err != nil {
			return err
		}
		target := filepath.Join(dir, name)
		if _, statErr := os.Lstat(target); !os.IsNotExist(statErr) {
			return errors.New("BOM output already exists or is inaccessible")
		}
		if err = os.Rename(filepath.Join(stage, name), target); err != nil {
			return err
		}
		published = append(published, target)
	}
	return os.Rename(sumFile, filepath.Join(dir, "SHA256SUMS"))
}

// linkManufacturingBOM points the inventory at the manufacturing BOM written
// beside it, with a CycloneDX BOM-Link in an external reference of type formulation.
func linkManufacturingBOM(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, "mbom.cdx.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var mbom struct {
		SerialNumber string
		Formulation  []json.RawMessage
	}
	if err = json.Unmarshal(raw, &mbom); err != nil {
		return err
	}
	id, ok := strings.CutPrefix(mbom.SerialNumber, "urn:uuid:")
	if !ok || len(mbom.Formulation) == 0 {
		return nil
	}
	link := map[string]string{"type": "formulation", "url": "urn:cdx:" + id + "/1", "comment": "mbom.cdx.json in this collection"}
	for _, name := range []string{"sbom.cdx.json", collect.CycloneDX17Filename} {
		path := filepath.Join(dir, name)
		raw, err = os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		var doc map[string]json.RawMessage
		if err = json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		var references []json.RawMessage
		_ = json.Unmarshal(doc["externalReferences"], &references)
		encoded, _ := json.Marshal(link)
		doc["externalReferences"], _ = json.Marshal(append(references, encoded))
		if raw, err = json.MarshalIndent(doc, "", "  "); err != nil {
			return err
		}
		if err = os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
			return err
		}
	}
	return nil
}
