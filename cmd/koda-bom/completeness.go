package main

import (
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/anchore/syft/syft/sbom"
	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/model"
)

type collectionCompleteness struct {
	PackageLicenses *packageLicenseCoverage `json:"packageLicenses,omitempty"`
	ProcessOwners   *processOwnerCoverage   `json:"processOwners,omitempty"`
	Firmware        *firmwareCoverage       `json:"firmware,omitempty"`
	ModelArtifacts  *modelArtifactCoverage  `json:"modelArtifacts,omitempty"`
}

type packageLicenseCoverage struct {
	CatalogedPackages   int `json:"catalogedPackages"`
	WithLicenseEvidence int `json:"withLicenseEvidence"`
}

type processOwnerCoverage struct {
	ObservedProcesses          int `json:"observedProcesses"`
	ComparableExecutables      int `json:"comparableExecutables"`
	WithExecutablePackageOwner int `json:"withExecutablePackageOwner"`
}

type firmwareCoverage struct {
	ObservedRecords     int `json:"observedRecords"`
	WithVersionEvidence int `json:"withVersionEvidence"`
	WithRecordedSHA256  int `json:"withRecordedSha256"`
}

type modelArtifactCoverage struct {
	DiscoveryScopes int `json:"discoveryScopes"`
	domainbom.ModelArtifactObservations
	DistinctExplicitContentHashes int `json:"distinctExplicitContentHashes"`
}

func hasEvidenceValue(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "unknown", "noassertion", "none", "n/a", "not specified", "not available":
		return false
	}
	return true
}

func packageLicenseCompleteness(inventory *sbom.SBOM) *packageLicenseCoverage {
	coverage := &packageLicenseCoverage{CatalogedPackages: inventory.Artifacts.Packages.PackageCount()}
	for _, p := range inventory.Artifacts.Packages.Sorted() {
		for _, lic := range p.Licenses.ToUnorderedSlice() {
			if hasEvidenceValue(lic.SPDXExpression) || hasEvidenceValue(lic.Value) {
				coverage.WithLicenseEvidence++
				break
			}
		}
	}
	return coverage
}

func processOwnerCompleteness(processes []model.ProcessLink) *processOwnerCoverage {
	coverage := &processOwnerCoverage{ObservedProcesses: len(processes)}
	for _, p := range processes {
		if !p.FilesystemComparable || p.Executable == "" || p.ExecutableDeleted {
			continue
		}
		coverage.ComparableExecutables++
		for _, f := range p.RuntimeFiles {
			if f.Path == p.Executable && !f.Deleted && (f.Package != "" || f.PURL != "") {
				coverage.WithExecutablePackageOwner++
				break
			}
		}
	}
	return coverage
}

func firmwareCompleteness(assets []model.Asset) *firmwareCoverage {
	coverage := &firmwareCoverage{}
	seen := map[string]bool{}
	for _, a := range assets {
		if a.Kind != "firmware" || (a.ID != "" && seen[a.ID]) {
			continue
		}
		seen[a.ID] = true
		coverage.ObservedRecords++
		if hasEvidenceValue(a.Version) || hasEvidenceValue(a.Properties["runningVersion"]) || hasEvidenceValue(a.Properties["storedVersion"]) {
			coverage.WithVersionEvidence++
		}
		if digest, err := hex.DecodeString(a.SHA256); err == nil && len(digest) == 32 {
			coverage.WithRecordedSHA256++
		}
	}
	return coverage
}

func modelArtifactCompleteness(discoveries []domainbom.ModelDiscovery, explicitHashes int) *modelArtifactCoverage {
	coverage := &modelArtifactCoverage{DiscoveryScopes: len(discoveries), DistinctExplicitContentHashes: explicitHashes}
	for _, scope := range discoveries {
		coverage.CandidatePaths += scope.Artifacts.CandidatePaths
		coverage.MetadataObservedPaths += scope.Artifacts.MetadataObservedPaths
		coverage.FullHashPaths += scope.Artifacts.FullHashPaths
		coverage.AuthenticatedCachePaths += scope.Artifacts.AuthenticatedCachePaths
	}
	return coverage
}

// Artifact bindings represent full-file digests, including authenticated
// checkpoints. Supplier declarations can also contain unbound digests.
func explicitModelHashes(raw []byte) int {
	var doc struct {
		Components []struct {
			Type       string
			Properties []struct{ Name, Value string }
			Hashes     []struct{ Alg, Content string }
		}
	}
	if json.Unmarshal(raw, &doc) != nil {
		return 0
	}
	hashes := map[string]bool{}
	for _, c := range doc.Components {
		if c.Type != "machine-learning-model" {
			continue
		}
		for _, p := range c.Properties {
			if p.Name != "koda:domain:artifact-binding" || (p.Value != "sha256-matched" && p.Value != "sha256-calculated") {
				continue
			}
			for _, h := range c.Hashes {
				if digest, err := hex.DecodeString(h.Content); h.Alg == "SHA-256" && err == nil && len(digest) == 32 {
					hashes[strings.ToLower(h.Content)] = true
				}
			}
		}
	}
	return len(hashes)
}
