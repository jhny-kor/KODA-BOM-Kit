package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/model"
)

func TestCollectionCompletenessCountsOnlyScopedObservations(t *testing.T) {
	licensed := pkg.Package{Name: "licensed", Version: "1", Licenses: pkg.NewLicenseSet(pkg.License{SPDXExpression: "MIT"}, pkg.License{Value: "BSD-3-Clause"})}
	placeholder := pkg.Package{Name: "placeholder", Version: "1", Licenses: pkg.NewLicenseSet(pkg.License{Value: "NOASSERTION"})}
	unknown := pkg.Package{Name: "unknown", Version: "1"}
	for _, p := range []*pkg.Package{&licensed, &placeholder, &unknown} {
		p.SetID()
	}
	bom := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(licensed, placeholder, unknown)}}
	if got := packageLicenseCompleteness(bom); got.CatalogedPackages != 3 || got.WithLicenseEvidence != 1 {
		t.Fatalf("license completeness: %+v", got)
	}

	owners := processOwnerCompleteness([]model.ProcessLink{
		{PID: 1, Executable: "usr/bin/job", FilesystemComparable: true, RuntimeFiles: []model.RuntimeFile{{Path: "usr/bin/job", Package: "job"}, {Path: "usr/bin/job", Package: "job"}}},
		{PID: 2, Executable: "usr/bin/job", FilesystemComparable: true, RuntimeFiles: []model.RuntimeFile{{Path: "usr/lib/job.so", Package: "library"}}},
		{PID: 3, Executable: "usr/bin/job", RuntimeFiles: []model.RuntimeFile{{Path: "usr/bin/job", Package: "job"}}},
		{PID: 4, Executable: "usr/bin/job", FilesystemComparable: true, ExecutableDeleted: true, RuntimeFiles: []model.RuntimeFile{{Path: "usr/bin/job", Package: "job"}}},
		{PID: 5, Executable: "usr/bin/job", FilesystemComparable: true, RuntimeFiles: []model.RuntimeFile{{Path: "usr/bin/job", Package: "job", Deleted: true}}},
	})
	if owners.ObservedProcesses != 5 || owners.ComparableExecutables != 3 || owners.WithExecutablePackageOwner != 1 {
		t.Fatalf("process owner completeness: %+v", owners)
	}

	sum := strings.Repeat("ab", 32)
	firmware := firmwareCompleteness([]model.Asset{
		{Kind: "firmware", ID: "one", Version: "2.0", Properties: map[string]string{"evidenceSHA256": sum}},
		{Kind: "firmware", ID: "one", Version: "2.0"},
		{Kind: "firmware", ID: "two", Version: "unknown", SHA256: sum},
		{Kind: "firmware", ID: "three", Properties: map[string]string{"runningVersion": "3.0"}},
		{Kind: "device", ID: "four", Version: "1.0", SHA256: sum},
	})
	if firmware.ObservedRecords != 3 || firmware.WithVersionEvidence != 2 || firmware.WithRecordedSHA256 != 1 {
		t.Fatalf("firmware completeness: %+v", firmware)
	}

	modelDoc := []byte(fmt.Sprintf(`{"components":[
		{"type":"machine-learning-model","hashes":[{"alg":"SHA-256","content":%q}],"properties":[{"name":"koda:domain:artifact-binding","value":"sha256-matched"}]},
		{"type":"machine-learning-model","hashes":[{"alg":"SHA-256","content":%q}],"properties":[{"name":"koda:domain:artifact-binding","value":"sha256-calculated"}]},
		{"type":"machine-learning-model","hashes":[{"alg":"SHA-256","content":%q}],"properties":[{"name":"koda:domain:weight-digest","value":"not-collected"}]}
	]}`, sum, sum, strings.Repeat("cd", 32)))
	models := modelArtifactCompleteness([]domainbom.ModelDiscovery{
		{Artifacts: domainbom.ModelArtifactObservations{CandidatePaths: 3, MetadataObservedPaths: 1}},
		{Artifacts: domainbom.ModelArtifactObservations{CandidatePaths: 2, MetadataObservedPaths: 2}},
	}, explicitModelHashes(modelDoc))
	if models.DiscoveryScopes != 2 || models.CandidatePaths != 5 || models.MetadataObservedPaths != 3 || models.DistinctExplicitContentHashes != 1 {
		t.Fatalf("model artifact completeness: %+v", models)
	}
}
