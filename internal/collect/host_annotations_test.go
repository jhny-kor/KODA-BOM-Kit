package collect

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
	"koda.local/security-sbom-linux/internal/model"
)

func TestAnnotateSBOMsAddsHostIdentityAndListeningSockets(t *testing.T) {
	const purl = "pkg:deb/debian/nginx@1.22.1-9?arch=amd64"
	p := pkg.Package{Name: "nginx", Version: "1.22.1-9", Type: pkg.DebPkg, PURL: purl}
	p.SetID()
	s := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(p)},
		Source:     source.Description{ID: "fixture", Name: "fixture", Metadata: source.DirectoryMetadata{Path: "."}},
		Descriptor: sbom.Descriptor{Name: "koda-sbom", Version: "test"}}
	dir := t.TempDir()
	if err := WriteSBOMsWithAssets(context.Background(), dir, "both", s, false, nil, nil, true, PhaseOperations); err != nil {
		t.Fatal(err)
	}
	public := model.Socket{Protocol: "tcp6", Address: "::", Port: 443, BindScope: "all-interfaces"}
	local := model.Socket{Protocol: "tcp", Address: "127.0.0.1", Port: 8080, BindScope: "loopback"}
	runtime := model.Context{ProcessLinks: []model.ProcessLink{
		{PID: 10, Executable: "usr/sbin/nginx", FilesystemComparable: true, ListeningSockets: []model.Socket{local, public},
			RuntimeFiles: []model.RuntimeFile{{Path: "usr/lib/libssl.so.3", PURL: "pkg:deb/debian/libssl3@3.0"}, {Path: "usr/sbin/nginx", PURL: purl}}},
		{PID: 11, Executable: "usr/sbin/nginx", FilesystemComparable: true, ListeningSockets: []model.Socket{public},
			RuntimeFiles: []model.RuntimeFile{{Path: "usr/sbin/nginx", PURL: purl}}},
		{PID: 12, Executable: "usr/bin/other", ListeningSockets: []model.Socket{public},
			RuntimeFiles: []model.RuntimeFile{{Path: "usr/bin/other", PURL: "pkg:deb/debian/other@1"}}},
	}}
	exposure := ListeningByPURL(runtime)
	if len(exposure) != 1 || len(exposure[purl]) != 2 {
		t.Fatalf("only the comparable executable owner should be linked once per socket: %+v", exposure)
	}
	host := model.HostIdentity{AssetTag: "web-01", MachineIDSHA256: "ab"}
	integrity := IntegrityResult{
		Packages: []PackageIntegrityCoverage{{ID: p.ID(), TargetFiles: 1, CheckedFiles: 1}},
		hashes:   []fileHash{{id: p.ID(), path: "usr/sbin/nginx", sha256: "ab12"}},
	}
	if err := AnnotateSBOMs(dir, HostProperties(host), exposure.Properties(), integrity); err != nil {
		t.Fatal(err)
	}
	type property struct{ Name, Value string }
	for _, name := range []string{"sbom.cdx.json", CycloneDX17Filename} {
		var cdx struct {
			Metadata   struct{ Properties []property }
			Components []struct {
				PURL       string
				Properties []property
			}
		}
		readJSON(t, filepath.Join(dir, name), &cdx)
		if !slices.Contains(cdx.Metadata.Properties, property{"koda:host:asset-tag", "web-01"}) ||
			!slices.Contains(cdx.Metadata.Properties, property{"koda:host:machine-id-sha256", "ab"}) {
			t.Fatalf("%s: host identity missing: %+v", name, cdx.Metadata.Properties)
		}
		props := cdx.Components[0].Properties
		if !slices.Contains(props, property{RuntimeBindScopeProperty, "all-interfaces"}) ||
			!slices.Contains(props, property{RuntimeListeningProperty, "tcp6/[::]:443 (all-interfaces)"}) ||
			!slices.Contains(props, property{RuntimeListeningProperty, "tcp/127.0.0.1:8080 (loopback)"}) {
			t.Fatalf("%s: runtime exposure missing: %+v", name, props)
		}
		// The installed file's hash is recorded, so the hash is no longer unknown.
		if !slices.Contains(props, property{IntegrityHashProperty, "ab12  /usr/sbin/nginx"}) {
			t.Fatalf("%s: file hash missing: %+v", name, props)
		}
		for _, p := range props {
			if p.Name == UnknownProperty && (strings.Contains(p.Value, "hash") || !strings.Contains(p.Value, "license")) {
				t.Fatalf("%s: unknown statement %q", name, p.Value)
			}
		}
	}
	var spdx struct {
		Annotations []struct{ Annotator, AnnotationType, AnnotationDate, Comment string }
		Packages    []struct {
			Annotations []struct{ Comment string }
		}
	}
	readJSON(t, filepath.Join(dir, "sbom.spdx.json"), &spdx)
	if len(spdx.Annotations) != 2 || spdx.Annotations[0].Comment != "koda:host:asset-tag web-01" || spdx.Annotations[0].AnnotationDate == "" {
		t.Fatalf("SPDX document annotations: %+v", spdx.Annotations)
	}
	found := false
	for _, item := range spdx.Packages {
		for _, a := range item.Annotations {
			found = found || a.Comment == RuntimeListeningProperty+" tcp6/[::]:443 (all-interfaces)"
		}
	}
	if !found {
		t.Fatalf("SPDX package annotation missing: %+v", spdx.Packages)
	}
}

func TestAnnotateSBOMsWithoutDataLeavesFilesUnchanged(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sbom.cdx.json"), []byte("not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := AnnotateSBOMs(dir, nil, nil, IntegrityResult{}); err != nil {
		t.Fatal(err)
	}
}

func readJSON(t *testing.T, p string, v any) {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrityAnnotationsKeepPartialHashUnknownByOccurrence(t *testing.T) {
	const purl = "pkg:deb/debian/example@1"
	one := pkg.Package{Name: "example", Version: "1", Type: pkg.DebPkg, PURL: purl}
	two := one
	// These are separate package observations with the same public PURL.
	one.OverrideID("1111111111111111")
	two.OverrideID("2222222222222222")
	inventory := &sbom.SBOM{
		Artifacts:  sbom.Artifacts{Packages: pkg.NewCollection(one, two)},
		Source:     source.Description{ID: "fixture", Name: "fixture", Metadata: source.DirectoryMetadata{Path: "."}},
		Descriptor: sbom.Descriptor{Name: "koda-sbom", Version: "test"},
	}
	dir := t.TempDir()
	if err := WriteSBOMsWithAssets(context.Background(), dir, "both", inventory, true, nil, nil, true, PhaseOperations); err != nil {
		t.Fatal(err)
	}
	integrity := IntegrityResult{
		Packages: []PackageIntegrityCoverage{
			{ID: one.ID(), TargetFiles: 1, CheckedFiles: 1},
			{ID: two.ID(), TargetFiles: 2, CheckedFiles: 1, MissingFiles: 1},
		},
		hashes: []fileHash{
			{id: one.ID(), path: "usr/bin/one", sha256: "aaaa"},
			{id: two.ID(), path: "usr/bin/two", sha256: "bbbb"},
		},
	}
	if err := AnnotateSBOMs(dir, nil, nil, integrity); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sbom.cdx.json", CycloneDX17Filename} {
		var cdx struct {
			Components []struct {
				Ref        string `json:"bom-ref"`
				Properties []namedValue
			}
		}
		readJSON(t, filepath.Join(dir, name), &cdx)
		if len(cdx.Components) != 2 {
			t.Fatalf("%s: got %d packages", name, len(cdx.Components))
		}
		for _, c := range cdx.Components {
			second := strings.Contains(c.Ref, string(two.ID()))
			pair := namedValue{IntegrityHashProperty, "aaaa  /usr/bin/one"}
			if second {
				pair.Value = "bbbb  /usr/bin/two"
			}
			hashCount, unknown := 0, false
			for _, p := range c.Properties {
				if p.Name == IntegrityHashProperty {
					hashCount++
				}
				unknown = unknown || p.Name == UnknownProperty && slices.Contains(strings.Split(p.Value, ","), "hash")
			}
			if hashCount != 1 || unknown != second || !slices.Contains(c.Properties, pair) {
				t.Fatalf("%s: incorrect coverage for %s: %+v", name, c.Ref, c.Properties)
			}
		}
	}
	var spdx struct {
		Packages []struct {
			SPDXID      string
			Annotations []spdxAnnotation
		}
	}
	readJSON(t, filepath.Join(dir, "sbom.spdx.json"), &spdx)
	matches := 0
	for _, p := range spdx.Packages {
		if strings.HasSuffix(p.SPDXID, string(one.ID())) && len(p.Annotations) == 1 && p.Annotations[0].Comment == IntegrityHashProperty+" aaaa  /usr/bin/one" ||
			strings.HasSuffix(p.SPDXID, string(two.ID())) && len(p.Annotations) == 1 && p.Annotations[0].Comment == IntegrityHashProperty+" bbbb  /usr/bin/two" {
			matches++
		}
	}
	if matches != 2 {
		t.Fatalf("SPDX occurrence annotations: %+v", spdx.Packages)
	}
}
