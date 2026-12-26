package bomset

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	syftsource "github.com/anchore/syft/syft/source"
	"koda.local/security-sbom-linux/internal/collect"
	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/obom"
)

func TestServiceCryptoEvidenceSurvivesSplitMerge(t *testing.T) {
	ctx := context.Background()
	in, projected, merged := t.TempDir(), t.TempDir(), t.TempDir()
	cert := func(id string) model.Asset {
		return model.Asset{ID: id, Kind: "cryptographic-asset", Name: "X.509 certificate", Source: "etc/tls/" + id + ".crt",
			Crypto: json.RawMessage(`{"assetType":"certificate","certificateProperties":{"certificateFormat":"X.509"}}`)}
	}
	decl := func(id, config, certID string) model.Asset {
		ref, _ := json.Marshal([]string{certID})
		return model.Asset{ID: id, Kind: "cryptographic-asset", Name: "TLS configuration declaration", Source: config,
			Crypto:     json.RawMessage(`{"assetType":"protocol","protocolProperties":{"type":"tls","cryptoRefArray":` + string(ref) + `}}`),
			Properties: map[string]string{"consumer": "nginx", "configurationPath": config, "observationState": "declared", "directive": "ssl_certificate"},
			DependsOn:  []string{certID}}
	}
	config := &model.TLSConfiguration{Consumer: "nginx", Path: "etc/nginx/active.conf"}
	uid := &model.ProcessIDs{Effective: 1000}
	observedLibrary := model.MappedCryptoLibrary{Family: "openssl-compatible", Path: "usr/lib/libssl.so.3", Device: "08:01", Inode: 10, DiskState: "observed"}
	deletedLibrary := model.MappedCryptoLibrary{Family: "openssl-compatible", Path: "usr/lib/libssl.so.3", Device: "08:01", Inode: 9, DiskState: "restart_review", Deleted: true}
	snapshot := model.Context{Mode: "live-host", Status: "completed",
		EnabledServices: []model.Service{{Unit: "nginx.service", Executable: "usr/sbin/nginx", TLSConfig: config}},
		ProcessLinks: []model.ProcessLink{
			{PID: 42, StartTicks: 200, ServiceUnit: "nginx.service", FilesystemComparable: true, Executable: "usr/sbin/nginx", TLSConfig: config,
				Credentials:           &model.ProcessCredentials{UID: uid, EffectiveCaps: "0000000000000400"},
				Limits:                &model.ProcessLimits{CPU: &model.CgroupCPULimit{Scope: "cgroup-v2-visible-hierarchy", State: "limited", QuotaUS: 150000, PeriodUS: 100000}},
				MappedCryptoLibraries: []model.MappedCryptoLibrary{observedLibrary, deletedLibrary}},
			{PID: 43, StartTicks: 210, Executable: "usr/sbin/nginx", FilesystemComparable: true, MappedCryptoLibraries: []model.MappedCryptoLibrary{observedLibrary}},
			{PID: 44, StartTicks: 220, Executable: "usr/sbin/nginx", TLSConfig: config, MappedCryptoLibraries: []model.MappedCryptoLibrary{observedLibrary}},
		}}
	assets, issues := collect.LinkServiceCrypto(&snapshot, []model.Asset{
		cert("selected-certificate"), cert("unrelated-certificate"),
		decl("selected-declaration", "etc/nginx/active.conf", "selected-certificate"),
		decl("unrelated-declaration", "etc/nginx/unused.conf", "unrelated-certificate"),
	})
	refs := snapshot.EnabledServices[0].CertificateReferences
	process := snapshot.ProcessLinks[0]
	if len(issues) != 0 || len(assets) != 5 || len(refs) != 1 || len(process.CertificateReferences) != 1 ||
		!slices.Equal(refs[0].CertificateRefs, []string{"selected-certificate"}) || process.CertificateReferences[0].Key == refs[0].Key ||
		process.MappedCryptoLibraries[1].AssetRef != "" || snapshot.ProcessLinks[2].MappedCryptoLibraries[0].AssetRef != "" {
		t.Fatalf("incorrect service/crypto joins: %+v %+v %+v", refs, process, issues)
	}
	libRef := process.MappedCryptoLibraries[0].AssetRef
	if libRef == "" || snapshot.ProcessLinks[1].MappedCryptoLibraries[0].AssetRef != libRef || assets[1].Properties["certificateReferenceKeys"] != "" {
		t.Fatal("incorrect mapped or unrelated asset association")
	}
	inventory := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()},
		Source: syftsource.Description{ID: "fixture", Name: "fixture", Metadata: syftsource.DirectoryMetadata{Path: "."}}}
	if err := collect.WriteSBOMsWithAssets(ctx, in, "cyclonedx", inventory, false, nil, assets, true, collect.PhaseOperations); err != nil {
		t.Fatal(err)
	}
	write(t, in, "collection.json", `{"schema":"koda-sbom-collection-v1","status":"completed","startedAt":"2026-12-26T02:00:00Z"}`)
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	write(t, in, "context.json", string(raw))
	seal(t, in)
	if err := obom.Write(ctx, in, in, true); err != nil {
		t.Fatal(err)
	}
	seal(t, in)
	if err := Split(ctx, in, projected, true); err != nil {
		t.Fatal(err)
	}
	seal(t, projected)
	if err := Merge(ctx, projected, merged, true); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.6", "1.7"} {
		for _, profile := range []struct {
			dir, kind string
			want      []string
		}{
			{projected, "cbom", []string{refs[0].Key, process.CertificateReferences[0].Key, libRef, "mapped-executable-segment"}},
			{projected, "obom", []string{refs[0].Key, process.CertificateReferences[0].Key, libRef, "observed-systemd-cgroup", "process-credentials", "cgroup-limits"}},
			{merged, "bom", []string{refs[0].Key, process.CertificateReferences[0].Key, libRef, "process-credentials"}},
		} {
			b, err := json.Marshal(load(t, profile.dir, profile.kind+suffix(version)))
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range profile.want {
				if !strings.Contains(string(b), want) {
					t.Errorf("%s %s omitted %q", profile.kind, version, want)
				}
			}
		}
		ops := load(t, projected, "obom"+suffix(version))
		serviceRef := findTestRef(ops, "services", "nginx.service", "")
		p42 := findTestRef(ops, "components", "nginx", "42")
		p43 := findTestRef(ops, "components", "nginx", "43")
		if serviceRef == "" || p42 == "" || p43 == "" {
			t.Fatal("expected service and both process observations")
		}
		edges, _ := ops["dependencies"].([]any)
		found := false
		for _, edge := range edges {
			d := edge.(map[string]any)
			if d["ref"] == serviceRef {
				children := d["dependsOn"].([]any)
				if !slices.Contains(children, any(p42)) || slices.Contains(children, any(p43)) {
					t.Fatalf("service members were inferred by executable: %v", children)
				}
				found = true
				break
			}
		}
		if !found {
			t.Fatal("service to process dependency missing")
		}
	}
}

func findTestRef(doc map[string]any, field, name, pid string) string {
	for _, item := range doc[field].([]any) {
		row := item.(map[string]any)
		if row["name"] != name {
			continue
		}
		if pid == "" {
			return row["bom-ref"].(string)
		}
		props, _ := row["properties"].([]any)
		for _, prop := range props {
			p := prop.(map[string]any)
			if p["name"] == "koda:obom:pid" && p["value"] == pid {
				return row["bom-ref"].(string)
			}
		}
	}
	return ""
}
