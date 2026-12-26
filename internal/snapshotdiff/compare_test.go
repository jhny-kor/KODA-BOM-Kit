package snapshotdiff

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"koda.local/security-sbom-linux/internal/model"
)

func fixtureSnapshot(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	var lines []string
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, fmt.Sprintf("%x  %s", sha256.Sum256([]byte(raw)), name))
	}
	slices.Sort(lines)
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func fixtureReport(status string, scope *Scope, host *model.HostIdentity) string {
	return canonical(map[string]any{
		"schema": "koda-sbom-collection-v1", "status": status,
		"source":          map[string]string{"type": "filesystem", "path": "."},
		"comparisonScope": scope, "host": host,
	})
}

func fixtureBOM(components ...string) string {
	return `{"bomFormat":"CycloneDX","components":[` + strings.Join(components, ",") + `]}`
}

func fixturePackage(name, version, hash string) string {
	hashProperty := ""
	if hash != "" {
		hashProperty = fmt.Sprintf(`{"name":"koda:integrity:sha256","value":%q}`, hash+"  /usr/bin/"+name)
	}
	return fmt.Sprintf(`{"name":%q,"version":%q,"type":"library","purl":%q,"properties":[%s]}`,
		name, version, "pkg:deb/debian/"+name+"@"+version+"?arch=amd64", hashProperty)
}

func TestCompareRecordedChangesAndSuppressVolatileValues(t *testing.T) {
	scope := NewScope("live-host", nil, nil, nil)
	host := &model.HostIdentity{MachineIDSHA256: strings.Repeat("a", 64)}
	oldHash, newHash := strings.Repeat("1", 64), strings.Repeat("2", 64)
	makeSnapshot := func(version, hash string, pid, port int, stamp string, packageAdded bool) string {
		t.Helper()
		packages := []string{fixturePackage("server", version, hash)}
		if packageAdded {
			packages = append(packages, fixturePackage("new", "1", ""))
		} else {
			packages = append(packages, fixturePackage("retired", "1", ""))
		}
		return fixtureSnapshot(t, map[string]string{
			"collection.json": fixtureReport("completed", scope, host),
			"sbom.cdx.json":   fixtureBOM(packages...),
			"assets.json": canonical(map[string]any{
				"schema": "koda-asset-observations-v1",
				"assets": []model.Asset{
					{ID: "volatile-id-" + stamp, Kind: "device", Name: "NIC", Source: "sys/class/net/eth0", Vendor: "Vendor", ObservedAt: stamp},
					{Kind: "firmware", Name: "NIC firmware", Source: "sys/class/net/eth0/ethtool", Version: version, ObservedAt: stamp},
					{Kind: "cryptographic-asset", Name: "X.509 certificate", Source: "etc/tls/server.crt", SHA256: hash, ObservedAt: stamp},
				},
			}),
			"context.json": canonical(model.Context{
				Mode: "live-host", Status: "completed",
				ProcessLinks: []model.ProcessLink{
					{PID: pid, ListeningSockets: []model.Socket{{Protocol: "tcp", Address: "127.0.0.1", Port: 443}, {Protocol: "tcp", Address: "::", Port: port}}},
				},
				EnabledServices: []model.Service{{Unit: "audit.timer", Schedule: []string{"OnCalendar=" + version, "OnBootSec=5m"}}},
				Settings:        []model.Setting{{Product: "Linux kernel", Name: "lockdown", Value: version, Path: "sys/kernel/security/lockdown"}},
				Firewall:        []model.FirewallDeclaration{{Framework: "nftables", Path: "etc/nftables.conf", AllowedInbound: []string{fmt.Sprintf("tcp/%d", port)}}},
			}),
			"aibom.cdx.json": fixtureBOM(fmt.Sprintf(`{"type":"machine-learning-model","name":"local","properties":[
				{"name":"koda:domain:observation","value":"local-model-metadata"},
				{"name":"koda:domain:path","value":"models/local/config.json"},
				{"name":"koda:domain:config:hidden_size","value":%q}]}`, version)),
			"saasbom.cdx.json": fmt.Sprintf(`{"bomFormat":"CycloneDX","services":[{"name":"upstream","endpoints":[%q]}]}`,
				fmt.Sprintf("https://example.invalid:%d", port)),
		})
	}
	before := makeSnapshot("1", oldHash, 2, 80, "2026-12-25T00:00:00Z", false)
	after := makeSnapshot("2", newHash, 8, 8443, "2026-12-26T00:00:00Z", true)
	r, err := Compare(context.Background(), before, after)
	if err != nil {
		t.Fatal(err)
	}
	if r.Scope.Target != "matched" || len(r.Scope.Reasons) != 0 || r.Counts["added"] != 2 || r.Counts["removed"] != 2 ||
		r.Counts["changed"] != 9 || r.Counts["not_observed"] != 0 {
		t.Fatalf("unexpected comparison: %s", canonical(r))
	}
	got := map[string]string{}
	for _, change := range r.Changes {
		if change.Status == "changed" {
			got[change.Category] = change.Status
		}
	}
	for _, category := range []string{"software", "installed_file", "firmware", "certificate", "service", "security_setting", "firewall", "model", "declared_service"} {
		if got[category] != "changed" {
			t.Errorf("missing change for %s", category)
		}
	}
	if change := findChange(t, r, "installed_file", "usr/bin/server"); change.After["sha256"] != newHash || change.Before["sha256"] != oldHash {
		t.Fatalf("hash attribution: %+v", change)
	}
	again, err := Compare(context.Background(), before, after)
	if err != nil || canonical(r) != canonical(again) {
		t.Fatalf("comparison was not deterministic: %v", err)
	}
}

func findChange(t *testing.T, r *Report, category, location string) Change {
	t.Helper()
	for _, change := range r.Changes {
		if change.Category == category && change.Path == location {
			return change
		}
	}
	t.Fatalf("no %s change at %s: %s", category, location, canonical(r))
	return Change{}
}

func TestCompareObservedWeightDigestAndOmitUnboundDigests(t *testing.T) {
	scope := NewScope("directory", []string{"/models"}, nil, nil)
	oldHash, newHash := strings.Repeat("1", 64), strings.Repeat("2", 64)
	makeSnapshot := func(state, hash string) string {
		return fixtureSnapshot(t, map[string]string{
			"collection.json": fixtureReport("completed", scope, nil),
			"aibom.cdx.json": fixtureBOM(fmt.Sprintf(`{"type":"file","name":"weight.safetensors","properties":[
				{"name":"koda:domain:observation","value":"local-model-metadata"},
				{"name":"koda:domain:path","value":"weight.safetensors"},
				{"name":"koda:domain:weight-digest","value":%q}],
				"hashes":[{"alg":"SHA-256","content":%q}]}`, state, hash)),
		})
	}
	before := makeSnapshot("sha256-observed", oldHash)
	after := makeSnapshot("sha256-observed", newHash)
	r, err := Compare(context.Background(), before, after)
	if err != nil {
		t.Fatal(err)
	}
	c := findChange(t, r, "model_artifact", "weight.safetensors")
	if c.Status != "changed" || !slices.Equal(c.Before["sha256"].([]string), []string{oldHash}) ||
		!slices.Equal(c.After["sha256"].([]string), []string{newHash}) {
		t.Fatalf("incorrect observed hash change: %+v", c)
	}
	r, err = Compare(context.Background(), before, makeSnapshot("not-collected", newHash))
	if err != nil {
		t.Fatal(err)
	}
	c = findChange(t, r, "model_artifact", "weight.safetensors")
	if c.Status != "not_observed" || c.After["sha256"] != nil || r.Counts["changed"] != 0 {
		t.Fatalf("unbound hash used as recorded evidence: %+v", c)
	}
}

func TestPartialAndNarrowedCollectionsDoNotProveRemoval(t *testing.T) {
	root := "/scan/selected-root"
	beforeScope := NewScope("directory", []string{root}, nil, nil)
	before := fixtureSnapshot(t, map[string]string{
		"collection.json": fixtureReport("completed", beforeScope, nil),
		"sbom.cdx.json": fixtureBOM(fixturePackage("server", "1", strings.Repeat("1", 64)),
			fixturePackage("agent", "1", strings.Repeat("2", 64)), fixturePackage("old", "1", "")),
	})
	for _, tc := range []struct {
		name, status, reason string
		scope                *Scope
	}{
		{"partial", "partial", "partial_collection", beforeScope},
		{"narrower", "completed", "collection_scope_changed", NewScope("directory", []string{root}, []string{"/opt"}, nil)},
		{"legacy unknown", "completed", "target_unverified", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			after := fixtureSnapshot(t, map[string]string{
				"collection.json": fixtureReport(tc.status, tc.scope, nil),
				"sbom.cdx.json": fixtureBOM(
					`{"name":"server","version":"1","type":"library","purl":"pkg:deb/debian/server@1?arch=amd64",
						"properties":[{"name":"koda:integrity:missing","value":"/usr/bin/server"}]}`,
					fixturePackage("agent", "1", "")),
			})
			r, err := Compare(context.Background(), before, after)
			if err != nil {
				t.Fatal(err)
			}
			for _, category := range []string{"software", "installed_file"} {
				location := ""
				if category == "installed_file" {
					location = "usr/bin/agent"
				}
				change := findChange(t, r, category, location)
				if change.Status != "not_observed" || change.Reason != tc.reason {
					t.Fatalf("lost evidence presented as deletion: %+v", change)
				}
			}
			change := findChange(t, r, "installed_file", "usr/bin/server")
			require := "removed"
			if tc.scope == nil {
				require = "not_observed"
			}
			if change.Status != require {
				t.Fatalf("explicit missing verdict: %+v", change)
			}
		})
	}
}

func TestLegacySPDXAndTargetMismatch(t *testing.T) {
	id := &model.HostIdentity{MachineIDSHA256: strings.Repeat("a", 64)}
	before := fixtureSnapshot(t, map[string]string{
		"collection.json": fixtureReport("completed", nil, id),
		"sbom.cdx.json":   fixtureBOM(fixturePackage("server", "1", strings.Repeat("1", 64))),
	})
	makeSPDX := func(host *model.HostIdentity) string {
		t.Helper()
		return fixtureSnapshot(t, map[string]string{
			"collection.json": fixtureReport("completed", nil, host),
			"sbom.spdx.json": fmt.Sprintf(`{"spdxVersion":"SPDX-2.3","packages":[
				{"SPDXID":"SPDXRef-DocumentRoot-ignored","name":"root"},
				{"SPDXID":"SPDXRef-Package-server","name":"server","versionInfo":"2",
				 "externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:deb/debian/server@2?arch=amd64"}],
				 "annotations":[{"comment":%q}]}]}`, "koda:integrity:sha256 "+strings.Repeat("2", 64)+"  /usr/bin/server"),
		})
	}
	r, err := Compare(context.Background(), before, makeSPDX(id))
	if err != nil || r.Scope.Target != "matched" || len(r.Changes) != 2 || r.Counts["changed"] != 2 {
		t.Fatalf("legacy cross-format comparison: %s, %v", canonical(r), err)
	}
	if _, err := Compare(context.Background(), before, makeSPDX(&model.HostIdentity{MachineIDSHA256: strings.Repeat("b", 64)})); err == nil || !strings.Contains(err.Error(), "host identities differ") {
		t.Fatalf("unrelated host accepted: %v", err)
	}
}

func TestPackageFileAssociationRequiresFullHashCoverage(t *testing.T) {
	makeSnapshot := func(file string, complete bool) string {
		t.Helper()
		var report map[string]any
		if err := json.Unmarshal([]byte(fixtureReport("completed", NewScope("directory", []string{"/srv/app"}, nil, nil), nil)), &report); err != nil {
			t.Fatal(err)
		}
		targets := 1
		if !complete {
			targets = 2
		}
		report["integrity"] = map[string]any{"packages": []map[string]any{{
			"package": "server", "purl": "pkg:deb/debian/server@1?arch=amd64", "targetFiles": targets, "checkedFiles": 1,
		}}}
		component := strings.Replace(fixturePackage("server", "1", strings.Repeat("1", 64)), "/usr/bin/server", "/usr/bin/"+file, 1)
		return fixtureSnapshot(t, map[string]string{"collection.json": canonical(report), "sbom.cdx.json": fixtureBOM(component)})
	}
	before := makeSnapshot("old", true)
	for _, complete := range []bool{true, false} {
		r, err := Compare(context.Background(), before, makeSnapshot("new", complete))
		if err != nil {
			t.Fatal(err)
		}
		old, current := findChange(t, r, "installed_file", "usr/bin/old"), findChange(t, r, "installed_file", "usr/bin/new")
		want := "not_observed"
		if complete {
			want = "removed"
		}
		if current.Status != "added" || old.Status != want {
			t.Fatalf("complete=%t: %+v %+v", complete, old, current)
		}
	}
}

func TestChecksumBindingRejectsTamperingAndEscapes(t *testing.T) {
	for _, name := range []string{"modified", "path traversal", "symlink", "unlisted evidence"} {
		t.Run(name, func(t *testing.T) {
			dir := fixtureSnapshot(t, map[string]string{
				"collection.json": fixtureReport("completed", nil, nil),
				"extra.json":      "{}",
			})
			switch name {
			case "modified":
				if err := os.WriteFile(filepath.Join(dir, "extra.json"), []byte("[]"), 0600); err != nil {
					t.Fatal(err)
				}
			case "path traversal":
				manifest := filepath.Join(dir, "SHA256SUMS")
				raw, err := os.ReadFile(manifest)
				if err != nil {
					t.Fatal(err)
				}
				raw = []byte(strings.Replace(string(raw), "  extra.json", "  ../extra.json", 1))
				if err := os.WriteFile(manifest, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				path := filepath.Join(dir, "extra.json")
				target := filepath.Join(t.TempDir(), "outside.json")
				if err := os.Rename(path, target); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Skipf("cannot create symlink: %v", err)
				}
			case "unlisted evidence":
				if err := os.WriteFile(filepath.Join(dir, "sbom.cdx.json"), []byte(fixtureBOM()), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := Compare(context.Background(), dir, dir); err == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
}

func TestScopeTargetBindingAndOrderedMultiTargetNarrowing(t *testing.T) {
	scope := func(paths ...string) *Scope { return NewScope("directory", paths, nil, nil) }
	snapshotWith := func(s *Scope, version string) string {
		t.Helper()
		return fixtureSnapshot(t, map[string]string{
			"collection.json": fixtureReport("completed", s, nil),
			"sbom.cdx.json":   fixtureBOM(fixturePackage("app", version, "")),
		})
	}
	before := snapshotWith(scope("/srv/a", "/srv/b"), "1")
	if _, err := Compare(context.Background(), before, snapshotWith(scope("/srv/c"), "2")); err == nil {
		t.Fatal("disjoint targets accepted")
	}
	r, err := Compare(context.Background(), before, snapshotWith(scope("/srv/b"), "2"))
	if err != nil || r.Counts["changed"] != 0 || r.Counts["not_observed"] != 1 ||
		!slices.Contains(r.Scope.Reasons, "target_selection_changed") {
		t.Fatalf("narrowed target pairing: %s, %v", canonical(r), err)
	}
	raw, err := json.Marshal(scope("/private-target"))
	if err != nil || strings.Contains(string(raw), "private-target") {
		t.Fatalf("target path exposed: %s, %v", raw, err)
	}
}
