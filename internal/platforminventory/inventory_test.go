package platforminventory

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandedMacInventoryPrivacy(t *testing.T) {
	raw := []byte(`{"SPMemoryDataType":[{"_name":"BANK 0","dimm_size":"16 GB","serial_number":"SECRET"}],"SPNVMeDataType":[{"_name":"NVMe","_items":[{"_name":"SSD","device_revision":"1.2","serial_num":"SECRET","volumes":[{"_name":"PRIVATE"}]}]}],"SPExtensionsDataType":[{"_name":"ExampleDriver","version":"2","path":"/Users/SECRET"}]}`)
	got, err := parseMac(raw)
	if err != nil || len(got) != 5 {
		t.Fatalf("assets %d: %v", len(got), err)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "PRIVATE") {
		t.Fatal("private fields retained")
	}
	if got[3].Kind != "firmware" || got[3].ParentID != got[2].ID || got[4].Kind != "device-driver" {
		t.Fatalf("missing firmware/driver: %+v", got)
	}
}
func TestExpandedWindowsInventory(t *testing.T) {
	got, err := parseWindows([]byte(`[{"kind":"device-driver","name":"GPU driver","identity":"SECRET","version":"4","category":"DISPLAY"},{"kind":"device","name":"RAM","identity":"memory-1","capacity":"17179869184","serial":"SECRET"}]`))
	if err != nil || len(got) != 2 || got[1].Properties["capacity"] != "17179869184" {
		t.Fatalf("%+v %v", got, err)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "SECRET") {
		t.Fatal("private identifier retained")
	}
}
func TestBoundedInstalledMetadata(t *testing.T) {
	root := t.TempDir()
	put := func(path, data string) {
		t.Helper()
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put("Tool/resources/app/package.json", `{"name":"tool","version":"1","dependencies":{"missing":"^2"},"private":"SECRET"}`)
	put("Tool/resources/app/node_modules/dep/package.json", `{"name":"dep","version":"2.3"}`)
	put("Tool/resources/app/node_modules/@scope/lib/package.json", `{"name":"@scope/lib","version":"3"}`)
	// No recursive search of arbitrary user files and no declared-only packages.
	put("Tool/private/nested/package.json", `{"name":"private","version":"SECRET"}`)
	got, partial := collectInstallMetadata(context.Background(), []string{root}, "applications")
	if partial || len(got) != 3 {
		t.Fatalf("%d assets partial=%t %+v", len(got), partial, got)
	}
	for _, a := range got[1:] {
		if a.ParentID != got[0].ID || a.Kind != "library" {
			t.Fatal("missing embedded relationship")
		}
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "package.json"), []byte(`{"name":"SECRET","version":"1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "External")); err == nil {
		got, _ = collectInstallMetadata(context.Background(), []string{root}, "applications")
		b, _ := json.Marshal(got)
		if strings.Contains(string(b), "SECRET") {
			t.Fatal("followed external symlink")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, partial = collectInstallMetadata(ctx, []string{root}, "applications")
	if !partial || len(got) != 0 {
		t.Fatal("ignored cancellation")
	}
}
func TestReceiptsAndHomebrewEvidence(t *testing.T) {
	root := t.TempDir()
	receipt := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PackageIdentifier</key><string>org.example.tool</string><key>PackageVersion</key><string>1.2</string><key>InstallPrefixPath</key><string>/Users/SECRET</string></dict></plist>`
	if err := os.WriteFile(filepath.Join(root, "tool.plist"), []byte(receipt), 0600); err != nil {
		t.Fatal(err)
	}
	got, partial := collectInstallMetadata(context.Background(), []string{root}, "receipts")
	if partial || len(got) != 1 || got[0].Version != "1.2" {
		t.Fatalf("%+v partial=%t", got, partial)
	}
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "SECRET") {
		t.Fatal("receipt path retained")
	}
	p := filepath.Join(root, "formula", "2.0")
	os.MkdirAll(p, 0700)
	os.WriteFile(filepath.Join(p, "INSTALL_RECEIPT.json"), []byte(`{"built_as_bottle":true}`), 0600)
	os.MkdirAll(filepath.Join(root, "notinstalled", "3.0"), 0700)
	got, partial = collectInstallMetadata(context.Background(), []string{root}, "homebrew")
	if partial || len(got) != 1 || got[0].Name != "formula" || got[0].Version != "2.0" {
		t.Fatalf("%+v partial=%t", got, partial)
	}
}

func TestUnifiedMacMemory(t *testing.T) {
	got, err := parseMac([]byte(`{"SPMemoryDataType":[{"SPMemoryDataType":"48 GB","dimm_type":"LPDDR5"}]}`))
	if err != nil || len(got) != 1 || got[0].Properties["SPMemoryDataType"] != "48 GB" {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestWindowsProcessorTopology(t *testing.T) {
	got, err := parseWindows([]byte(`[{"kind":"device","name":"CPU","identity":"cpu","physicalCores":"8","logicalCores":"16","speed":"3200"}]`))
	if err != nil || len(got) != 1 || got[0].Properties["physicalCores"] != "8" || got[0].Properties["logicalCores"] != "16" {
		t.Fatalf("%+v %v", got, err)
	}
}
