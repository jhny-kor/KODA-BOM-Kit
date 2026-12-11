package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportNISSBOM(t *testing.T) {
	dir := t.TempDir()
	sbom, out := filepath.Join(dir, "sbom.cdx.json"), filepath.Join(dir, "nis.csv")
	if err := os.WriteFile(sbom, []byte(`{"bomFormat":"CycloneDX","metadata":{"timestamp":"2026-11-25T00:00:00Z"},"components":[{"type":"library","name":"a"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	spdx := `{"spdxVersion":"SPDX-2.3","documentNamespace":"https://koda.local/ns/1","packages":[]}`
	if err := os.WriteFile(filepath.Join(dir, "sbom.spdx.json"), []byte(spdx), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"--sbom", sbom, "--organization", "K", "--output", out}
	if code := exportNISSBOM(args); code != 0 {
		t.Fatalf("first export: exit %d", code)
	}
	first, _ := os.ReadFile(out)
	if code := exportNISSBOM(args); code != 2 {
		t.Fatalf("an existing result must not be overwritten: exit %d", code)
	}
	if !strings.Contains(string(first), "https://koda.local/ns/1") {
		t.Fatalf("SPDX Doc. ID not taken from the sibling SPDX document: %q", first)
	}
	if again, _ := os.ReadFile(out); string(again) != string(first) || len(first) == 0 {
		t.Fatal("existing result changed")
	}
	link, other := filepath.Join(dir, "link.json"), filepath.Join(dir, "other.csv")
	cases := map[string][]string{
		"no organization":   {"--sbom", sbom, "--output", other},
		"missing output":    {"--sbom", sbom, "--organization", "K"},
		"directory as SBOM": {"--sbom", dir, "--organization", "K", "--output", other},
		"missing SPDX":      {"--sbom", sbom, "--spdx", filepath.Join(dir, "none.json"), "--organization", "K", "--output", other},
		"SPDX not SPDX":     {"--sbom", sbom, "--spdx", sbom, "--organization", "K", "--output", other},
	}
	if os.Symlink(sbom, link) == nil { // not every platform allows symlinks
		cases["symlinked input"] = []string{"--sbom", link, "--organization", "K", "--output", other}
	}
	for name, bad := range cases {
		if code := exportNISSBOM(bad); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
		if _, err := os.Stat(other); err == nil {
			t.Errorf("%s: left an output file", name)
		}
	}
}

func TestExportNISSBOMWithoutUsableSPDX(t *testing.T) {
	for name, sibling := range map[string]string{"no sibling": "", "broken sibling": `{"packages":[`} {
		dir := t.TempDir()
		sbom, out := filepath.Join(dir, "sbom.cdx.json"), filepath.Join(dir, "nis.csv")
		cdx := `{"bomFormat":"CycloneDX","metadata":{"timestamp":"2026-11-25T00:00:00Z"},"components":[{"type":"library","name":"a"}]}`
		if err := os.WriteFile(sbom, []byte(cdx), 0600); err != nil {
			t.Fatal(err)
		}
		if sibling != "" {
			if err := os.WriteFile(filepath.Join(dir, "sbom.spdx.json"), []byte(sibling), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if code := exportNISSBOM([]string{"--sbom", sbom, "--organization", "K", "--output", out}); code != 0 {
			t.Fatalf("%s: exit %d", name, code)
		}
		raw, _ := os.ReadFile(out)
		rows := strings.Split(strings.TrimSpace(string(raw)), "\r\n")
		if len(rows) != 2 || strings.Split(rows[1], ",")[3] != "" {
			t.Errorf("%s: want one row with an empty SPDX Doc. ID, got %q", name, rows)
		}
	}
}
