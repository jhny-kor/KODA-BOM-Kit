package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDomainBOMsCarryGenerationMetadata(t *testing.T) {
	docs := map[string][]byte{}
	if err := completeDomainProfiles(docs, true, false); err != nil {
		t.Fatal(err)
	}
	docs["aibom.cdx.json"] = []byte(`{"bomFormat":"CycloneDX","components":[{"name":"m","size":12345678901234567890}],"metadata":{"properties":[{"name":"koda:domain:kind","value":"aibom"}],"tools":["old"]}}`)
	dir := t.TempDir()
	if err := writeDomainBOMs(dir, docs, time.Date(2026, 12, 11, 3, 11, 31, 0, time.FixedZone("KST", 9*3600)), "post-build"); err != nil {
		t.Fatal(err)
	}
	read := func(name string) map[string]json.RawMessage {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		if err = json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc
	}
	ai := read("aibom.cdx.json")
	var compact bytes.Buffer
	if json.Compact(&compact, ai["components"]) != nil || compact.String() != `[{"name":"m","size":12345678901234567890}]` {
		t.Fatalf("other values changed: %s", ai["components"])
	}
	var metadata struct {
		Timestamp  string
		Tools      struct{ Components []map[string]string }
		Properties []map[string]string
	}
	if err := json.Unmarshal(ai["metadata"], &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Timestamp != "2026-12-10T18:11:31Z" || len(metadata.Tools.Components) != 1 || metadata.Tools.Components[0]["name"] != "koda-bom" || len(metadata.Properties) != 1 {
		t.Fatalf("metadata not stamped: %s", ai["metadata"])
	}
	var stamped struct {
		Lifecycles []map[string]string
	}
	var serial string
	if json.Unmarshal(ai["metadata"], &stamped) != nil || len(stamped.Lifecycles) != 1 || stamped.Lifecycles[0]["phase"] != "post-build" ||
		json.Unmarshal(ai["serialNumber"], &serial) != nil || len(serial) != len("urn:uuid:00000000-0000-0000-0000-000000000000") {
		t.Fatalf("lifecycle or serial number missing: %s %s", ai["metadata"], ai["serialNumber"])
	}
	// One BOM in two specification versions keeps one serial number.
	if a, b := read("saasbom.cdx.json")["serialNumber"], read("saasbom.cdx-1.7.json")["serialNumber"]; string(a) != string(b) || len(a) == 0 {
		t.Fatalf("companion serial numbers differ: %s %s", a, b)
	}
	for _, kind := range []string{"saasbom", "mbom"} {
		if a, b := read(kind + ".cdx.json")["metadata"], read(kind + ".cdx-1.7.json")["metadata"]; string(a) != string(b) || len(a) == 0 {
			t.Fatalf("%s companions differ: %s %s", kind, a, b)
		}
	}
}
