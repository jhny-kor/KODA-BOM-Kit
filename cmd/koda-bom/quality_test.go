package main

import (
	"encoding/json"
	"koda.local/security-sbom-linux/internal/model"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestQualityReport(t *testing.T) {
	dir := t.TempDir()
	for name, doc := range map[string]string{"sbom": `{"components":[{},{}]}`, "saasbom": `{"services":[{}]}`, "mbom": `{"formulation":[{}]}`, "aibom": "{}"} {
		if err := os.WriteFile(filepath.Join(dir, name+".cdx.json"), []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
	}
	issue := model.Issue{Collector: "inventory", Code: "<script>permission_denied", Message: "private-canary"}
	if err := writeQuality(dir, dir, summary{Status: "partial", qualityScope: domainScope(domainFlags{}, true, false), Issues: []model.Issue{issue, issue, {Collector: "host-context", Code: "socket_owner_unobserved", Observed: 7}}}); err != nil {
		t.Fatal(err)
	}
	var q qualityReport
	for _, ext := range []string{"html", "json"} {
		data, err := os.ReadFile(filepath.Join(dir, "collection-quality."+ext))
		if err != nil || strings.Contains(string(data), "private-canary") || strings.Contains(string(data), "<script>") {
			t.Fatal(ext, err)
		}
		if ext == "json" {
			if err := json.Unmarshal(data, &q); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(q.Profiles) != 7 || len(q.Issues) != 2 || q.Issues[1].Count != 2 || q.Issues[1].Category != "permission" {
		t.Fatal(q)
	}
	p := q.Profiles
	if p[3].UnattributedSockets != 7 || p[5].Discovery != "scanned" || p[6].Input != "not_provided" || p[6].Discovery != "not_scanned" {
		t.Fatal(p)
	}
	if p[0].Components != 2 || p[0].State != "partial" || p[0].Coverage != nil || p[1].State != "not_generated" || p[4].State != "no_evidence" || p[5].Services != 1 || p[6].Formulations != 1 {
		t.Fatal(p)
	}
	q.measure("test", 1, 0)
	q.measure("test", 3, 4)
	if len(q.Measures) != 1 || q.Measures[0].Percent != 75 || q.Measures[0].Missing != 1 {
		t.Fatal(q.Measures)
	}
}
