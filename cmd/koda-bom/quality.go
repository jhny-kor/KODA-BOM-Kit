package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"koda.local/security-sbom-linux/internal/collect"
	"koda.local/security-sbom-linux/internal/model"
)

//go:embed quality.html
var qualityHTML string

type domainQualityScope struct {
	services, manufacturing          bool
	serviceInput, manufacturingInput bool
}

func domainScope(d domainFlags, services, manufacturing bool) domainQualityScope {
	return domainQualityScope{services: services, manufacturing: manufacturing, serviceInput: len(d.saas) > 0, manufacturingInput: len(d.provenance) > 0}
}

func (row *profileQuality) evidenceScope(input, scanned bool) {
	row.Input = "not_provided"
	if input {
		row.Input = "provided"
	}
	row.Discovery = "not_scanned"
	if scanned {
		row.Discovery = "scanned"
		if row.State == "no_evidence" {
			row.Discovery = "not_found"
		}
		if row.IssueCount > 0 {
			row.Discovery = "partial"
		}
	}
}

type profileQuality struct {
	Input               string `json:"explicitInput,omitempty"`
	Discovery           string `json:"automaticDiscovery,omitempty"`
	UnattributedSockets int64  `json:"unattributedSockets,omitempty"`
	Kind                string `json:"kind"`
	State               string `json:"state"`
	Components          int    `json:"components"`
	Services            int    `json:"services"`
	Formulations        int    `json:"formulations"`
	IssueCount          int    `json:"issueCount"`
	// A collector cannot enumerate independent ground truth for its own recall.
	Candidates *int     `json:"candidates"`
	Missing    *int     `json:"missing"`
	Coverage   *float64 `json:"coveragePercent"`
}
type qualityMeasure struct {
	Label      string  `json:"label"`
	Observed   int     `json:"observed"`
	Candidates int     `json:"candidates"`
	Missing    int     `json:"missing"`
	Percent    float64 `json:"percent"`
}
type qualityIssue struct {
	Kind     string `json:"kind"`
	Category string `json:"category"`
	Code     string `json:"code"`
	Count    int    `json:"count"`
}
type qualityReport struct {
	Schema        string           `json:"schema"`
	Version       string           `json:"version"`
	Status        string           `json:"status"`
	ExcludedPaths int              `json:"excludedPaths"`
	Profiles      []profileQuality `json:"profiles"`
	Measures      []qualityMeasure `json:"measures"`
	Issues        []qualityIssue   `json:"issues"`
}

func (q *qualityReport) measure(label string, count, total int) {
	if total > 0 && count >= 0 && count <= total {
		q.Measures = append(q.Measures, qualityMeasure{label, count, total, total - count, 100 * float64(count) / float64(total)})
	}
}

func issueGroup(i model.Issue) qualityIssue {
	kind := map[string]string{"hardware": "hbom", "host-identity": "hbom",
		"certificates": "cbom", "crypto-configuration": "cbom", "service-crypto": "cbom",
		"host-context": "obom", "ai-models": "aibom", "service-discovery": "saasbom",
		"manufacturing": "mbom", "manufacturing-discovery": "mbom",
		"inventory": "sbom", "syft": "sbom", "package-integrity": "sbom"}[i.Collector]
	switch {
	case strings.HasPrefix(i.Code, "native_crypto"):
		kind = "cbom"
	case strings.HasPrefix(i.Code, "native_socket"), strings.HasPrefix(i.Code, "native_operations"):
		kind = "obom"
	case strings.HasPrefix(i.Code, "native_model"):
		kind = "aibom"
	}
	if kind == "" {
		kind = "collection"
	}
	code := i.Code
	if code == "" {
		code = i.Collector + "_" + i.Status
	}
	category := "incomplete"
	token := strings.ToLower(code + " " + i.Status)
	switch {
	case strings.Contains(token, "denied"), strings.Contains(token, "permission"):
		category = "permission"
	case strings.Contains(token, "timeout"):
		category = "timeout"
	case strings.Contains(token, "limit"), strings.Contains(token, "budget"):
		category = "limit"
	case strings.Contains(token, "unsupported"), strings.Contains(token, "not_supported"):
		category = "unsupported"
	case strings.Contains(token, "not_observed"):
		category = "not_observed"
	case strings.Contains(token, "scope"):
		category = "scope"
	case strings.Contains(token, "excluded"), strings.Contains(token, "skipped"):
		category = "excluded"
	case strings.Contains(token, "parse"), strings.Contains(token, "invalid"):
		category = "invalid"
	}
	return qualityIssue{Kind: kind, Code: code, Category: category}
}

// Read only the shape of the generated CycloneDX profile. Count top-level
// entities once, even when dual output has a second representation.
func readQuality(dir, kind string) (profileQuality, error) {
	row := profileQuality{Kind: kind, State: "not_generated"}
	f, err := os.Open(filepath.Join(dir, kind+".cdx.json"))
	if os.IsNotExist(err) {
		return row, nil
	}
	if err != nil {
		return row, err
	}
	defer f.Close()
	var doc struct{ Components, Services, Formulation []struct{} }
	if err = json.NewDecoder(f).Decode(&doc); err != nil {
		return row, err
	}
	row.Components = len(doc.Components)
	row.Services = len(doc.Services)
	row.Formulations = len(doc.Formulation)
	row.State = "observed"
	if row.Components+row.Services+row.Formulations == 0 {
		row.State = "no_evidence"
	}
	return row, nil
}

func writeQuality(out, profiles string, report summary) error {
	q := qualityReport{Schema: "koda-collection-quality-v1", Version: version, Status: report.Status, ExcludedPaths: len(report.ExcludedPaths) + len(report.ExcludedDirectories), Measures: []qualityMeasure{}, Issues: []qualityIssue{}}
	var sockets int64
	groups := map[qualityIssue]int{}
	counts := map[string]int{}
	for _, i := range report.Issues {
		if i.Code == "socket_owner_unobserved" {
			sockets += i.Observed
		}
		key := issueGroup(i)
		groups[key]++
		counts[key.Kind]++
	}
	for k, n := range groups {
		k.Count = n
		q.Issues = append(q.Issues, k)
	}
	sort.Slice(q.Issues, func(i, j int) bool {
		a, b := q.Issues[i], q.Issues[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Code < b.Code
	})
	for _, kind := range []string{"sbom", "hbom", "cbom", "obom", "aibom", "saasbom", "mbom"} {
		row, err := readQuality(profiles, kind)
		if err != nil {
			return err
		}
		row.IssueCount = counts[kind]
		if row.IssueCount > 0 && row.State != "not_generated" {
			row.State = "partial"
		}
		scope := report.qualityScope
		switch kind {
		case "saasbom":
			row.evidenceScope(scope.serviceInput, scope.services)
		case "mbom":
			row.evidenceScope(scope.manufacturingInput, scope.manufacturing)
		case "obom":
			row.UnattributedSockets = sockets
		}
		q.Profiles = append(q.Profiles, row)
	}
	if c := report.Completeness; c != nil {
		if v := c.PackageLicenses; v != nil {
			q.measure("Packages with license evidence", v.WithLicenseEvidence, v.CatalogedPackages)
		}
		if v := c.ProcessOwners; v != nil {
			q.measure("Observed processes with executable package owners", v.WithExecutablePackageOwner, v.ObservedProcesses)
		}
		if v := c.Firmware; v != nil {
			q.measure("Firmware records with version evidence", v.WithVersionEvidence, v.ObservedRecords)
		}
		if v := c.ModelArtifacts; v != nil {
			remaining := 0
			for _, d := range report.ModelDiscovery {
				remaining += d.Diagnostics.RemainingArtifacts
			}
			q.measure("Model artifact paths with metadata", v.MetadataObservedPaths, v.CandidatePaths+remaining)
		}
	}
	var html bytes.Buffer
	t, err := template.New("report").Parse(qualityHTML)
	if err != nil {
		return err
	}
	if err = t.Execute(&html, q); err != nil {
		return err
	}
	if err = collect.WriteJSON(out, "collection-quality.json", q); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(out, "collection-quality.html"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(html.Bytes()); err != nil {
		f.Close()
		return fmt.Errorf("quality report: %w", err)
	}
	return f.Close()
}
