package domainbom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
	"path"
	"strings"
)

type ManufacturingDiscovery struct {
	Components, Services, Dependencies, Formulation []map[string]any
	Issues                                          []model.Issue
}

// DiscoverManufacturing reads only already admitted evidence and local subjects.
// Source hashes establish file identity. They do not authenticate a declaration.
func DiscoverManufacturing(ctx context.Context, plan localfs.Plan, scope string) (ManufacturingDiscovery, error) {
	result := ManufacturingDiscovery{}
	root, err := plan.OpenRoot()
	if err != nil {
		return result, err
	}
	defer root.Close()
	admitted := map[string]bool{}
	for _, p := range plan.Paths {
		admitted[p] = true
	}
	issue := func(p, code string) {
		if len(result.Issues) < 100 {
			result.Issues = append(result.Issues, model.Issue{Collector: "manufacturing-discovery", Target: scope, Status: "incomplete", Code: code, Path: p, Message: "manufacturing declaration could not be verified completely"})
		}
	}
	read := func(p string, limit int64) ([]byte, bool) {
		if !admitted[p] || plan.ExcludesPath(p) {
			return nil, false
		}
		f, st, e := plan.OpenIndexedRegular(root, p)
		if e != nil {
			return nil, false
		}
		defer f.Close()
		if st.Size() > limit {
			return nil, false
		}
		b, e := io.ReadAll(io.LimitReader(&contextReader{ctx, f}, limit+1))
		return b, e == nil && int64(len(b)) <= limit
	}
	files := 0
	var artifactBytes int64
	for _, p := range plan.Paths {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		base := strings.ToLower(path.Base(p))
		if !(strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".intoto")) || !(strings.Contains(base, "manufact") || strings.Contains(base, "provenance") || strings.Contains(base, "attestation") || strings.Contains(base, "slsa") || strings.HasSuffix(base, ".intoto")) {
			continue
		}
		files++
		if files > 100 {
			issue(p, "manufacturing_evidence_limit")
			break
		}
		raw, ok := read(p, maxEvidenceBytes)
		if !ok {
			issue(p, "manufacturing_evidence_unreadable")
			continue
		}
		var head struct {
			Schema string
			Type   string `json:"_type"`
		}
		if uniqueJSON(raw) != nil || json.Unmarshal(raw, &head) != nil {
			issue(p, "manufacturing_evidence_invalid")
			continue
		}
		if head.Schema != "koda-manufacturing-1" && head.Type != "https://in-toto.io/Statement/v1" {
			continue
		}
		actual := ""
		if head.Type != "" {
			var statement slsaStatement
			if json.Unmarshal(raw, &statement) != nil || len(statement.Subject) > maxItems {
				issue(p, "manufacturing_evidence_invalid")
				continue
			}
			for index, subject := range statement.Subject {
				if index >= 16 || artifactBytes >= 256<<20 {
					issue(p, "manufacturing_artifact_limit")
					break
				}
				name := path.Clean(subject.Name)
				if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") || !digestOK(subject.Digest["sha256"]) {
					continue
				}
				candidate := path.Join(path.Dir(p), name)
				bytes, ok := read(candidate, 64<<20)
				if !ok {
					continue
				}
				artifactBytes += int64(len(bytes))
				sum := sha256.Sum256(bytes)
				hash := hex.EncodeToString(sum[:])
				if hash == subject.Digest["sha256"] {
					actual = hash
					break
				}
			}
			if actual == "" {
				issue(p, "manufacturing_subject_unverified")
				continue
			}
		}
		sum := sha256.Sum256(raw)
		d := newDocument()
		if err := loadProvenanceRaw(ctx, ProvenanceInput{}, raw, hex.EncodeToString(sum[:]), d, actual); err != nil {
			issue(p, "manufacturing_evidence_invalid")
			continue
		}
		if len(result.Components)+len(d.components)+len(result.Services)+len(d.services) > maxItems {
			issue(p, "manufacturing_item_limit")
			break
		}
		for _, component := range d.components {
			props, _ := component["properties"].([]property)
			component["properties"] = append(props, prop("signature-verification", "unverified"), prop("discovery", "admitted-manufacturing-evidence"))
		}
		result.Components = append(result.Components, d.components...)
		result.Services = append(result.Services, d.services...)
		result.Dependencies = append(result.Dependencies, d.dependencies...)
		result.Formulation = append(result.Formulation, d.formulas...)
	}
	return result, nil
}

func AddDiscoveredManufacturing(ctx context.Context, docs map[string][]byte, found []ManufacturingDiscovery, dual bool) error {
	items := map[string][]object{}
	var issues []model.Issue
	for _, d := range found {
		items["components"] = append(items["components"], d.Components...)
		items["services"] = append(items["services"], d.Services...)
		items["dependencies"] = append(items["dependencies"], d.Dependencies...)
		items["formulation"] = append(items["formulation"], d.Formulation...)
		issues = append(issues, d.Issues...)
	}
	return mergeDiscovered(ctx, docs, "mbom", "admitted manufacturing declarations and hash-matched build subjects; signatures unverified", []property{prop("discovery", "admitted-local-evidence"), prop("signature-verification", "unverified")}, items, issues, dual)
}
