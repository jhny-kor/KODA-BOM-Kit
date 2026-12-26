package snapshotdiff

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

// Scope records where a scan looked without publishing the original local
// directory or archive pathname.
type Scope struct {
	Kind          string   `json:"kind"`
	Targets       []string `json:"targets"`
	FiltersSHA256 string   `json:"filtersSha256"`
}

func NewScope(kind string, targets, patterns, excludedDirs []string) *Scope {
	s := &Scope{Kind: kind, Targets: make([]string, 0, len(targets))}
	for _, path := range targets {
		sum := sha256.Sum256([]byte(kind + "\x00" + path))
		s.Targets = append(s.Targets, hex.EncodeToString(sum[:]))
	}
	data, _ := json.Marshal([2][]string{sortedSet(patterns), sortedSet(excludedDirs)})
	sum := sha256.Sum256(data)
	s.FiltersSHA256 = hex.EncodeToString(sum[:])
	return s
}

type identity struct {
	category, name, path string
}
type fields map[string]any

type Change struct {
	Category string `json:"category"`
	Identity string `json:"identity"`
	Path     string `json:"path,omitempty"`
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Before   fields `json:"before,omitempty"`
	After    fields `json:"after,omitempty"`
}

type reportInput struct {
	ManifestSHA256 string `json:"manifestSha256"`
	Status         string `json:"status"`
	SourceType     string `json:"sourceType"`
}

type comparisonScope struct {
	Target  string   `json:"target"`
	Reasons []string `json:"reasons,omitempty"`
}

type Report struct {
	Schema  string          `json:"schema"`
	Before  reportInput     `json:"before"`
	After   reportInput     `json:"after"`
	Scope   comparisonScope `json:"scope"`
	Counts  map[string]int  `json:"counts"`
	Changes []Change        `json:"changes"`
}

// Compare rejects known target mismatches. Older directory scans may not
// identify their target, so their one-sided observations stay unresolved.
func Compare(ctx context.Context, beforePath, afterPath string) (*Report, error) {
	read := func(dir, label string) (*snapshot, error) {
		safe, err := localfs.ResolveLocal(dir)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		s, err := load(ctx, safe)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		return s, nil
	}
	before, err := read(beforePath, "before")
	if err != nil {
		return nil, err
	}
	after, err := read(afterPath, "after")
	if err != nil {
		return nil, err
	}
	return compare(ctx, before, after)
}

func compare(ctx context.Context, before, after *snapshot) (*Report, error) {
	scope, err := compareScope(before, after)
	if err != nil {
		return nil, err
	}
	out := &Report{
		Schema:  "koda-sbom-diff-v1",
		Before:  reportInput{before.digest, before.report.Status, before.report.Source.Type},
		After:   reportInput{after.digest, after.report.Status, after.report.Source.Type},
		Scope:   scope,
		Counts:  map[string]int{"added": 0, "removed": 0, "changed": 0, "not_observed": 0},
		Changes: []Change{},
	}
	ids := make([]identity, 0, len(before.rows)+len(after.rows))
	for key := range before.rows {
		ids = append(ids, key)
	}
	for key := range after.rows {
		if before.rows[key] == nil {
			ids = append(ids, key)
		}
	}
	slices.SortFunc(ids, func(a, b identity) int {
		for _, pair := range [][2]string{{a.category, b.category}, {a.name, b.name}, {a.path, b.path}} {
			if n := strings.Compare(pair[0], pair[1]); n != 0 {
				return n
			}
		}
		return 0
	})
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		old, current := unmatched(before.rows[id], after.rows[id]), unmatched(after.rows[id], before.rows[id])
		add := func(status, reason string, a, b fields) {
			out.Changes = append(out.Changes, Change{id.category, id.name, id.path, status, reason, a, b})
			out.Counts[status]++
		}
		switch {
		case len(old) == 1 && len(current) == 1:
			status, reason := changed(id.category, old[0], current[0], scope)
			add(status, reason, old[0], current[0])
		case len(old) > 0 && len(current) > 0:
			for _, a := range old {
				add("not_observed", "ambiguous_identity", a, nil)
			}
			for _, b := range current {
				add("not_observed", "ambiguous_identity", nil, b)
			}
		default:
			removeReason := absenceReason(after, id, scope)
			for _, a := range old {
				if id.category == "installed_file" && a["state"] == "missing" {
					continue
				}
				status := "removed"
				if removeReason != "" {
					status = "not_observed"
				}
				add(status, removeReason, a, nil)
			}
			addReason := absenceReason(before, id, scope)
			for _, b := range current {
				if id.category == "installed_file" && b["state"] == "missing" {
					continue
				}
				status := "added"
				if addReason != "" {
					status = "not_observed"
				}
				add(status, addReason, nil, b)
			}
		}
	}
	return out, ctx.Err()
}

func unmatched(a, b map[string]fields) []fields {
	var keys []string
	for text := range a {
		if b[text] == nil {
			keys = append(keys, text)
		}
	}
	slices.Sort(keys)
	var rows []fields
	for _, key := range keys {
		rows = append(rows, a[key])
	}
	return rows
}

func changed(category string, before, after fields, scope comparisonScope) (string, string) {
	if slices.Contains(scope.Reasons, "target_selection_changed") {
		return "not_observed", "target_selection_changed"
	}
	if category == "installed_file" && before["state"] != after["state"] {
		if scope.Target != "matched" {
			return "not_observed", "target_unverified"
		}
		if after["state"] == "missing" {
			return "removed", "confirmed_missing"
		}
		if before["state"] == "missing" {
			return "added", "previously_confirmed_missing"
		}
	}
	for key, value := range before {
		if category == "firewall" && key == "unresolvedRules" {
			continue
		}
		if other, ok := after[key]; ok && canonical(value) != canonical(other) {
			return "changed", ""
		}
	}
	return "not_observed", "field_evidence_missing"
}

func absenceReason(s *snapshot, id identity, scope comparisonScope) string {
	if scope.Target != "matched" {
		return "target_unverified"
	}
	if len(scope.Reasons) > 0 {
		return "collection_scope_changed"
	}
	if s.report.Status != "completed" {
		return "partial_collection"
	}
	if strings.HasPrefix(id.path, "import:") {
		return "supplied_asset_scope_unverified"
	}
	switch id.category {
	case "installed_file":
		if !s.fileCoverage[id.name] {
			return "file_presence_unverified"
		}
	case "software":
		if !s.evidence["software"] {
			return "software_evidence_unavailable"
		}
	case "device", "firmware":
		if !s.evidence["assets"] || s.context == nil || s.context.Mode != "live-host" || s.context.Status != "completed" ||
			hasIssues(s.report.Issues, "hardware", "asset-import") {
			return "hardware_evidence_unavailable"
		}
	case "certificate", "security_configuration":
		if !s.evidence["assets"] || !s.evidence["software"] || hasIssues(s.report.Issues, "certificates", "asset-import", "crypto-configuration") {
			return "certificate_evidence_unavailable"
		}
	case "service", "security_setting", "firewall":
		if s.context == nil || s.context.Mode == "disabled" || s.context.Status != "completed" || hasIssues(s.context.Issues, "host-context") {
			return "context_unavailable"
		}
	case "kernel_security_option":
		if s.context == nil || s.context.KernelConfig == nil || s.context.Status != "completed" {
			return "kernel_config_unavailable"
		}
	case "listening_port":
		if s.context == nil || s.context.Mode != "live-host" || s.context.Status != "completed" || hasIssues(s.context.Issues, "host-context") {
			return "runtime_evidence_unavailable"
		}
	case "model", "model_artifact":
		if !s.discovered || hasIssues(s.report.Issues, "ai-models") {
			return "model_discovery_unverified"
		}
	case "explicit_model":
		return "selected_model_inputs_unverified"
	case "declared_service":
		return "service_input_scope_unverified"
	}
	return ""
}

func hasIssues(issues []model.Issue, collectors ...string) bool {
	return slices.ContainsFunc(issues, func(issue model.Issue) bool {
		return slices.Contains(collectors, issue.Collector)
	})
}

func compareScope(before, after *snapshot) (comparisonScope, error) {
	a, b := before.report, after.report
	report := comparisonScope{Target: "unverified"}
	if a.Source.Type != b.Source.Type {
		return report, fmt.Errorf("collection source types differ")
	}
	xKind, yKind := targetKind(before), targetKind(after)
	if xKind != "" && yKind != "" && xKind != yKind {
		return report, fmt.Errorf("recorded collection target kinds differ")
	}
	if len(a.Targets) != len(b.Targets) {
		report.Reasons = append(report.Reasons, "target_selection_changed")
	}
	for _, c := range []collection{a, b} {
		if slices.ContainsFunc(c.Targets, func(target struct{ ID, Status string }) bool { return target.Status != "completed" }) {
			report.Reasons = append(report.Reasons, "partial_target")
			break
		}
	}
	matched, err := matchHost(a.Host, b.Host)
	if err != nil {
		return report, err
	}
	if a.ComparisonScope != nil && b.ComparisonScope != nil {
		x, y := a.ComparisonScope, b.ComparisonScope
		if !slices.Equal(x.Targets, y.Targets) {
			if !slices.ContainsFunc(x.Targets, func(id string) bool { return slices.Contains(y.Targets, id) }) {
				return report, fmt.Errorf("recorded collection targets differ")
			}
			matched = false
			report.Reasons = append(report.Reasons, "target_selection_changed")
		} else if x.Kind != "live-host" && len(x.Targets) > 0 {
			matched = true
		}
		if x.FiltersSHA256 != y.FiltersSHA256 {
			report.Reasons = append(report.Reasons, "configured_filters_changed")
		}
	}
	if x, y := a.ImageIdentity, b.ImageIdentity; x != nil && y != nil {
		if x.OS != y.OS || x.Architecture != y.Architecture {
			return report, fmt.Errorf("image platforms differ")
		}
		matched = matched || x.ConfigDigest != "" && x.ConfigDigest == y.ConfigDigest ||
			x.ArchiveSHA256 != "" && x.ArchiveSHA256 == y.ArchiveSHA256
	}
	if !matched && a.Source.Path != b.Source.Path {
		return report, fmt.Errorf("recorded source paths differ")
	}
	if matched {
		report.Target = "matched"
	}
	if !slices.Equal(sortedSet(a.ExcludedPaths), sortedSet(b.ExcludedPaths)) ||
		!slices.Equal(sortedSet(a.ExcludedDirectories), sortedSet(b.ExcludedDirectories)) {
		report.Reasons = append(report.Reasons, "effective_exclusions_changed")
	}
	if !slices.Equal(sortedSet(a.Catalogers), sortedSet(b.Catalogers)) {
		report.Reasons = append(report.Reasons, "cataloger_selection_changed")
	}
	if a.Limits.MaxFiles != b.Limits.MaxFiles {
		report.Reasons = append(report.Reasons, "file_count_limit_changed")
	}
	if a.RuntimeContainerScope != b.RuntimeContainerScope {
		report.Reasons = append(report.Reasons, "container_scope_changed")
	}
	if contextMode(before) != contextMode(after) {
		report.Reasons = append(report.Reasons, "context_scope_changed")
	}
	report.Reasons = sortedSet(report.Reasons)
	return report, nil
}

func targetKind(s *snapshot) string {
	if scope := s.report.ComparisonScope; scope != nil {
		return scope.Kind
	}
	if mode := contextMode(s); mode == "live-host" || s.report.RuntimeContainerScope != "" {
		return "live-host"
	}
	if h := s.report.Host; h != nil && (h.MachineIDSHA256 != "" || h.ProductUUIDSHA256 != "" ||
		h.ProductSerialSHA256 != "" || h.BoardSerialSHA256 != "") {
		return "live-host"
	}
	if s.report.Source.Type == "filesystem" && (len(s.report.Targets) > 0 || contextMode(s) == "filesystem") {
		return "directory"
	}
	return ""
}

func contextMode(s *snapshot) string {
	if s.context != nil {
		return s.context.Mode
	}
	return ""
}

func matchHost(a, b *model.HostIdentity) (bool, error) {
	if a == nil || b == nil {
		return false, nil
	}
	if a.ObservationScope != "" && b.ObservationScope != "" && a.ObservationScope != b.ObservationScope {
		return false, fmt.Errorf("host observation scopes differ")
	}
	for _, pair := range [][2]string{{a.MachineIDSHA256, b.MachineIDSHA256}, {a.ProductUUIDSHA256, b.ProductUUIDSHA256},
		{a.ProductSerialSHA256, b.ProductSerialSHA256}, {a.BoardSerialSHA256, b.BoardSerialSHA256}, {a.AssetTag, b.AssetTag}} {
		if pair[0] == "" || pair[1] == "" {
			continue
		}
		if pair[0] != pair[1] {
			return false, fmt.Errorf("recorded host identities differ")
		}
		return true, nil
	}
	return false, nil
}

func sortedSet(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func canonical(value any) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}
