// Package snapshotdiff compares checksum-bound observations from two local
// KODA collections without scanning either target again.
package snapshotdiff

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode"

	"koda.local/security-sbom-linux/internal/evidencefile"
	"koda.local/security-sbom-linux/internal/imagearchive"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

const (
	manifestName = "SHA256SUMS"
	maxManifest  = 1 << 20
	maxEvidence  = int64(8) << 30
	maxRecord    = 64 << 20
)

type collection struct {
	Schema, Status        string
	Source                struct{ Type, Path string }
	Host                  *model.HostIdentity
	ImageIdentity         *imagearchive.Identity
	ComparisonScope       *Scope
	Catalogers            []string
	ExcludedPaths         []string
	ExcludedDirectories   []string
	RuntimeContainerScope string
	Targets               []struct{ ID, Status string }
	Issues                []model.Issue
	PackageCount          int
	Limits                struct{ MaxFiles int64 }
	Integrity             *integrity
	Completeness          struct {
		ModelArtifacts *struct{ DiscoveryScopes int }
	}
}

type integrity struct {
	Findings []struct{ Path, Package, PURL, State string }
	Packages []struct {
		Package, PURL                                         string
		TargetFiles, CheckedFiles, MissingFiles, SkippedFiles int
	}
}

type snapshot struct {
	report       collection
	digest       string
	context      *model.Context
	rows         map[identity]map[string]fields
	evidence     map[string]bool
	discovered   bool
	fileCoverage map[string]bool
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func openRegular(root *os.Root, name string, maxBytes int64) (*os.File, os.FileInfo, error) {
	f, err := evidencefile.OpenRoot(root, name)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxBytes {
		f.Close()
		return nil, nil, fmt.Errorf("%s must be a bounded regular file", name)
	}
	return f, st, nil
}

func readManifest(ctx context.Context, root *os.Root) (map[string]string, string, error) {
	f, st, err := openRegular(root, manifestName, maxManifest)
	if err != nil {
		return nil, "", fmt.Errorf("checksum manifest: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(contextReader{ctx, f}, maxManifest+1))
	if err != nil {
		return nil, "", err
	}
	after, err := f.Stat()
	if err != nil || int64(len(raw)) != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return nil, "", fmt.Errorf("checksum manifest changed during reading")
	}
	sums := map[string]string{}
	scan := bufio.NewScanner(bytes.NewReader(raw))
	for scan.Scan() {
		digest, name, ok := strings.Cut(scan.Text(), "  ")
		if !ok || !validSHA256(digest) || name == "" || name == "." || name == ".." || name == manifestName ||
			strings.ContainsAny(name, "/\\:") || strings.ContainsFunc(name, unicode.IsControl) || sums[name] != "" {
			return nil, "", fmt.Errorf("invalid or duplicate checksum entry")
		}
		sums[name] = strings.ToLower(digest)
	}
	if err := scan.Err(); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(raw)
	return sums, hex.EncodeToString(sum[:]), nil
}

// consume reads and verifies the bytes used by a parser in a single pass. No
// snapshot-derived pathname can address a subdirectory, device or link target.
func consume(ctx context.Context, root *os.Root, name, expected string, limit int64, parse func(io.Reader) error) error {
	f, before, err := openRegular(root, name, limit)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	defer f.Close()
	source := &io.LimitedReader{R: contextReader{ctx, f}, N: before.Size() + 1}
	h := sha256.New()
	r := io.TeeReader(source, h)
	if parse != nil {
		if err := parse(r); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	if _, err := io.Copy(io.Discard, r); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	after, err := root.Lstat(name)
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() ||
		source.N != 1 || !after.ModTime().Equal(before.ModTime()) {
		return fmt.Errorf("%s changed during reading", name)
	}
	if hex.EncodeToString(h.Sum(nil)) != expected {
		return fmt.Errorf("checksum mismatch for %s", name)
	}
	return nil
}

// decode verifies EOF as well as the expected JSON value.
func decode(r io.Reader, dst any) error {
	d := json.NewDecoder(r)
	if err := d.Decode(dst); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("unexpected content following JSON document")
	}
	return nil
}

var primaryNames = []string{
	"collection.json", "context.json", "assets.json", "sbom.cdx.json",
	"sbom.cdx-1.7.json", "sbom.spdx.json", "aibom.cdx.json", "mlbom.cdx.json", "saasbom.cdx.json",
}

func load(ctx context.Context, dir string) (*snapshot, error) {
	root, err := localfs.OpenCanonicalDirectory(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	sums, sum, err := readManifest(ctx, root)
	if err != nil {
		return nil, err
	}
	for _, name := range primaryNames {
		if _, err := root.Lstat(name); err == nil && sums[name] == "" {
			return nil, fmt.Errorf("evidence file %s is absent from the checksum manifest", name)
		} else if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
	}
	if sums["collection.json"] == "" {
		return nil, fmt.Errorf("collection.json checksum required")
	}
	s := &snapshot{digest: sum, rows: map[identity]map[string]fields{}, evidence: map[string]bool{}}
	if err := consume(ctx, root, "collection.json", sums["collection.json"], maxRecord,
		func(r io.Reader) error { return decode(r, &s.report) }); err != nil {
		return nil, err
	}
	if s.report.Schema != "koda-sbom-collection-v1" || (s.report.Status != "completed" && s.report.Status != "partial") || s.report.Source.Type == "" {
		return nil, fmt.Errorf("expected a completed or partial KODA collection")
	}
	delete(sums, "collection.json")
	s.discovered = s.report.Completeness.ModelArtifacts != nil && s.report.Completeness.ModelArtifacts.DiscoveryScopes > 0
	parsers := map[string]func(io.Reader) error{
		"context.json": s.readContext,
		"assets.json":  s.readAssets,
	}
	for _, name := range []string{"sbom.cdx.json", "sbom.cdx-1.7.json", "sbom.spdx.json"} {
		if sums[name] != "" {
			if name == "sbom.spdx.json" {
				parsers[name] = s.readSPDX
			} else {
				parsers[name] = s.readSoftware
			}
			break
		}
	}
	if sums["aibom.cdx.json"] != "" && sums["mlbom.cdx.json"] != "" {
		return nil, fmt.Errorf("ambiguous AI BOM evidence")
	}
	for _, name := range []string{"aibom.cdx.json", "mlbom.cdx.json"} {
		if sums[name] != "" {
			parsers[name] = s.readModels
		}
	}
	parsers["saasbom.cdx.json"] = s.readServices
	names := make([]string, 0, len(sums))
	for name := range sums {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		limit := maxEvidence
		if name == "context.json" || name == "assets.json" {
			limit = maxRecord
		}
		if err := consume(ctx, root, name, sums[name], limit, parsers[name]); err != nil {
			return nil, err
		}
	}
	if s.report.PackageCount > 0 && !s.evidence["software"] {
		return nil, fmt.Errorf("software inventory is missing")
	}
	s.addMissingIntegrity()
	s.recordFileCoverage()
	return s, nil
}

func validSHA256(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
