package collect

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

const (
	IntegrityModifiedProperty = "koda:integrity:modified"
	IntegrityMissingProperty  = "koda:integrity:missing"
	// IntegrityHashProperty holds "<sha256>  <path>" of one installed package
	// file, in the form `sha256sum -c` reads.
	IntegrityHashProperty = "koda:integrity:sha256"
	maxIntegrityFindings  = 1000
	maxIntegrityFileBytes = 512 << 20
	// DefaultIntegrityBudget bounds hashing on large servers.
	DefaultIntegrityBudget = int64(8) << 30
)

// IntegrityFinding is one installed executable or library whose content no
// longer matches the digest its package database recorded.
type IntegrityFinding struct {
	Path    string `json:"path"`
	Package string `json:"package"`
	PURL    string `json:"purl,omitempty"`
	State   string `json:"state"` // modified or missing
	id      artifact.ID
}

// IntegrityResult summarises unique paths across the scan. Packages counts
// each owned path independently, including paths shared with other packages.
type IntegrityResult struct {
	Status        string                     `json:"status"` // completed, partial, not_applicable
	TargetFiles   int                        `json:"targetFiles"`
	CheckedFiles  int                        `json:"checkedFiles"`
	ModifiedFiles int                        `json:"modifiedFiles"`
	MissingFiles  int                        `json:"missingFiles"`
	SkippedFiles  int                        `json:"skippedFiles"` // paths with no check or missing verdict
	BytesHashed   int64                      `json:"bytesHashed"`
	BudgetBytes   int64                      `json:"budgetBytes"`
	Packages      []PackageIntegrityCoverage `json:"packages,omitempty"`
	Findings      []IntegrityFinding         `json:"findings,omitempty"`
	Limitations   []string                   `json:"limitations,omitempty"`
	hashes        []fileHash
}

type PackageIntegrityCoverage struct {
	ID               artifact.ID    `json:"id"`
	Package          string         `json:"package"`
	Version          string         `json:"version,omitempty"`
	PURL             string         `json:"purl,omitempty"`
	TargetFiles      int            `json:"targetFiles"`
	CheckedFiles     int            `json:"checkedFiles"`
	ModifiedFiles    int            `json:"modifiedFiles"`
	MissingFiles     int            `json:"missingFiles"`
	SkippedFiles     int            `json:"skippedFiles"`
	SkipReasons      map[string]int `json:"skipReasons,omitempty"`
	VerificationRate *float64       `json:"verificationRate,omitempty"` // checked / target, from 0 to 1
}

type fileHash struct {
	id           artifact.ID
	path, sha256 string
}

type packageFile struct {
	path, algorithm, digest string
}

// Only executable and library paths are targets. Configuration files, RPM
// ghosts and known non-regular RPM entries are outside this check's scope.
func packageFiles(item pkg.Package) ([]packageFile, bool) {
	var files []packageFile
	add := func(p, algorithm, digest string) {
		if isBinaryPath(p) {
			files = append(files, packageFile{p, algorithm, digest})
		}
	}
	switch meta := item.Metadata.(type) {
	case pkg.RpmDBEntry:
		for _, f := range meta.Files {
			mode := f.Mode & 0170000
			if (mode == 0 || mode == 0100000) && !strings.ContainsAny(f.Flags, "cg") {
				add(f.Path, f.Digest.Algorithm, f.Digest.Value)
			}
		}
	case pkg.DpkgDBEntry:
		for _, f := range meta.Files {
			if f.IsConfigFile {
				continue
			}
			if f.Digest == nil {
				add(f.Path, "", "")
			} else {
				add(f.Path, f.Digest.Algorithm, f.Digest.Value)
			}
		}
	case pkg.ApkDBEntry:
		for _, f := range meta.Files {
			if f.Digest == nil {
				add(f.Path, "", "")
			} else {
				add(f.Path, f.Digest.Algorithm, f.Digest.Value)
			}
		}
	default:
		return nil, false
	}
	return files, true
}

func isBinaryPath(p string) bool {
	dir, base := path.Dir(p), path.Base(p)
	for _, part := range strings.Split(dir, "/") {
		if part == "bin" || part == "sbin" || part == "libexec" {
			return true
		}
	}
	return strings.HasSuffix(base, ".so") || strings.Contains(base, ".so.")
}

func newHash(algorithm string) (hash.Hash, func([]byte) string) {
	hexOf := func(b []byte) string { return hex.EncodeToString(b) }
	switch algorithm {
	case "md5":
		return md5.New(), hexOf
	case "sha1":
		return sha1.New(), hexOf
	case "sha224":
		return sha256.New224(), hexOf
	case "sha256":
		return sha256.New(), hexOf
	case "sha384":
		return sha512.New384(), hexOf
	case "sha512":
		return sha512.New(), hexOf
	case "'Q1'+base64(sha1)":
		return sha1.New(), func(b []byte) string { return "Q1" + base64.StdEncoding.EncodeToString(b) }
	}
	return nil, nil
}

type integrityOwner struct {
	index int
	files []packageFile
}

type integrityTarget struct {
	path   string
	owners []integrityOwner
}

type digestCheck struct {
	hash.Hash
	encode func([]byte) string
}

func (c digestCheck) valid(algorithm, expected string) bool {
	if algorithm == "'Q1'+base64(sha1)" {
		payload, ok := strings.CutPrefix(expected, "Q1")
		data, err := base64.StdEncoding.DecodeString(payload)
		return ok && err == nil && c.encode(data) == expected && len(data) == c.Size()
	}
	return len(expected) == 2*c.Size() && validHex(expected)
}

func validHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

func integrityTargets(inventory *sbom.SBOM, plan localfs.Plan, result *IntegrityResult) []integrityTarget {
	merged := usrMerged(plan.Root)
	var targets []integrityTarget
	byPath := map[string]int{}
	for _, item := range inventory.Artifacts.Packages.Sorted() {
		files, applicable := packageFiles(item)
		if !applicable {
			continue
		}
		owner := len(result.Packages)
		result.Packages = append(result.Packages, PackageIntegrityCoverage{ID: item.ID(), Package: item.Name, Version: item.Version})
		for _, f := range files {
			name := canonicalPath(f.path, merged)
			// Keep an explicitly excluded alias out of the admitted target's owners.
			original := canonicalPath(f.path, nil)
			if plan.ExcludesPath(original) {
				name = original
			}
			i, exists := byPath[name]
			if !exists {
				i = len(targets)
				byPath[name] = i
				targets = append(targets, integrityTarget{path: name})
			}
			t := &targets[i]
			if len(t.owners) == 0 || t.owners[len(t.owners)-1].index != owner {
				t.owners = append(t.owners, integrityOwner{index: owner})
				result.Packages[owner].TargetFiles++
			}
			o := &t.owners[len(t.owners)-1]
			o.files = append(o.files, f)
		}
	}
	return targets
}

// VerifyPackageFiles checks only paths admitted by preflight. Every target is
// accounted for even when verification cannot start or is interrupted.
func VerifyPackageFiles(ctx context.Context, inventory *sbom.SBOM, plan localfs.Plan, budget int64) IntegrityResult {
	result := IntegrityResult{Status: "not_applicable", BudgetBytes: max(0, budget)}
	if inventory == nil || inventory.Artifacts.Packages == nil {
		return result
	}
	targets := integrityTargets(inventory, plan, &result)
	result.TargetFiles = len(targets)
	if len(targets) == 0 {
		return result
	}
	result.Status = "completed"
	root, rootErr := plan.OpenRoot()
	if rootErr == nil {
		defer root.Close()
	}
	present := make(map[string]bool, len(plan.Paths))
	for _, p := range plan.Paths {
		present[p] = true
	}
	buffer := make([]byte, 32*1024)
	for _, target := range targets {
		reason := ""
		switch {
		case ctx.Err() != nil:
			reason = "cancelled"
		case plan.FiltersPath(target.path):
			reason = "excluded"
		case rootErr != nil:
			reason = "root_unavailable"
		case plan.ExcludesPath(target.path):
			reason = "preflight_unavailable"
		case !present[target.path]:
			reason = "outside_index"
			if _, err := plan.LstatIndexed(root, target.path); errors.Is(err, fs.ErrNotExist) {
				reason = "missing"
			} else if errors.Is(err, fs.ErrPermission) {
				reason = "unreadable"
			}
		}
		if reason != "" {
			result.recordUnverified(target, reason)
			continue
		}
		result.verifyTarget(ctx, plan, root, target, buffer)
	}
	for i := range result.Packages {
		p := &result.Packages[i]
		if p.TargetFiles > 0 {
			rate := float64(p.CheckedFiles) / float64(p.TargetFiles)
			p.VerificationRate = &rate
		}
	}
	result.Limitations = append(result.Limitations,
		"Targets are executables and shared libraries listed in cataloged RPM, dpkg or apk records",
		"Verification rates count digest comparisons over recorded targets, including skipped and missing files",
		"Prelinked binaries (older Red Hat releases) differ from their package digest without being replaced",
	)
	findings := 0
	for _, p := range result.Packages {
		findings += p.ModifiedFiles + p.MissingFiles
	}
	if findings > len(result.Findings) {
		result.Limitations = append(result.Limitations, "The findings list is bounded; package counts include findings beyond that limit")
	}
	return result
}

func (r *IntegrityResult) skip(owner integrityOwner, reason string) {
	p := &r.Packages[owner.index]
	p.SkippedFiles++
	if p.SkipReasons == nil {
		p.SkipReasons = map[string]int{}
	}
	p.SkipReasons[reason]++
	r.Status = "partial"
}

func (r *IntegrityResult) finding(owner integrityOwner, path, state string) {
	if len(r.Findings) < maxIntegrityFindings {
		p := r.Packages[owner.index]
		r.Findings = append(r.Findings, IntegrityFinding{Path: path, Package: p.Package, State: state, id: p.ID})
	}
}

func (r *IntegrityResult) recordUnverified(target integrityTarget, reason string) {
	if reason == "missing" {
		r.MissingFiles++
		for _, owner := range target.owners {
			r.Packages[owner.index].MissingFiles++
			r.finding(owner, target.path, reason)
		}
		return
	}
	r.SkippedFiles++
	for _, owner := range target.owners {
		r.skip(owner, reason)
	}
}

func (r *IntegrityResult) verifyTarget(ctx context.Context, plan localfs.Plan, root *os.Root, target integrityTarget, buffer []byte) {
	sum := sha256.New()
	checks := map[string]digestCheck{"sha256": {sum, hex.EncodeToString}}
	ownerReasons := make([]string, len(target.owners))
	usable := false
	for i, owner := range target.owners {
		for _, f := range owner.files {
			check, exists := checks[f.algorithm]
			if !exists {
				check.Hash, check.encode = newHash(f.algorithm)
				checks[f.algorithm] = check
			}
			reason := ""
			switch {
			case f.digest == "":
				reason = "no_database_digest"
			case check.Hash == nil:
				reason = "unsupported_digest"
			case !check.valid(f.algorithm, f.digest):
				reason = "invalid_digest"
			}
			if reason != "" {
				ownerReasons[i] = reason
			}
		}
		usable = usable || ownerReasons[i] == ""
	}
	if !usable {
		r.SkippedFiles++
		for i, owner := range target.owners {
			r.skip(owner, ownerReasons[i])
		}
		return
	}

	var writers []io.Writer
	for _, check := range checks {
		if check.Hash != nil {
			writers = append(writers, check.Hash)
		}
	}
	digest, reason := r.readTarget(ctx, plan, root, target.path, sum, io.MultiWriter(writers...), buffer)
	if reason != "" {
		r.recordUnverified(target, reason)
		return
	}
	r.CheckedFiles++
	modified := false
	for i, owner := range target.owners {
		p := &r.Packages[owner.index]
		r.hashes = append(r.hashes, fileHash{id: p.ID, path: target.path, sha256: digest})
		if ownerReasons[i] != "" {
			r.skip(owner, ownerReasons[i])
			continue
		}
		p.CheckedFiles++
		for _, f := range owner.files {
			check := checks[f.algorithm]
			actual := check.encode(check.Sum(nil))
			matches := actual == f.digest
			if f.algorithm != "'Q1'+base64(sha1)" {
				matches = strings.EqualFold(actual, f.digest)
			}
			if !matches {
				p.ModifiedFiles++
				r.finding(owner, target.path, "modified")
				modified = true
				break
			}
		}
	}
	if modified {
		r.ModifiedFiles++
	}
}

type integrityReader struct {
	ctx context.Context
	io.Reader
}

func (r integrityReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

func (r *IntegrityResult) readTarget(ctx context.Context, plan localfs.Plan, root *os.Root, name string, sum hash.Hash, w io.Writer, buffer []byte) (string, string) {
	f, before, err := plan.OpenIndexedRegular(root, name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "missing"
	}
	if err != nil {
		return "", "unreadable"
	}
	defer f.Close()
	if before.Size() > maxIntegrityFileBytes {
		return "", "file_size_limit"
	}
	if before.Size() > r.BudgetBytes-r.BytesHashed {
		return "", "budget"
	}
	// Bound the copy by the admitted size. A growing file cannot consume
	// extra budget, and the second stat prevents accepting its hashed prefix.
	n, err := io.CopyBuffer(w, io.LimitReader(integrityReader{ctx, f}, before.Size()), buffer)
	r.BytesHashed += n
	if ctx.Err() != nil {
		return "", "cancelled"
	}
	if err != nil {
		return "", "read_error"
	}
	after, err := plan.LstatIndexed(root, name)
	if err != nil || n != before.Size() || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return "", "changed"
	}
	return hex.EncodeToString(sum.Sum(nil)), ""
}

// Issue turns incomplete integrity observations into the regular scan status.
func (r IntegrityResult) Issue() *model.Issue {
	if r.Status != "partial" {
		return nil
	}
	return &model.Issue{Collector: "package-integrity", Status: "incomplete", Code: "package_integrity_incomplete", Message: "one or more package file targets could not be verified; see integrity skip reasons"}
}

// ResolvePURLs picks up privacy-scrubbed identifiers without changing ownership.
func (r *IntegrityResult) ResolvePURLs(inventory *sbom.SBOM) {
	for i := range r.Packages {
		if item := inventory.Artifacts.Packages.Package(r.Packages[i].ID); item != nil {
			r.Packages[i].PURL = item.PURL
		}
	}
	for i := range r.Findings {
		if item := inventory.Artifacts.Packages.Package(r.Findings[i].id); item != nil {
			r.Findings[i].PURL = item.PURL
		}
	}
}

type integrityAnnotation struct {
	properties [][2]string
	complete   bool
}

// annotations keeps ownership tied to the package occurrence. Distinct
// occurrences can have the same PURL after privacy scrubbing.
func (r IntegrityResult) annotations() map[artifact.ID]integrityAnnotation {
	out := make(map[artifact.ID]integrityAnnotation)
	for _, p := range r.Packages {
		if p.TargetFiles > 0 && p.TargetFiles == p.CheckedFiles {
			out[p.ID] = integrityAnnotation{complete: true}
		}
	}
	for _, f := range r.Findings {
		name := IntegrityModifiedProperty
		if f.State == "missing" {
			name = IntegrityMissingProperty
		}
		a := out[f.id]
		a.properties = append(a.properties, [2]string{name, "/" + f.Path})
		out[f.id] = a
	}
	for _, f := range r.hashes {
		a := out[f.id]
		a.properties = append(a.properties, [2]string{IntegrityHashProperty, f.sha256 + "  /" + f.path})
		out[f.id] = a
	}
	return out
}
