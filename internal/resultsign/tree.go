package resultsign

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"koda.local/security-sbom-linux/internal/evidencefile"
	"koda.local/security-sbom-linux/internal/localfs"
)

const (
	sumsFile           = "SHA256SUMS"
	maxEntries         = 250_000
	maxDepth           = 64
	maxManifestBytes   = 32 << 20
	maxCollectionBytes = 64 << 20
	readBufferBytes    = 128 << 10
	pemOverlapBytes    = 96
)

type treeEvidence struct {
	RootManifestSHA256 string `json:"rootManifestSha256"`
	SHA256             string `json:"sha256"`
	Files              int    `json:"files"`
	Directories        int    `json:"directories"`
}

type treeRecord struct {
	Path   string `json:"path"`
	Kind   string `json:"kind"`
	SHA256 string `json:"sha256,omitempty"`
}

type collectionReport struct {
	Schema     string
	Containers []struct{ Output string }
	Images     []struct{ Output string }
}

type snapshot struct {
	context context.Context
	dir     string
	mounts  []string
	key     os.FileInfo
	buffer  []byte
	encode  *json.Encoder
	entries map[string]os.FileInfo
	files   map[string]string
	sums    map[string]map[string]string
	reports map[string]collectionReport
	tree    treeEvidence
}

func scanTree(ctx context.Context, root *os.Root, dir string, key os.FileInfo, signed bool) (treeEvidence, error) {
	mounts, err := localfs.RemoteMounts()
	if err != nil {
		return treeEvidence{}, fmt.Errorf("cannot verify local filesystem mounts")
	}
	hash := sha256.New()
	s := &snapshot{context: ctx, dir: dir, mounts: mounts, key: key, buffer: make([]byte, readBufferBytes+pemOverlapBytes),
		encode: json.NewEncoder(hash), entries: map[string]os.FileInfo{}, files: map[string]string{},
		sums: map[string]map[string]string{}, reports: map[string]collectionReport{}}
	before, err := root.Stat(".")
	if err != nil {
		return treeEvidence{}, err
	}
	if err := s.walk(root, ".", 0, signed); err != nil {
		return treeEvidence{}, err
	}
	if err := s.validateManifests(); err != nil {
		return treeEvidence{}, err
	}
	// Catch a file or directory being replaced after its bytes were consumed.
	// The signature itself always authenticates the actual bytes that were read.
	for name, info := range s.entries {
		if err := ctx.Err(); err != nil {
			return treeEvidence{}, err
		}
		after, err := root.Lstat(filepath.FromSlash(name))
		if err != nil || !sameEntry(info, after) {
			return treeEvidence{}, fmt.Errorf("result entry changed during reading: %s", name)
		}
	}
	after, err := root.Stat(".")
	if err != nil || !sameEntry(before, after) {
		return treeEvidence{}, fmt.Errorf("result directory changed during reading")
	}
	s.tree.SHA256 = hex.EncodeToString(hash.Sum(nil))
	s.tree.RootManifestSHA256 = s.files[sumsFile]
	return s.tree, nil
}

func (s *snapshot) walk(root *os.Root, rel string, depth int, signed bool) error {
	if depth > maxDepth {
		return fmt.Errorf("result directory nesting limit exceeded")
	}
	f, err := root.Open(".")
	if err != nil {
		return err
	}
	budget := maxEntries - len(s.entries)
	names, err := f.Readdirnames(budget + 2)
	f.Close()
	if err != nil && err != io.EOF {
		return err
	}
	if len(names) > budget+1 || len(names) == budget+1 && !(signed && rel == "." && slices.Contains(names, SignatureFilename)) {
		return fmt.Errorf("result entry limit exceeded")
	}
	slices.Sort(names)
	for _, name := range names {
		if err := s.context.Err(); err != nil {
			return err
		}
		if !validComponent(name) {
			return fmt.Errorf("invalid result filename")
		}
		nameInTree := path.Join(rel, name)
		absolute := filepath.Join(s.dir, filepath.FromSlash(nameInTree))
		for _, mount := range s.mounts {
			if localfs.Within(mount, absolute) {
				return fmt.Errorf("result contains a remote or virtual filesystem")
			}
		}
		info, err := root.Lstat(name)
		if err != nil {
			return err
		}
		if rel == "." && name == SignatureFilename {
			if !signed {
				return fmt.Errorf("result already has %s", SignatureFilename)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("signature must be a regular file")
			}
			continue
		}
		if len(s.entries) >= maxEntries {
			return fmt.Errorf("result entry limit exceeded")
		}
		s.entries[nameInTree] = info
		if info.IsDir() {
			if err := s.walkChild(root, name, nameInTree, depth, info); err != nil {
				return err
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("result contains a symbolic link or special file: %s", nameInTree)
		}
		if s.key != nil && os.SameFile(s.key, info) {
			return fmt.Errorf("result directory contains a link to the external key")
		}
		if err := s.file(root, name, nameInTree, info); err != nil {
			return err
		}
	}
	return nil
}

func (s *snapshot) walkChild(parent *os.Root, name, rel string, depth int, info os.FileInfo) error {
	child, err := localfs.OpenEvidenceDirectory(parent, name)
	if err != nil {
		return err
	}
	defer child.Close()
	opened, err := child.Stat(".")
	if err != nil || !sameEntry(info, opened) {
		return fmt.Errorf("result directory changed during opening: %s", rel)
	}
	s.tree.Directories++
	if err := s.encode.Encode(treeRecord{Path: rel, Kind: "directory"}); err != nil {
		return err
	}
	return s.walk(child, rel, depth+1, false)
}

func (s *snapshot) file(root *os.Root, name, rel string, info os.FileInfo) error {
	var stash *bytes.Buffer
	if name == sumsFile || name == "collection.json" {
		limit := int64(maxCollectionBytes)
		if name == sumsFile {
			limit = maxManifestBytes
		}
		if info.Size() > limit {
			return fmt.Errorf("result metadata exceeds size limit: %s", rel)
		}
		stash = &bytes.Buffer{}
	}
	f, err := evidencefile.OpenRoot(root, name)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !sameEntry(info, opened) {
		return fmt.Errorf("result file changed during opening: %s", rel)
	}
	digest, err := hashFile(s.context, f, opened.Size(), s.buffer, stash, true)
	if err != nil {
		return fmt.Errorf("cannot hash %s: %w", rel, err)
	}
	after, err := f.Stat()
	if err != nil || !sameEntry(info, after) {
		return fmt.Errorf("result file changed during reading: %s", rel)
	}
	switch name {
	case sumsFile:
		sums, err := parseSums(stash.Bytes())
		if err != nil {
			return fmt.Errorf("invalid %s: %w", rel, err)
		}
		s.sums[path.Dir(rel)] = sums
	case "collection.json":
		var report collectionReport
		if err := json.Unmarshal(stash.Bytes(), &report); err != nil {
			return fmt.Errorf("invalid result collection metadata: %s", rel)
		}
		if report.Schema == "koda-sbom-collection-v1" {
			s.reports[path.Dir(rel)] = report
		}
	}
	s.files[rel] = digest
	s.tree.Files++
	return s.encode.Encode(treeRecord{Path: rel, Kind: "file", SHA256: digest})
}

func hashFile(ctx context.Context, f *os.File, size int64, buffer []byte, stash *bytes.Buffer, rejectPEM bool) (string, error) {
	if size < 0 || size == math.MaxInt64 {
		return "", fmt.Errorf("invalid regular file size")
	}
	h := sha256.New()
	limit := &io.LimitedReader{R: f, N: size + 1}
	var consumed int64
	carry := 0
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := limit.Read(buffer[carry:])
		if n > 0 {
			total := carry + n
			if rejectPEM && containsPEMKey(buffer[:total], consumed == int64(carry)) {
				return "", fmt.Errorf("result contains a PEM key")
			}
			_, _ = h.Write(buffer[carry:total])
			if stash != nil {
				_, _ = stash.Write(buffer[carry:total])
			}
			consumed += int64(n)
			carry = min(total, pemOverlapBytes)
			copy(buffer[:carry], buffer[total-carry:total])
		}
		if err == io.EOF {
			if consumed != size {
				return "", fmt.Errorf("file size changed")
			}
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// Check key headers at line boundaries, including across buffer reads. This
// avoids treating the same literal embedded in a binary or JSON as a PEM file.
func containsPEMKey(data []byte, atFileStart bool) bool {
	const begin = "-----BEGIN "
	offset := 0
	for {
		i := bytes.Index(data[offset:], []byte(begin))
		if i < 0 {
			return false
		}
		i += offset
		offset = i + len(begin)
		start := i
		for start > 0 && (data[start-1] == ' ' || data[start-1] == '\t') {
			start--
		}
		if start == 0 && !atFileStart || start > 0 && data[start-1] != '\n' {
			continue
		}
		end := bytes.IndexByte(data[offset:], '\n')
		if end < 0 || end > pemOverlapBytes-len(begin)-2 {
			continue
		}
		kind, ok := strings.CutSuffix(strings.TrimSuffix(string(data[offset:offset+end]), "\r"), "-----")
		if ok && (kind == "PRIVATE KEY" || kind == "PUBLIC KEY" ||
			strings.HasSuffix(kind, " PRIVATE KEY") || strings.HasSuffix(kind, " PUBLIC KEY")) {
			return true
		}
	}
}

func sameEntry(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Mode() == b.Mode() && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

func validComponent(name string) bool {
	return name != "" && name != "." && name != ".." && utf8.ValidString(name) &&
		!strings.ContainsAny(name, "/\\:") && !strings.ContainsFunc(name, unicode.IsControl)
}

func validRelative(name string) bool {
	if len(name) > 4096 {
		return false
	}
	for part := range strings.SplitSeq(name, "/") {
		if !validComponent(part) {
			return false
		}
	}
	return true
}

func validDigest(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func parseSums(raw []byte) (map[string]string, error) {
	sums := map[string]string{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		if scanner.Text() == "" { // Checksums writes one newline for an empty directory.
			continue
		}
		hash, name, ok := strings.Cut(scanner.Text(), "  ")
		if !ok || !validDigest(hash) || !validRelative(name) || name == sumsFile || sums[name] != "" {
			return nil, fmt.Errorf("invalid, duplicate or self-referential checksum entry")
		}
		sums[name] = strings.ToLower(hash)
	}
	return sums, scanner.Err()
}

func (s *snapshot) validateManifests() error {
	if s.sums["."] == nil {
		return fmt.Errorf("root %s is required", sumsFile)
	}
	for _, dir := range slices.Sorted(maps.Keys(s.sums)) {
		for _, rel := range slices.Sorted(maps.Keys(s.sums[dir])) {
			name := path.Join(dir, rel)
			if name == SignatureFilename || s.files[name] != s.sums[dir][rel] {
				return fmt.Errorf("missing file or checksum mismatch: %s", name)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(s.files)) {
		directory, file := path.Split(name)
		directory = path.Clean(directory)
		if sums := s.sums[directory]; sums != nil && file != sumsFile && sums[file] == "" {
			return fmt.Errorf("unlisted file in checksum directory: %s", name)
		}
	}
	for _, dir := range slices.Sorted(maps.Keys(s.reports)) {
		r := s.reports[dir]
		for _, child := range append(r.Containers, r.Images...) {
			if child.Output == "" {
				continue
			}
			name := path.Join(dir, child.Output)
			if !validRelative(child.Output) || s.sums[name] == nil || s.files[path.Join(name, "collection.json")] == "" {
				return fmt.Errorf("collected child result is absent or has no checksum manifest")
			}
		}
		if s.files[path.Join(dir, "bom.cdx.json")] != "" &&
			(s.sums[path.Join(dir, "boms")] == nil || s.files[path.Join(dir, "boms", "bom-set.json")] == "") {
			return fmt.Errorf("split BOM directory is missing from the collection")
		}
	}
	return nil
}
