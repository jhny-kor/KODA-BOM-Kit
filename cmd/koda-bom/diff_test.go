package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiffCommandPublishesOnceOutsideInputs(t *testing.T) {
	dir := t.TempDir()
	before, after, output := filepath.Join(dir, "before"), filepath.Join(dir, "after"), filepath.Join(dir, "new", "output")
	for _, input := range []string{before, after} {
		if err := os.Mkdir(input, 0700); err != nil {
			t.Fatal(err)
		}
		raw := []byte(`{"schema":"koda-sbom-collection-v1","status":"completed","source":{"type":"filesystem","path":"."}}`)
		if err := os.WriteFile(filepath.Join(input, "collection.json"), raw, 0600); err != nil {
			t.Fatal(err)
		}
		manifest := fmt.Appendf(nil, "%x  collection.json\n", sha256.Sum256(raw))
		if err := os.WriteFile(filepath.Join(input, "SHA256SUMS"), manifest, 0600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"diff", "--before", before, "--after", after, "--output-dir", output}
	if code := run(args); code != 0 {
		t.Fatalf("diff exited %d", code)
	}
	result := filepath.Join(output, diffFilename)
	data, err := os.ReadFile(result)
	if err != nil || !json.Valid(data) || !strings.Contains(string(data), "koda-sbom-diff-v1") {
		t.Fatalf("invalid diff output: %s, %v", data, err)
	}
	if code := run(args); code != 2 {
		t.Fatalf("overwriting diff exited %d", code)
	}
	afterRetry, err := os.ReadFile(result)
	if err != nil || string(afterRetry) != string(data) {
		t.Fatalf("original diff changed: %v", err)
	}
	args[len(args)-1] = filepath.Join(before, "child")
	if code := run(args); code != 2 {
		t.Fatalf("writing under input exited %d", code)
	}
	if _, err := os.Stat(args[len(args)-1]); !os.IsNotExist(err) {
		t.Fatalf("created output inside input: %v", err)
	}
}
