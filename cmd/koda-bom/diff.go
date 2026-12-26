package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"

	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/snapshotdiff"
)

const diffFilename = "diff.json"

func diffCollections(args []string) int {
	flags := flag.NewFlagSet("diff", flag.ContinueOnError)
	before := flags.String("before", "", "directory containing the previous collection")
	after := flags.String("after", "", "directory containing the current collection")
	out := flags.String("output-dir", "", "directory for a new diff.json")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || *before == "" || *after == "" || *out == "" {
		flags.Usage()
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	name, err := writeCollectionDiff(ctx, *before, *after, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "diff:", err)
		return 2
	}
	fmt.Println(name)
	return 0
}

func writeCollectionDiff(ctx context.Context, before, after, output string) (string, error) {
	output, err := localfs.ResolveLocal(output)
	if err != nil {
		return "", err
	}
	for _, input := range []*string{&before, &after} {
		*input, err = localfs.ResolveLocal(*input)
		if err != nil {
			return "", err
		}
		if err := rejectInputOutputOverlap(*input, output); err != nil {
			return "", err
		}
	}
	result := filepath.Join(output, diffFilename)
	if _, err := os.Lstat(result); err == nil || !os.IsNotExist(err) {
		return "", fmt.Errorf("cannot create %s: output already exists or is unavailable", diffFilename)
	}
	report, err := snapshotdiff.Compare(ctx, before, after)
	if err != nil {
		return "", err
	}
	root, err := localfs.OpenOutputDirectory(output)
	if err != nil {
		return "", err
	}
	defer root.Close()
	name := ".diff-" + rand.Text()
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	defer root.Remove(name)
	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	encodeErr := encoder.Encode(report)
	closeErr := f.Close()
	if encodeErr != nil {
		return "", encodeErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := root.Link(name, diffFilename); err != nil {
		return "", fmt.Errorf("publish %s: %w", diffFilename, err)
	}
	return result, nil
}

// ResolveLocal handles lexical paths and links. Compare existing ancestor
// identities as well to catch alternative spellings on case-folded filesystems.
func rejectInputOutputOverlap(input, output string) error {
	overlap := fmt.Errorf("output directory must be outside the collection directories")
	if localfs.Within(input, output) {
		return overlap
	}
	in, err := os.Stat(input)
	if err != nil {
		return err
	}
	for dir := output; ; dir = filepath.Dir(dir) {
		if info, err := os.Stat(dir); err == nil {
			if os.SameFile(in, info) {
				return overlap
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		if filepath.Dir(dir) == dir {
			return nil
		}
	}
}
