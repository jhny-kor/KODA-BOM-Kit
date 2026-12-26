package main

import (
	"flag"
	"io"
	"path/filepath"
	"testing"
)

func TestModelHashFlagsRequireAHashableInputAndValidLimits(t *testing.T) {
	cases := []struct {
		name      string
		discovery bool
		args      []string
		fail      bool
	}{
		{"default", true, nil, false},
		{"opt in", true, []string{"--hash-model-weights"}, false},
		{"discovery disabled", false, []string{"--hash-model-weights"}, true},
		{"limits without weights", true, []string{"--hash-buffer-mib", "1"}, true},
		{"invalid buffer limit", true, []string{"--hash-model-weights", "--hash-buffer-mib", "0"}, true},
		{"cache without keys", true, []string{"--hash-model-weights", "--hash-cache", "cache"}, true},
		{"explicit model", false, []string{"--model-artifact", "model.safetensors", "--hash-cpu-percent", "50"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flags := flag.NewFlagSet("model", flag.ContinueOnError)
			flags.SetOutput(io.Discard)
			var domain domainFlags
			domain.bindModels(flags)
			if err := flags.Parse(tc.args); err != nil {
				t.Fatal(err)
			}
			domain.recordHashOptions(flags)
			stop, err := domain.startHashing(tc.discovery)
			defer stop()
			if (err != nil) != tc.fail {
				t.Fatalf("unexpected hash setup result: %v", err)
			}
		})
	}
}

func TestModelHashExcludesCacheAndKeysFromDiscovery(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "cache")
	private := filepath.Join(root, "private.pem")
	public := filepath.Join(t.TempDir(), "public.pem")
	flags := modelHashFlags{protectedPaths: []string{cache, private, public}}
	got, err := flags.excludeInputs(nil, root)
	if err != nil || len(got) != 4 || got[0] != "/cache" || got[2] != "/private.pem" {
		t.Fatalf("unexpected hash input exclusions %v (%v)", got, err)
	}
	if _, err := flags.excludeInputs(nil, filepath.Join(cache, "child")); err == nil {
		t.Fatal("cache subtree accepted as a discovery target")
	}
}
