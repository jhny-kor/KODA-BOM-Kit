package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/localfs"
)

func TestSharedDiscoverySubprocess(t *testing.T) {
	if os.Getenv("KODA_SHARED_TEST_HELPER") != "1" {
		return
	}
	mode := os.Getenv("KODA_SHARED_TEST_MODE")
	switch mode {
	case "worker-local":
		os.Args = []string{os.Args[0], autoSharedWorkerCommand}
		if !runAutoSharedWorker() {
			os.Exit(3)
		}
	case "hang":
		time.Sleep(30 * time.Second)
	case "oversize":
		fmt.Print(strings.Repeat("x", autoSharedResponseLimit+1))
	case "invalid":
		fmt.Print("not-json /private/test-path")
	case "failure":
		os.Exit(2)
	case "valid":
		root, err := os.MkdirTemp("", "shared-test-")
		if err != nil {
			os.Exit(3)
		}
		defer os.RemoveAll(root)
		if os.WriteFile(filepath.Join(root, "config.json"), []byte(`{"model_type":"qwen3","architectures":["Qwen3ForCausalLM"],"hidden_size":4096}`), 0600) != nil {
			os.Exit(3)
		}
		plan, err := localfs.Build(context.Background(), root, nil)
		if err != nil {
			os.Exit(3)
		}
		found, err := domainbom.DiscoverModels(context.Background(), plan, "auto-shared-model-1")
		if err != nil {
			os.Exit(3)
		}
		found.Components = append(found.Components, map[string]any{"type": "file", "name": "large-number", "bom-ref": "large-number", "properties": []map[string]any{{"name": "test", "value": "ok"}}, "size": json.Number("9007199254740993")})
		if json.NewEncoder(os.Stdout).Encode(found) != nil {
			os.Exit(3)
		}
	}
	os.Exit(0)
}

func sharedTestCommand(mode string) *exec.Cmd {
	command := exec.Command(os.Args[0], "-test.run=^TestSharedDiscoverySubprocess$")
	command.Env = append(os.Environ(), "KODA_SHARED_TEST_HELPER=1", "KODA_SHARED_TEST_MODE="+mode)
	return command
}

func TestIsolatedSharedDiscoveryBoundaries(t *testing.T) {
	for _, tc := range []struct{ mode, code string }{{"hang", "shared_model_timeout"}, {"oversize", "shared_model_response_limit"}, {"invalid", "shared_model_worker_invalid"}, {"failure", "shared_model_worker_failed"}} {
		t.Run(tc.mode, func(t *testing.T) {
			duration := 10 * time.Second
			if tc.mode == "hang" {
				duration = 200 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), duration)
			defer cancel()
			start := time.Now()
			found := isolatedSharedDiscovery(ctx, sharedTestCommand(tc.mode), "auto-shared-model-1")
			if time.Since(start) > duration+2*time.Second {
				t.Fatal("worker blocked caller")
			}
			if len(found.Issues) != 1 || found.Issues[0].Code != tc.code {
				t.Fatalf("%+v", found)
			}
			data, _ := json.Marshal(found)
			if strings.Contains(string(data), "private/test-path") {
				t.Fatal("worker error leaked path")
			}
		})
	}
}

func TestIsolatedSharedDiscoveryRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	found := isolatedSharedDiscovery(ctx, sharedTestCommand("valid"), "auto-shared-model-1")
	if len(found.Components) < 2 {
		t.Fatalf("%+v", found)
	}
	docs := map[string][]byte{}
	if err := domainbom.AddDiscoveredModels(ctx, docs, []domainbom.ModelDiscovery{found}, true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"aibom.cdx.json", "aibom.cdx-1.7.json"} {
		data := docs[name]
		if !strings.Contains(string(data), "Qwen3ForCausalLM") || !strings.Contains(string(data), "9007199254740993") {
			t.Fatalf("missing round-trip metadata in %s: %s", name, data)
		}
	}
}

func TestAutoSharedBudgetAndContinuation(t *testing.T) {
	calls := 0
	run := func(ctx context.Context, dir, scope string, index int) domainbom.ModelDiscovery {
		calls++
		if index == 1 {
			<-ctx.Done()
			return sharedDiscoveryIssue(scope, "shared_model_timeout")
		}
		return domainbom.ModelDiscovery{Scope: scope}
	}
	found, err := scanAutoSharedModels(context.Background(), []string{"first", "second"}, 0, time.Second, 10*time.Millisecond, run)
	if err != nil || calls != 2 || len(found) != 2 || found[1].Scope != "auto-shared-model-2" {
		t.Fatalf("%+v %v %d", found, err, calls)
	}
	found, err = scanAutoSharedModels(context.Background(), []string{"first", "second"}, 2, 10*time.Millisecond, time.Second, run)
	if err != nil || len(found) != 2 || found[1].Issues[0].Observed != 3 {
		t.Fatalf("%+v %v", found, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err = scanAutoSharedModels(ctx, []string{"first"}, 0, time.Second, time.Second, run); err != context.Canceled {
		t.Fatal(err)
	}
}

func TestAutoSharedWorkerRejectsLocalDirectory(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux mount worker")
	}
	command := sharedTestCommand("worker-local")
	request, _ := json.Marshal(autoSharedRequest{Directory: os.TempDir(), Output: "/different-output", Index: 1})
	command.Stdin = strings.NewReader(string(request))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	found := isolatedSharedDiscovery(ctx, command, "auto-shared-model-1")
	if len(found.Components) != 0 || len(found.Issues) != 1 || found.Issues[0].Code != "shared_model_unavailable" {
		t.Fatalf("%+v", found)
	}
}
