package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"time"

	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

const autoSharedWorkerCommand = "__koda-shared-model-worker"
const autoSharedResponseLimit = 16 << 20
const autoSharedMountTimeout = 20 * time.Second
const autoSharedTotalTimeout = 90 * time.Second

func sharedDiscoveryIssue(scope, code string) domainbom.ModelDiscovery {
	return domainbom.ModelDiscovery{Scope: scope, Issues: []model.Issue{{Collector: "ai-models", Status: "incomplete", Code: code, Message: "shared model discovery was incomplete; inspect mount availability, permissions and scan limits"}}}
}

type autoSharedRequest struct {
	Directory string
	Output    string
	Index     int
	Hints     []string
}

// runAutoSharedWorker runs only inside the isolated metadata subprocess. Its
// mount selection is revalidated before any model file is opened.
func runAutoSharedWorker() bool {
	if len(os.Args) < 2 || os.Args[1] != autoSharedWorkerCommand {
		return false
	}
	observation := sharedDiscoveryIssue("auto-shared-model", "shared_model_worker_invalid")
	var request autoSharedRequest
	err := json.NewDecoder(io.LimitReader(os.Stdin, 1<<20)).Decode(&request)
	if err == nil && runtime.GOOS == "linux" && len(os.Args) == 2 && request.Index > 0 && request.Index <= 12 {
		scope := fmt.Sprintf("auto-shared-model-%d", request.Index)
		observation = sharedDiscoveryIssue(scope, "shared_model_unavailable")
		mounted, err := localfs.IsSharedModelMount(request.Directory)
		if err == nil && mounted && !localfs.Within(request.Directory, request.Output) {
			plan, err := localfs.BuildSharedModelsWithHints(context.Background(), request.Directory, request.Hints)
			if err == nil {
				result, err := domainbom.DiscoverModels(context.Background(), plan, scope)
				if err == nil {
					observation = result
					for _, issue := range plan.Issues {
						issue.Path = ""
						issue.Target = ""
						issue.Message = "shared model scan was incomplete"
						observation.Issues = append(observation.Issues, issue)
					}
				}
			}
		}
	}
	// Build the payload before writing so output limits produce a useful report.
	payload, err := json.Marshal(observation)
	if err != nil || len(payload) > autoSharedResponseLimit {
		payload, _ = json.Marshal(sharedDiscoveryIssue(observation.Scope, "shared_model_response_limit"))
	}
	_, _ = os.Stdout.Write(payload)
	return true
}

func autoSharedModels(ctx context.Context, hints []string, out string) ([]domainbom.ModelDiscovery, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if runtime.GOOS != "linux" {
		return nil, nil
	}
	dirs, skipped, err := localfs.AutoSharedModelDirs(hints)
	if err != nil {
		return []domainbom.ModelDiscovery{sharedDiscoveryIssue("auto-shared-models", "shared_model_mounts_unavailable")}, nil
	}

	run := func(ctx context.Context, dir, scope string, index int) domainbom.ModelDiscovery {
		command := exec.Command("/proc/self/exe", autoSharedWorkerCommand)
		payload, err := json.Marshal(autoSharedRequest{Directory: dir, Output: out, Index: index, Hints: hints})
		if err != nil || len(payload) > 1<<20 {
			return sharedDiscoveryIssue(scope, "shared_model_request_limit")
		}
		command.Stdin = bytes.NewReader(payload)
		return isolatedSharedDiscovery(ctx, command, scope)
	}
	return scanAutoSharedModels(ctx, dirs, skipped, autoSharedTotalTimeout, autoSharedMountTimeout, run)
}

type sharedDiscoveryRunner func(context.Context, string, string, int) domainbom.ModelDiscovery

func scanAutoSharedModels(ctx context.Context, dirs []string, skipped int, total, perMount time.Duration, run sharedDiscoveryRunner) ([]domainbom.ModelDiscovery, error) {
	budget, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	var found []domainbom.ModelDiscovery
	for i, dir := range dirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if budget.Err() != nil {
			skipped += len(dirs) - i
			break
		}
		scope := fmt.Sprintf("auto-shared-model-%d", i+1)
		mount, stop := context.WithTimeout(budget, perMount)
		found = append(found, run(mount, dir, scope, i+1))
		stop()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if skipped > 0 {
		partial := sharedDiscoveryIssue("auto-shared-models", "shared_model_mounts_skipped")
		partial.Issues[0].Observed = int64(skipped)
		found = append(found, partial)
	}
	return found, nil
}

// Use an OS pipe rather than exec's copying goroutines. After cancellation,
// close the pipe and kill the worker without waiting for a blocked mount syscall.
// The small reaper goroutine can finish when the kernel releases that syscall.
func isolatedSharedDiscovery(ctx context.Context, command *exec.Cmd, scope string) domainbom.ModelDiscovery {
	failure := func(code string) domainbom.ModelDiscovery { return sharedDiscoveryIssue(scope, code) }
	if ctx.Err() != nil {
		return failure("shared_model_timeout")
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		return failure("shared_model_worker_unavailable")
	}
	defer reader.Close()
	command.Stdout = writer
	command.Stderr = io.Discard
	if err = command.Start(); err != nil {
		writer.Close()
		return failure("shared_model_worker_unavailable")
	}
	writer.Close()
	defer command.Process.Kill()
	exited := make(chan error, 1)
	go func() { exited <- command.Wait() }()
	type response struct {
		data []byte
		err  error
	}
	received := make(chan response, 1)
	go func() {
		data, err := io.ReadAll(io.LimitReader(reader, autoSharedResponseLimit+1))
		received <- response{data, err}
	}()
	var data []byte
	for exited != nil || received != nil {
		select {
		case <-ctx.Done():
			return failure("shared_model_timeout")
		case err := <-exited:
			exited = nil
			if err != nil {
				return failure("shared_model_worker_failed")
			}
		case result := <-received:
			received = nil
			if result.err != nil || len(result.data) > autoSharedResponseLimit {
				return failure("shared_model_response_limit")
			}
			data = result.data
		}
	}
	var found domainbom.ModelDiscovery
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&found); err != nil || found.Scope != scope {
		return failure("shared_model_worker_invalid")
	}
	return found
}
