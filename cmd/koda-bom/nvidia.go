package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/nvidia"
)

func captureNVIDIAObservation(args []string) int {
	flags := flag.NewFlagSet("nvidia-observation", flag.ContinueOnError)
	begin := flags.Bool("begin", false, "capture the local process identity witness before running nvidia-smi")
	start := flags.String("start", "", "identity witness from --begin, with nvidia-smi -q -x read on stdin")
	models := flags.String("model-runtime", "", "optional sanitized koda-model-runtime-v1 report")
	output := flags.String("output", "", "new local JSON file")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || *output == "" || *begin == (*start != "") || *begin && *models != "" {
		flags.Usage()
		return 2
	}
	if err := writeNVIDIAObservation(*begin, *start, *models, *output); err != nil {
		fmt.Fprintln(os.Stderr, "nvidia-observation:", err)
		return 2
	}
	return 0
}

func writeNVIDIAObservation(begin bool, start, models, output string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	root, err := os.OpenRoot("/")
	if err != nil {
		return err
	}
	defer root.Close()
	var out any
	if begin {
		out, err = nvidia.Begin(ctx, root)
	} else {
		out, err = nvidia.Capture(ctx, root, start, models, os.Stdin)
	}
	if err != nil {
		return err
	}
	target, err := localfs.ResolveLocal(filepath.Dir(output))
	if err != nil {
		return err
	}
	parent, err := localfs.OpenCanonicalDirectory(target)
	if err != nil {
		return err
	}
	defer parent.Close()
	name := filepath.Base(output)
	f, err := parent.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	writeErr := json.NewEncoder(f).Encode(out)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		parent.Remove(name)
		if writeErr != nil {
			return writeErr
		}
	}
	return closeErr
}

type gpuObservationSummary struct {
	Status          string `json:"status"`
	CapturedAt      string `json:"capturedAt"`
	SHA256          string `json:"sha256"`
	ObservedGPUs    int    `json:"observedGpus"`
	LinkedGPUs      int    `json:"linkedGpus"`
	LinkedProcesses int    `json:"linkedProcesses"`
}

func summarizeGPUObservation(o *model.NVIDIAObservation) *gpuObservationSummary {
	summary := &gpuObservationSummary{Status: o.Status, CapturedAt: o.CapturedAt, SHA256: o.SHA256, ObservedGPUs: len(o.GPUs)}
	pids := map[int]bool{}
	for _, gpu := range o.GPUs {
		if gpu.AssetRef != "" {
			summary.LinkedGPUs++
		}
		for _, p := range gpu.Processes {
			if p.Binding == "matched" {
				pids[p.PID] = true
			}
		}
	}
	summary.LinkedProcesses = len(pids)
	return summary
}

func bindNVIDIAObservation(e nvidia.Evidence, host model.HostIdentity, ctx *model.Context, assets []model.Asset) *model.Issue {
	var live nvidia.Identity
	if host.ObservationScope != "container-visible" {
		if root, err := os.OpenRoot("/"); err == nil {
			live, _ = nvidia.HostIdentity(root)
			root.Close()
		}
	}
	if live.MachineIDSHA256 != host.MachineIDSHA256 {
		live = nvidia.Identity{}
	}
	observation := nvidia.Apply(e, live, time.Now(), ctx, assets)
	ctx.NVIDIA = &observation
	if observation.Status == "observed" {
		return nil
	}
	return &model.Issue{Collector: "nvidia-observation", Code: "nvidia_observation_unverified", Status: "incomplete",
		Message: "NVIDIA observation has unconfirmed host, time, device or process bindings"}
}
