package nvidia

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"koda.local/security-sbom-linux/internal/model"
)

// Apply enriches only the PCI device and process occurrence corroborated by
// the live scan. A stale or foreign report retains a status and digest only.
func Apply(e Evidence, live Identity, now time.Time, ctx *model.Context, assets []model.Asset) model.NVIDIAObservation {
	stamp := e.CapturedAt.UTC().Format(time.RFC3339Nano)
	out := model.NVIDIAObservation{CapturedAt: stamp, SHA256: e.SHA256, Status: "identity-unverified"}
	if ctx.Mode != "live-host" || !live.valid() || live != e.Identity {
		return out
	}
	if now.Before(e.CapturedAt) || now.Sub(e.CapturedAt) > maxScanDelay {
		out.Status = "stale"
		return out
	}
	out.Status = "observed"
	out.DriverVersion, out.CUDACompatibilityVersion = e.DriverVersion, e.CUDACompatibilityVersion
	if len(e.GPUs) == 0 {
		out.Status = "not-observed"
	}
	pids := map[int]*model.ProcessLink{}
	for i := range ctx.ProcessLinks {
		p := &ctx.ProcessLinks[i]
		if _, found := pids[p.PID]; found {
			pids[p.PID] = nil
		} else {
			pids[p.PID] = p
		}
	}
	byPCI := map[string][]int{}
	for i, asset := range assets {
		if asset.Kind == "device" && asset.Properties["observationScope"] == "host-or-guest-unverified" {
			byPCI[asset.Source] = append(byPCI[asset.Source], i)
		}
	}
	out.GPUs = make([]model.NVIDIAGPU, 0, len(e.GPUs))
	for _, gpu := range e.GPUs {
		gpu.Processes = slices.Clone(gpu.Processes)
		asset := bindGPU(gpu, assets, byPCI)
		if asset == nil {
			out.Status = "partial"
		} else {
			gpu.AssetRef = asset.ID
		}
		bindProcesses(&gpu, pids, e, &out)
		if asset != nil {
			annotateGPU(asset, gpu, out)
		}
		out.GPUs = append(out.GPUs, gpu)
	}
	if e.ModelReport != nil {
		bindModels(e, pids, &out)
	}
	return out
}

func bindGPU(g model.NVIDIAGPU, assets []model.Asset, byPCI map[string][]int) *model.Asset {
	candidates := byPCI["sys/bus/pci/devices/"+g.PCIBusID]
	if len(candidates) != 1 {
		return nil
	}
	a := &assets[candidates[0]]
	if a.ID == "" || GPUUUID(a.Properties["nvidiaGPUUUID"]) != g.UUID {
		return nil
	}
	return a
}

func bindProcesses(g *model.NVIDIAGPU, pids map[int]*model.ProcessLink, e Evidence, out *model.NVIDIAObservation) {
	type processKey struct {
		PID          int
		Partition    partition
		HasPartition bool
	}
	counts := map[processKey]int{}
	reported := map[int]bool{}
	partitions := map[partition]bool{}
	for _, d := range g.MIGDevices {
		if key, ok := getPartition(d.GPUInstance, d.ComputeInstance); ok {
			partitions[key] = true
		}
	}
	for _, p := range g.Processes {
		key, ok := getPartition(p.GPUInstance, p.ComputeInstance)
		counts[processKey{p.PID, key, ok}]++
		reported[p.PID] = true
	}
	if len(reported) > 1 {
		g.Sharing = "multiple-pids-reported-on-physical-gpu"
	}
	if g.ProcessStatus != "reported" {
		out.Status = "partial"
	}
	for i := range g.Processes {
		row := &g.Processes[i]
		p := pids[row.PID]
		key, hasPartition := getPartition(row.GPUInstance, row.ComputeInstance)
		switch {
		case g.AssetRef == "":
			row.Binding = "device-unverified"
		case counts[processKey{row.PID, key, hasPartition}] != 1:
			row.Binding = "ambiguous-process-row"
		case !sameProcess(p, row.StartTicks, e.CapturedAt):
			row.Binding = "process-unverified"
		case g.MIGMode == "enabled" && (!hasPartition || len(partitions) != 0 && !partitions[key]),
			g.MIGMode == "disabled" && (row.GPUInstance != nil || row.ComputeInstance != nil),
			(row.GPUInstance == nil) != (row.ComputeInstance == nil):
			row.Binding = "partition-unverified"
		default:
			row.Binding = "matched"
			p.NVIDIAProcessKey = ProcessKey(p.PID, p.StartTicks)
			p.NVIDIAModelBinding = "unverified"
			p.NVIDIADevices = append(p.NVIDIADevices, model.NVIDIADeviceLink{
				AssetRef: g.AssetRef, UUID: g.UUID, ProcessType: row.Type, MemoryUsedMiB: row.MemoryUsedMiB,
				GPUInstance: row.GPUInstance, ComputeInstance: row.ComputeInstance,
				CapturedAt: out.CapturedAt, EvidenceSHA256: out.SHA256,
			})
		}
		if row.Binding != "matched" {
			out.Status = "partial"
		}
	}
}

func sameProcess(p *model.ProcessLink, ticks uint64, sampledAt time.Time) bool {
	if p == nil || !p.FilesystemComparable || p.ExecutableDeleted || p.Executable == "" || ticks == 0 || p.StartTicks != ticks {
		return false
	}
	at, err := time.Parse(time.RFC3339Nano, p.IdentityObservedAt)
	return err == nil && !at.Before(sampledAt) && at.Sub(sampledAt) <= maxScanDelay
}

func annotateGPU(a *model.Asset, gpu model.NVIDIAGPU, out model.NVIDIAObservation) {
	p := a.Properties
	p["nvidiaObservationSHA256"] = out.SHA256
	p["nvidiaObservedAt"] = out.CapturedAt
	p["nvidiaMIGMode"] = gpu.MIGMode
	p["nvidiaSharing"] = gpu.Sharing
	p["nvidiaProcessStatus"] = gpu.ProcessStatus
	p["nvidiaDriverVersion"] = out.DriverVersion
	p["nvidiaCUDACompatibilityVersion"] = out.CUDACompatibilityVersion
	if gpu.MemoryTotalMiB != nil {
		p["nvidiaMemoryTotalMiB"] = strconv.FormatUint(*gpu.MemoryTotalMiB, 10)
	}
	if gpu.MemoryUsedMiB != nil {
		p["nvidiaMemoryUsedMiB"] = strconv.FormatUint(*gpu.MemoryUsedMiB, 10)
	}
	if len(gpu.MIGDevices) != 0 {
		data, _ := json.Marshal(gpu.MIGDevices)
		p["nvidiaMIGDevices"] = string(data)
	}
}

func bindModels(e Evidence, pids map[int]*model.ProcessLink, out *model.NVIDIAObservation) {
	report := e.ModelReport
	out.UnconfirmedModelServers = report.UnconfirmedServers
	stamp := report.CapturedAt.UTC().Format(time.RFC3339Nano)
	for _, row := range report.Servers {
		p := pids[row.PID]
		if !sameProcess(p, row.StartTicks, report.CapturedAt) || p.ModelRuntime == nil || p.ModelRuntime.Engine != row.Engine {
			out.UnconfirmedModelServers++
			continue
		}
		p.NVIDIAProcessKey = ProcessKey(p.PID, p.StartTicks)
		p.NVIDIAModelBinding = "unverified"
		runtime := p.ModelRuntime
		runtime.ReportedTensorParallel = row.TensorParallel
		runtime.ReportedEffectiveContext = row.EffectiveContext
		runtime.ReportedLoRAEnabled = row.LoRAEnabled
		runtime.ReportedActiveLoRAAdapters = row.ActiveLoRAAdapters
		runtime.ReportedAt, runtime.ReportSHA256 = stamp, e.SHA256
	}
	if out.UnconfirmedModelServers != 0 {
		out.Status = "partial"
	}
}

// ProcessKey relates independently valid BOM profiles without dangling
// dependencies or requiring the same component to appear in multiple sources.
func ProcessKey(pid int, ticks uint64) string {
	return fmt.Sprintf("%d/%d", pid, ticks)
}
