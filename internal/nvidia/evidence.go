// Package nvidia imports bounded, sanitized NVIDIA observations. It never
// invokes a driver tool or queries a model server.
package nvidia

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"koda.local/security-sbom-linux/internal/evidencefile"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

const (
	maxEvidenceBytes = 2 << 20
	maxXMLBytes      = 16 << 20
	maxGPUs          = 256
	maxMIGDevices    = 256
	maxProcesses     = 4096
	maxModels        = 256
)

type Evidence struct {
	Schema string `json:"schema"`
	Identity
	StartedAt                time.Time         `json:"startedAt"`
	CapturedAt               time.Time         `json:"capturedAt"`
	DriverVersion            string            `json:"driverVersion,omitempty"`
	CUDACompatibilityVersion string            `json:"cudaCompatibilityVersion,omitempty"`
	GPUs                     []model.NVIDIAGPU `json:"gpus"`
	ModelReport              *ModelReport      `json:"modelRuntime,omitempty"`
	SHA256                   string            `json:"-"`
}

type ModelReport struct {
	Schema string `json:"schema"`
	Identity
	CapturedAt         time.Time        `json:"capturedAt"`
	Servers            []ReportedServer `json:"servers"`
	UnconfirmedServers int              `json:"unconfirmedServers,omitempty"`
}

type ReportedServer struct {
	PID                int    `json:"pid"`
	StartTicks         uint64 `json:"startTicks"`
	Engine             string `json:"engine"`
	TensorParallel     int    `json:"tensorParallelSize,omitempty"`
	EffectiveContext   int    `json:"effectiveContextLength,omitempty"`
	LoRAEnabled        *bool  `json:"loraEnabled,omitempty"`
	ActiveLoRAAdapters *int   `json:"activeLoraAdapters,omitempty"`
}

type rawMemory struct {
	Total string `xml:"total"`
	Used  string `xml:"used"`
}

type rawGPU struct {
	Address string    `xml:"id,attr"`
	UUID    string    `xml:"uuid"`
	Bus     string    `xml:"pci>pci_bus_id"`
	FB      rawMemory `xml:"fb_memory_usage"`
	MIGMode string    `xml:"mig_mode>current_mig"`
	MIG     []struct {
		GI string    `xml:"gpu_instance_id"`
		CI string    `xml:"compute_instance_id"`
		FB rawMemory `xml:"fb_memory_usage"`
	} `xml:"mig_devices>mig_device"`
	Processes *struct {
		Text string `xml:",chardata"`
		Rows []struct {
			PID  string `xml:"pid"`
			Type string `xml:"type"`
			Used string `xml:"used_memory"`
			GI   string `xml:"gpu_instance_id"`
			CI   string `xml:"compute_instance_id"`
		} `xml:"process_info"`
	} `xml:"processes"`
}

func openBounded(name string) ([]byte, error) {
	safe, err := localfs.ResolveLocal(name)
	if err != nil {
		return nil, err
	}
	f, err := evidencefile.Open(safe)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxEvidenceBytes {
		return nil, fmt.Errorf("expected bounded regular NVIDIA evidence")
	}
	return bounded(f, maxEvidenceBytes)
}

func bounded(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("NVIDIA evidence exceeds its size limit")
	}
	return raw, nil
}

func decode(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid NVIDIA observation JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("trailing NVIDIA observation JSON")
	}
	return nil
}

func Load(name string) (Evidence, error) {
	raw, err := openBounded(name)
	if err != nil {
		return Evidence{}, err
	}
	var e Evidence
	if err := decode(raw, &e); err != nil {
		return Evidence{}, err
	}
	if err := validate(e); err != nil {
		return Evidence{}, err
	}
	e.SHA256 = digest(raw)
	return e, nil
}

// Capture verifies the saved start witness and rechecks process identities
// after consuming the nvidia-smi XML. The XML itself is never persisted.
func Capture(ctx context.Context, root *os.Root, startPath, modelPath string, input io.Reader) (Evidence, error) {
	raw, err := openBounded(startPath)
	if err != nil {
		return Evidence{}, err
	}
	var start CaptureStart
	if err := decode(raw, &start); err != nil {
		return Evidence{}, err
	}
	if start.Schema != beginSchema || !start.Identity.valid() || start.StartedAt.IsZero() || len(start.Processes) > maxProcessEntries {
		return Evidence{}, fmt.Errorf("invalid NVIDIA capture start")
	}
	driver, gpus, err := parseXML(input)
	if err != nil {
		return Evidence{}, err
	}
	identity, err := HostIdentity(root)
	if err != nil || identity != start.Identity {
		return Evidence{}, fmt.Errorf("NVIDIA capture host identity changed")
	}
	for i := range gpus {
		for j := range gpus[i].Processes {
			if err := ctx.Err(); err != nil {
				return Evidence{}, err
			}
			p := &gpus[i].Processes[j]
			if ticks := start.Processes[p.PID]; ticks > 0 && ProcessStartTicks(root, p.PID) == ticks {
				p.StartTicks = ticks
			}
		}
	}
	e := Evidence{Schema: Schema, Identity: identity, StartedAt: start.StartedAt, CapturedAt: time.Now().UTC(), GPUs: gpus, DriverVersion: driver.Driver, CUDACompatibilityVersion: driver.CUDA}
	if modelPath != "" {
		raw, err := openBounded(modelPath)
		if err != nil {
			return Evidence{}, err
		}
		var report ModelReport
		if err := decode(raw, &report); err != nil {
			return Evidence{}, err
		}
		if report.UnconfirmedServers != 0 {
			return Evidence{}, fmt.Errorf("model runtime input contains an observation output field")
		}
		if err := validateModelReport(e, &report); err != nil {
			return Evidence{}, err
		}
		// Keep numeric model reports only for processes seen on both sides of the query.
		report.Servers = slices.DeleteFunc(report.Servers, func(p ReportedServer) bool {
			if start.Processes[p.PID] == p.StartTicks && ProcessStartTicks(root, p.PID) == p.StartTicks {
				return false
			}
			report.UnconfirmedServers++
			return true
		})
		e.ModelReport = &report
	}
	if err := validate(e); err != nil {
		return Evidence{}, err
	}
	encoded, err := json.Marshal(e)
	if err != nil || len(encoded)+1 > maxEvidenceBytes {
		return Evidence{}, fmt.Errorf("sanitized NVIDIA observation exceeds its size limit")
	}
	return e, nil
}

type driverVersions struct {
	Driver string `xml:"driver_version"`
	CUDA   string `xml:"cuda_version"`
}

var versionToken = regexp.MustCompile(`^[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}$`)

func driverVersion(value string) string {
	if value = strings.TrimSpace(value); versionToken.MatchString(value) {
		return value
	}
	return ""
}

func parseXML(input io.Reader) (driverVersions, []model.NVIDIAGPU, error) {
	raw, err := bounded(input, maxXMLBytes)
	if err != nil {
		return driverVersions{}, nil, err
	}
	var report struct {
		XMLName xml.Name `xml:"nvidia_smi_log"`
		Driver  string   `xml:"driver_version"`
		CUDA    string   `xml:"cuda_version"`
		GPUs    []rawGPU `xml:"gpu"`
	}
	if err := xml.Unmarshal(raw, &report); err != nil || len(report.GPUs) > maxGPUs {
		return driverVersions{}, nil, fmt.Errorf("invalid nvidia-smi XML")
	}
	gpus := make([]model.NVIDIAGPU, 0, len(report.GPUs))
	for _, r := range report.GPUs {
		bus := pciBus(r.Bus)
		if bus == "" {
			bus = pciBus(r.Address)
		}
		g := model.NVIDIAGPU{
			UUID: GPUUUID(r.UUID), PCIBusID: bus,
			MemoryTotalMiB: memory(r.FB.Total), MemoryUsedMiB: memory(r.FB.Used),
		}
		switch strings.ToLower(strings.TrimSpace(r.MIGMode)) {
		case "enabled":
			g.MIGMode = "enabled"
		case "disabled":
			g.MIGMode = "disabled"
		}
		for _, d := range r.MIG {
			if gi, ci := idNumber(d.GI), idNumber(d.CI); gi != nil && ci != nil {
				g.MIGDevices = append(g.MIGDevices, model.NVIDIAMIG{
					GPUInstance: gi, ComputeInstance: ci,
					MemoryTotalMiB: memory(d.FB.Total), MemoryUsedMiB: memory(d.FB.Used),
				})
			}
		}
		g.ProcessStatus = "unavailable"
		if r.Processes != nil && (strings.TrimSpace(r.Processes.Text) == "" || strings.TrimSpace(r.Processes.Text) == "None") {
			g.ProcessStatus = "reported"
			for _, row := range r.Processes.Rows {
				pid, err := strconv.Atoi(strings.TrimSpace(row.PID))
				if err != nil || pid < 1 {
					g.ProcessStatus = "partial"
					continue
				}
				kind := strings.TrimSpace(row.Type)
				if !slices.Contains([]string{"C", "G", "C+G", "M", "M+C"}, kind) {
					kind = ""
				}
				g.Processes = append(g.Processes, model.NVIDIAProcess{PID: pid, Type: kind, MemoryUsedMiB: memory(row.Used),
					GPUInstance: idNumber(row.GI), ComputeInstance: idNumber(row.CI)})
			}
		}
		gpus = append(gpus, g)
	}
	return driverVersions{driverVersion(report.Driver), driverVersion(report.CUDA)}, gpus, nil
}

func memory(raw string) *uint64 {
	values := strings.Fields(raw)
	if len(values) != 2 || values[1] != "MiB" {
		return nil
	}
	v, err := strconv.ParseUint(values[0], 10, 40)
	if err != nil {
		return nil
	}
	return &v
}

func idNumber(raw string) *uint32 {
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 16)
	if err != nil {
		return nil
	}
	n := uint32(v)
	return &n
}

type partition struct{ gpu, compute uint32 }

func getPartition(gi, ci *uint32) (partition, bool) {
	if gi == nil || ci == nil || *gi > 65535 || *ci > 65535 {
		return partition{}, false
	}
	return partition{*gi, *ci}, true
}

func validMemory(total, used *uint64) bool {
	return (total == nil || *total < 1<<40) && (used == nil || *used < 1<<40) &&
		(total == nil || used == nil || *used <= *total)
}

func validate(e Evidence) error {
	if e.Schema != Schema || !e.Identity.valid() || e.StartedAt.IsZero() ||
		e.DriverVersion != driverVersion(e.DriverVersion) || e.CUDACompatibilityVersion != driverVersion(e.CUDACompatibilityVersion) ||
		e.CapturedAt.Before(e.StartedAt) || e.CapturedAt.Sub(e.StartedAt) > maxCaptureWindow || len(e.GPUs) > maxGPUs {
		return fmt.Errorf("invalid NVIDIA observation identity, interval or limits")
	}
	buses, uuids := map[string]bool{}, map[string]bool{}
	count := 0
	for _, g := range e.GPUs {
		if g.UUID == "" || g.UUID != GPUUUID(g.UUID) || g.PCIBusID == "" || g.PCIBusID != pciBus(g.PCIBusID) ||
			buses[g.PCIBusID] || uuids[g.UUID] || g.AssetRef != "" || g.Sharing != "" ||
			!slices.Contains([]string{"", "enabled", "disabled"}, g.MIGMode) ||
			!slices.Contains([]string{"", "reported", "partial", "unavailable"}, g.ProcessStatus) ||
			g.ProcessStatus == "unavailable" && len(g.Processes) != 0 ||
			!validMemory(g.MemoryTotalMiB, g.MemoryUsedMiB) || len(g.MIGDevices) > maxMIGDevices {
			return fmt.Errorf("invalid or duplicate NVIDIA GPU observation")
		}
		uuids[g.UUID], buses[g.PCIBusID] = true, true
		seenMIG := map[partition]bool{}
		for _, m := range g.MIGDevices {
			key, ok := getPartition(m.GPUInstance, m.ComputeInstance)
			if !ok || seenMIG[key] || !validMemory(m.MemoryTotalMiB, m.MemoryUsedMiB) {
				return fmt.Errorf("invalid or duplicate NVIDIA MIG observation")
			}
			seenMIG[key] = true
		}
		count += len(g.Processes)
		if count > maxProcesses {
			return fmt.Errorf("NVIDIA process observation limit reached")
		}
		for _, p := range g.Processes {
			if p.PID < 1 || p.Binding != "" || !validMemory(nil, p.MemoryUsedMiB) ||
				p.GPUInstance != nil && *p.GPUInstance > 65535 || p.ComputeInstance != nil && *p.ComputeInstance > 65535 ||
				!slices.Contains([]string{"", "C", "G", "C+G", "M", "M+C"}, p.Type) {
				return fmt.Errorf("invalid NVIDIA process observation")
			}
		}
	}
	return validateModelReport(e, e.ModelReport)
}

func validEngine(engine string) bool {
	return slices.Contains([]string{"vllm", "sglang", "llama-server", "text-generation-launcher", "text-generation-server", "lmdeploy"}, engine)
}

func validateModelReport(e Evidence, r *ModelReport) error {
	if r == nil {
		return nil
	}
	if r.Schema != modelSchema || r.Identity != e.Identity || r.CapturedAt.IsZero() ||
		r.CapturedAt.Before(e.StartedAt.Add(-30*time.Second)) || r.CapturedAt.After(e.CapturedAt) ||
		r.UnconfirmedServers < 0 || r.UnconfirmedServers > maxModels || len(r.Servers)+r.UnconfirmedServers > maxModels {
		return fmt.Errorf("model runtime report must match the NVIDIA host and capture interval")
	}
	seen := map[int]bool{}
	for _, p := range r.Servers {
		if p.PID < 1 || p.StartTicks == 0 || seen[p.PID] || !validEngine(p.Engine) ||
			p.TensorParallel < 0 || p.TensorParallel > 4096 || p.EffectiveContext < 0 || p.EffectiveContext > 1<<30 ||
			p.ActiveLoRAAdapters != nil && (*p.ActiveLoRAAdapters < 0 || *p.ActiveLoRAAdapters > 65535 ||
				*p.ActiveLoRAAdapters > 0 && p.LoRAEnabled != nil && !*p.LoRAEnabled) {
			return fmt.Errorf("invalid or ambiguous model server report")
		}
		seen[p.PID] = true
	}
	return nil
}
