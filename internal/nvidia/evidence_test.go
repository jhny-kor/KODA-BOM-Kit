package nvidia

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"koda.local/security-sbom-linux/internal/model"
)

const gpuID = "GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"

const h100XML = `<?xml version="1.0"?>
<!DOCTYPE nvidia_smi_log SYSTEM "nvsmi_device.dtd">
<nvidia_smi_log>
 <driver_version>570.148.08</driver_version><cuda_version>12.8</cuda_version>
 <gpu id="00000000:3B:00.0">
  <uuid>GPU-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa</uuid>
  <product_name>NVIDIA H100 80GB HBM3</product_name>
  <fb_memory_usage><total>81559 MiB</total><used>34128 MiB</used></fb_memory_usage>
  <mig_mode><current_mig>Enabled</current_mig></mig_mode>
  <mig_devices><mig_device><gpu_instance_id>1</gpu_instance_id><compute_instance_id>0</compute_instance_id>
   <fb_memory_usage><total>20224 MiB</total><used>8500 MiB</used></fb_memory_usage>
  </mig_device></mig_devices>
  <processes>
   <process_info><pid>42</pid><type>C</type><process_name>SECRET --api-key full-private-cmdline</process_name>
    <used_memory>8192 MiB</used_memory><gpu_instance_id>1</gpu_instance_id><compute_instance_id>0</compute_instance_id>
   </process_info>
   <process_info><pid>43</pid><type>C</type><used_memory>N/A</used_memory>
    <gpu_instance_id>1</gpu_instance_id><compute_instance_id>0</compute_instance_id>
   </process_info>
  </processes>
 </gpu>
</nvidia_smi_log>`

func fixtureEvidence(t *testing.T) Evidence {
	t.Helper()
	driver, gpus, err := parseXML(strings.NewReader(h100XML))
	if err != nil || len(gpus) != 1 || len(gpus[0].Processes) != 2 {
		t.Fatalf("invalid fixture: %+v %v", gpus, err)
	}
	at := time.Date(2026, 12, 26, 4, 0, 0, 0, time.UTC)
	identity := Identity{strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)}
	gpus[0].Processes[0].StartTicks = 112
	gpus[0].Processes[1].StartTicks = 113
	lora := true
	adapters := 2
	out := Evidence{Schema: Schema, Identity: identity, StartedAt: at.Add(-time.Second), CapturedAt: at, GPUs: gpus, DriverVersion: driver.Driver, CUDACompatibilityVersion: driver.CUDA, SHA256: strings.Repeat("4", 64),
		ModelReport: &ModelReport{Schema: modelSchema, Identity: identity, CapturedAt: at, Servers: []ReportedServer{
			{PID: 42, StartTicks: 112, Engine: "vllm", TensorParallel: 2, EffectiveContext: 32768, LoRAEnabled: &lora, ActiveLoRAAdapters: &adapters},
		}}}
	if err := validate(out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSanitizedH100Observation(t *testing.T) {
	e := fixtureEvidence(t)
	g := e.GPUs[0]
	m := g.MIGDevices[0]
	if e.CUDACompatibilityVersion != "12.8" || e.DriverVersion != "570.148.08" || g.UUID != gpuID || g.PCIBusID != "0000:3b:00.0" || g.MIGMode != "enabled" ||
		*g.MemoryTotalMiB != 81559 || *g.MemoryUsedMiB != 34128 || *m.ComputeInstance != 0 || *m.MemoryTotalMiB != 20224 ||
		*g.Processes[0].MemoryUsedMiB != 8192 || g.Processes[1].MemoryUsedMiB != nil {
		t.Fatalf("observation %+v", g)
	}
	raw, err := json.Marshal(e)
	if err != nil || strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), "process_name") {
		t.Fatalf("driver canary retained: %s (%v)", raw, err)
	}
	var copy Evidence
	if err := decode(raw, &copy); err != nil || validate(copy) != nil {
		t.Fatalf("round trip failed: %v", err)
	}
	raw = []byte(strings.Replace(string(raw), `"schema":`, `"secret":"injected","schema":`, 1))
	if err := decode(raw, &copy); err == nil {
		t.Fatal("unexpected fields accepted")
	}
}

func observedProcess(e Evidence, pid int, ticks uint64) model.ProcessLink {
	return model.ProcessLink{PID: pid, Executable: "usr/bin/python3", FilesystemComparable: true, StartTicks: ticks,
		IdentityObservedAt: e.CapturedAt.Add(time.Second).Format(time.RFC3339Nano),
		ModelRuntime:       &model.ModelRuntime{Engine: "vllm", RequestedContextLength: 65536}}
}

func observedGPU(uuid string) model.Asset {
	return model.Asset{ID: "hardware-gpu", Kind: "device", Source: "sys/bus/pci/devices/0000:3b:00.0",
		Model: "NVIDIA H100 80GB HBM3", Properties: map[string]string{"observationScope": "host-or-guest-unverified", "nvidiaGPUUUID": uuid}}
}

func TestBindingRequiresHostTimePIDAndPartition(t *testing.T) {
	for _, tc := range []string{"matched", "foreign-namespace", "stale", "pid-reused", "device-replaced", "unknown-mig", "duplicate-pid"} {
		t.Run(tc, func(t *testing.T) {
			e := fixtureEvidence(t)
			live := e.Identity
			now := e.CapturedAt.Add(2 * time.Second)
			assets := []model.Asset{observedGPU(gpuID)}
			ctx := model.Context{Mode: "live-host", ProcessLinks: []model.ProcessLink{observedProcess(e, 42, 112), observedProcess(e, 43, 113)}}
			switch tc {
			case "foreign-namespace":
				live.PIDNamespaceSHA256 = strings.Repeat("b", 64)
			case "stale":
				now = e.CapturedAt.Add(maxScanDelay + time.Second)
			case "pid-reused":
				ctx.ProcessLinks[0].StartTicks++
			case "device-replaced":
				assets[0] = observedGPU("GPU-bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
			case "unknown-mig":
				e.GPUs[0].Processes[0].ComputeInstance = nil
			case "duplicate-pid":
				ctx.ProcessLinks = append(ctx.ProcessLinks, observedProcess(e, 42, 112))
			}
			o := Apply(e, live, now, &ctx, assets)
			p := ctx.ProcessLinks[0]
			if tc == "matched" {
				if o.Status != "observed" || len(p.NVIDIADevices) != 1 || p.NVIDIAProcessKey != "42/112" ||
					p.ModelRuntime.ReportedEffectiveContext != 32768 || p.ModelRuntime.RequestedContextLength != 65536 ||
					p.ModelRuntime.ReportedTensorParallel != 2 || *p.ModelRuntime.ReportedActiveLoRAAdapters != 2 ||
					o.GPUs[0].Sharing != "multiple-pids-reported-on-physical-gpu" || assets[0].Properties["nvidiaMemoryTotalMiB"] != "81559" {
					t.Fatalf("valid binding not carried through: %+v %+v", o, p)
				}
				return
			}
			if len(p.NVIDIADevices) != 0 || o.Status == "observed" ||
				(tc == "pid-reused" || tc == "foreign-namespace" || tc == "stale" || tc == "duplicate-pid") && p.ModelRuntime.ReportedEffectiveContext != 0 {
				t.Fatalf("false binding: %+v %+v", o, p)
			}
		})
	}
}

func TestProcStatUsesStartTicksDespiteProcessName(t *testing.T) {
	fields := make([]string, 21)
	for i := range fields {
		fields[i] = "1"
	}
	fields[0], fields[19] = "S", "9001"
	stat := "42 (worker (with) parenthesis) " + strings.Join(fields, " ")
	if got := parseStartTicks(stat, 42); got != 9001 || parseStartTicks(stat, 43) != 0 {
		t.Fatalf("incorrect PID or start tick: %d", got)
	}
}
