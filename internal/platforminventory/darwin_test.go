//go:build darwin

package platforminventory

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestNativeMac(t *testing.T) {
	if os.Getenv("KODA_TEST_NATIVE_PLATFORM") != "1" {
		t.Skip("opt-in native platform test")
	}
	a, i, e := Collect(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	var hardware, osFound, firmware bool
	for _, v := range a {
		hardware = hardware || v.Kind == "device"
		osFound = osFound || v.Kind == "operating-system"
		firmware = firmware || v.Kind == "firmware"
	}
	if !hardware || !osFound || !firmware {
		t.Fatalf("missing native categories across %d assets", len(a))
	}
	t.Logf("native assets %d, coverage issues %d: %v", len(a), len(i), i)
}

func TestNativeMacRuntimeParsers(t *testing.T) {
	processes, partial := parseMacProcesses([]byte("    42 Example App\n   1 /sbin/launchd\nmalformed\n"))
	if !partial || len(processes) != 2 || processes[0].Executable != "launchd" || processes[1].Executable != "Example App" {
		t.Fatalf("unexpected ps data: %+v, partial=%t", processes, partial)
	}
	services, partial := parseMacServices([]byte("PID\tStatus\tLabel\n-\t0\tcom.example.loaded\n42\t-9\tcom.example.running\n"))
	if partial || len(services) != 2 || services[0].State != "loaded-not-running" || services[1].State != "running" {
		t.Fatalf("unexpected launchctl data: %+v, partial=%t", services, partial)
	}
}

func TestNativeMacRuntime(t *testing.T) {
	if os.Getenv("KODA_TEST_NATIVE_PLATFORM") != "1" {
		t.Skip("opt-in native platform test")
	}
	certificates, operations, issues := CollectRuntime(context.Background())
	if len(certificates) == 0 || len(operations.Processes) == 0 || operations.Platform != "darwin" {
		t.Fatalf("missing certificate or process evidence: %d certificates, %d processes, issues=%v", len(certificates), len(operations.Processes), issues)
	}
	t.Logf("native runtime evidence: %d certificates, %d processes, %d visible launchd jobs", len(certificates), len(operations.Processes), len(operations.Services))
}

func TestMacCPUCoreEvidence(t *testing.T) {
	assets, err := parseMac([]byte(`{"SPHardwareDataType":[{"machine_name":"Mac","chip_type":"Apple Silicon"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	assets = macCPUDetails(context.Background(), assets)
	for _, metric := range []struct{ key, property string }{{"hw.physicalcpu", "physicalCores"}, {"hw.logicalcpu", "logicalCores"}} {
		raw, err := exec.Command("/usr/sbin/sysctl", "-n", metric.key).Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range assets {
			if a.ID == asset("device", "", "", "system-profiler", "cpu").ID && a.Properties[metric.property] != strings.TrimSpace(string(raw)) {
				t.Fatalf("%s mismatch", metric.property)
			}
		}
	}
}
