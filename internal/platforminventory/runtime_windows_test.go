//go:build windows

package platforminventory

import (
	"context"
	"os"
	"testing"
)

func TestNativeWindowsRuntimeParsers(t *testing.T) {
	processes, partial := parseWindowsProcesses([]byte(`[{"pid":44,"name":"svchost","commandLine":"private argument"}]`))
	if partial || len(processes) != 1 || processes[0].Executable != "svchost" || processes[0].PID != 44 {
		t.Fatalf("unexpected Windows process data: %+v, partial=%t", processes, partial)
	}
	services, partial := parseWindowsServices([]byte(`[{"name":"RpcSs","state":"Running","path":"private path"},{"name":"Spooler","state":"StartPending"}]`))
	if partial || len(services) != 2 || services[0].State != "running" || services[0].Executable != "" || services[1].State != "start-pending" {
		t.Fatalf("unexpected Windows service data: %+v, partial=%t", services, partial)
	}
}

func TestNativeWindowsRuntime(t *testing.T) {
	if os.Getenv("KODA_TEST_NATIVE_PLATFORM") != "1" {
		t.Skip("opt-in native platform test")
	}
	certificates, operations, issues := CollectRuntime(context.Background())
	if len(certificates) == 0 || len(operations.Processes) == 0 || len(operations.Services) == 0 || operations.Platform != "windows" {
		t.Fatalf("missing native evidence: %d certificates, %d processes, %d services, issues=%v", len(certificates), len(operations.Processes), len(operations.Services), issues)
	}
	t.Logf("native runtime evidence: %d certificates, %d processes, %d services", len(certificates), len(operations.Processes), len(operations.Services))
}
