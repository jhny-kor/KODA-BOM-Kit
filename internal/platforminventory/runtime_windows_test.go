//go:build windows

package platforminventory

import (
	"context"
	"net"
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
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	certificates, operations, issues := CollectRuntime(context.Background())
	if len(certificates) == 0 || len(operations.Processes) == 0 || len(operations.Services) == 0 || operations.Platform != "windows" {
		t.Fatalf("missing native evidence: %d certificates, %d processes, %d services, issues=%v", len(certificates), len(operations.Processes), len(operations.Services), issues)
	}
	found := false
	for _, socket := range operations.Sockets {
		if socket.PID == os.Getpid() && socket.Port == port && socket.Protocol == "tcp" && socket.BindScope == "loopback" {
			found = true
		}
	}
	if !found {
		t.Fatalf("own local listener missing: source=%s issues=%v", operations.SocketSource, issues)
	}
	t.Logf("native runtime evidence: %d certificates, %d processes, %d services", len(certificates), len(operations.Processes), len(operations.Services))
}

func TestWindowsSocketAndServicePIDProjection(t *testing.T) {
	sockets, partial := parseWindowsSockets([]byte(`[{"pid":44,"protocol":"tcp","port":443,"address":"192.0.2.10","remoteAddress":"secret"},{"pid":44,"protocol":"udp","port":53,"address":"::"}]`))
	if partial || len(sockets) != 2 || sockets[0].BindScope != "specific-interface" || sockets[1].BindScope != "wildcard" {
		t.Fatalf("unexpected sockets: %+v partial=%v", sockets, partial)
	}
	raw := []byte(`[{"name":"RpcSs","state":"Running","pid":44},{"name":"Spooler","state":"Stopped","pid":0}]`)
	services, partial := parseWindowsServices(raw)
	pids := windowsServicePIDs(raw, services)
	if partial || len(pids) != 1 || pids["RpcSs"] != 44 {
		t.Fatalf("unexpected service PIDs: %v", pids)
	}
}
