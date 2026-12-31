//go:build darwin

package platforminventory

import (
	"context"
	"net"
	"os"
	"testing"
)

func TestMacSocketFields(t *testing.T) {
	raw := []byte("p42\nf5\nPTCP\nn127.0.0.1:8080\nTST=LISTEN\nf6\nPTCP\nn192.0.2.2:49999->203.0.113.1:443\nTST=ESTABLISHED\nf7\nPUDP\nn*:5353\nf8\nPUDP\nn192.0.2.2:50000->203.0.113.1:53\np43\nf9\nPTCP\nn[::1]:443\nTST=LISTEN\n")
	sockets, partial := parseMacSockets(raw)
	if partial || len(sockets) != 3 || sockets[0].PID != 42 || sockets[0].Port != 8080 || sockets[1].Protocol != "udp" || sockets[2].BindScope != "loopback" {
		t.Fatalf("unexpected socket projection: %+v partial=%v", sockets, partial)
	}
	if _, partial := parseMacSockets([]byte("p1\nf2\nPTCP\nninvalid\nTST=LISTEN\n")); !partial {
		t.Fatal("malformed listener accepted")
	}
}

func TestMacObservedServicePIDs(t *testing.T) {
	raw := []byte("PID\tStatus\tLabel\n-\t0\tcom.loaded\n42\t0\tcom.running\n")
	services, partial := parseMacServices(raw)
	pids := macServicePIDs(raw, services)
	if partial || len(pids) != 1 || pids["com.running"] != 42 {
		t.Fatalf("unexpected PID observations: %v", pids)
	}
}

func TestNativeMacSocketObservation(t *testing.T) {
	if os.Getenv("KODA_TEST_NATIVE_PLATFORM") != "1" {
		t.Skip("opt-in native platform test")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	_, evidence, issues := CollectRuntime(context.Background())
	for _, socket := range evidence.Sockets {
		if socket.PID == os.Getpid() && socket.Port == port && socket.Protocol == "tcp" && socket.BindScope == "loopback" {
			t.Logf("observed own local listener; sockets=%d service PID links=%d", len(evidence.Sockets), len(evidence.ServicePIDs))
			return
		}
	}
	t.Fatalf("own local listener missing; socket source=%s issues=%v", evidence.SocketSource, issues)
}
