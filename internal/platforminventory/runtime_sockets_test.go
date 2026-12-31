package platforminventory

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSocketObservationsMinimizeAddresses(t *testing.T) {
	rows := []nativeSocket{
		{PID: 1, Protocol: "tcp", Address: "127.0.0.1", Port: 8080},
		{PID: 1, Protocol: "tcp", Address: "::1", Port: 8080},
		{PID: 2, Protocol: "udp", Address: "0.0.0.0", Port: 53},
		{PID: 3, Protocol: "tcp", Address: "192.0.2.123", Port: 443},
		{PID: 4, Protocol: "tcp", Address: "secret.internal", Port: 443},
		{PID: 0, Protocol: "udp", Address: "*", Port: 53},
		{PID: 5, Protocol: "tcp", Address: "*", Port: 65536},
	}
	sockets, partial := socketObservations(rows)
	if !partial || len(sockets) != 3 {
		t.Fatalf("unexpected sockets: %+v partial=%v", sockets, partial)
	}
	if sockets[0].BindScope != "loopback" || sockets[1].BindScope != "wildcard" || sockets[2].BindScope != "specific-interface" {
		t.Fatal(sockets)
	}
	raw, _ := json.Marshal(sockets)
	for _, text := range []string{"127.0.0.1", "::1", "192.0.2.123", "secret.internal", "address"} {
		if strings.Contains(string(raw), text) {
			t.Fatalf("address disclosure: %s", raw)
		}
	}
	rows = make([]nativeSocket, maxNativeRuntimeRecords+1)
	for i := range rows {
		rows[i] = nativeSocket{PID: i + 1, Protocol: "tcp", Address: "*", Port: 80}
	}
	if values, partial := socketObservations(rows); !partial || len(values) != maxNativeRuntimeRecords {
		t.Fatal("socket cap failed")
	}
}
