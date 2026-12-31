//go:build darwin

package platforminventory

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"strconv"
	"strings"
	"time"

	"koda.local/security-sbom-linux/internal/model"
)

func parseMacProcesses(raw []byte) ([]model.ProcessLink, bool) {
	var rows []nativeProcess
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		pidEnd := strings.IndexAny(line, " \t")
		if pidEnd < 0 {
			rows = append(rows, nativeProcess{})
		} else {
			pid, _ := strconv.Atoi(line[:pidEnd])
			rows = append(rows, nativeProcess{PID: pid, Name: line[pidEnd+1:]})
		}
		if len(rows) > maxNativeRuntimeRecords {
			break
		}
	}
	values, partial := processObservations(rows)
	return values, partial || scanner.Err() != nil
}

func parseMacServices(raw []byte) ([]model.Service, bool) {
	var rows []nativeService
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	if !scanner.Scan() || strings.Join(strings.Fields(scanner.Text()), " ") != "PID Status Label" {
		return nil, true
	}
	for scanner.Scan() {
		pid, rest, ok := strings.Cut(scanner.Text(), "\t")
		_, label, labelOK := strings.Cut(rest, "\t")
		state := ""
		if ok && labelOK {
			if pid == "-" {
				state = "loaded-not-running"
			} else if value, err := strconv.Atoi(pid); err == nil && value > 0 {
				state = "running"
			}
		}
		rows = append(rows, nativeService{Name: label, State: state})
		if len(rows) > maxNativeRuntimeRecords {
			break
		}
	}
	values, partial := serviceObservations(rows)
	return values, partial || scanner.Err() != nil
}

// parseMacSockets reads lsof field output, retaining TCP listeners and unconnected UDP only.
func parseMacSockets(raw []byte) ([]NativeSocket, bool) {
	var rows []nativeSocket
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	pid := 0
	var protocol, endpoint, state string
	flush := func() {
		if endpoint == "" || strings.Contains(endpoint, "->") {
			return
		}
		if protocol == "tcp" && state != "LISTEN" {
			return
		}
		if protocol != "tcp" && protocol != "udp" {
			return
		}
		address, port, err := net.SplitHostPort(endpoint)
		if err != nil {
			rows = append(rows, nativeSocket{})
			return
		}
		number, _ := strconv.Atoi(port)
		rows = append(rows, nativeSocket{PID: pid, Protocol: protocol, Address: address, Port: number})
	}
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			flush()
			protocol, endpoint, state = "", "", ""
			pid, _ = strconv.Atoi(line[1:])
		case 'f':
			flush()
			protocol, endpoint, state = "", "", ""
		case 'P':
			protocol = strings.ToLower(line[1:])
		case 'n':
			endpoint = line[1:]
		case 'T':
			if strings.HasPrefix(line, "TST=") {
				state = line[4:]
			}
		}
		if len(rows) > maxNativeRuntimeRecords {
			break
		}
	}
	flush()
	values, partial := socketObservations(rows)
	return values, partial || scanner.Err() != nil
}

func macServicePIDs(raw []byte, services []model.Service) map[string]int {
	observed := map[string]bool{}
	for _, s := range services {
		if s.State == "running" {
			observed[s.Unit] = true
		}
	}
	result := map[string]int{}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), "\t")
		if len(fields) == 3 && observed[fields[2]] {
			if pid, err := strconv.Atoi(fields[0]); err == nil && pid > 0 {
				result[fields[2]] = pid
			}
		}
	}
	return result
}

// CollectRuntime reads public certificates from fixed system keychains and
// observes local processes and launchd jobs visible from the current domain.
func CollectRuntime(ctx context.Context) ([]model.Asset, RuntimeEvidence, []model.Issue) {
	operations := RuntimeEvidence{Platform: "darwin"}
	issues := []model.Issue{
		issue("native_crypto_scope", "Certificate metadata is limited to two macOS system keychains; trust, revocation, private keys, user keychains and loaded cryptographic libraries were not evaluated"),
		issue("native_operations_scope", "Process names and launchd jobs visible from the current bootstrap domain are point-in-time observations; socket associations are local TCP listeners and unconnected UDP visible to lsof with addresses reduced to bind scope; arguments, remote endpoints and dependencies were not collected"),
	}
	var certificates []model.Asset
	now := time.Now()
	for _, store := range []struct{ path, source string }{
		{"/System/Library/Keychains/SystemRootCertificates.keychain", "macos-system-root-keychain"},
		{"/Library/Keychains/System.keychain", "macos-system-keychain"},
	} {
		raw, err := command(ctx, "/usr/bin/security", "find-certificate", "-a", "-p", store.path)
		if err != nil {
			issues = append(issues, issue("native_crypto_unavailable", store.source+" could not be read"))
			continue
		}
		observed, partial := pemCertificates(raw, store.source, now)
		certificates = append(certificates, observed...)
		if partial {
			issues = append(issues, issue("native_crypto_incomplete", store.source+" contained unavailable or over-limit certificate records"))
		}
	}
	if raw, err := command(ctx, "/bin/ps", "-A", "-ww", "-c", "-o", "pid=", "-o", "comm="); err == nil {
		operations.ProcessSource = "macos-ps"
		var partial bool
		operations.Processes, partial = parseMacProcesses(raw)
		if partial {
			issues = append(issues, issue("native_processes_incomplete", "Some macOS process records were unavailable or exceeded limits"))
		}
	} else {
		issues = append(issues, issue("native_processes_unavailable", "macOS process names could not be collected"))
	}
	if raw, err := command(ctx, "/bin/launchctl", "list"); err == nil {
		operations.ServiceSource = "macos-launchctl-current-domain"
		var partial bool
		operations.Services, partial = parseMacServices(raw)
		operations.ServicePIDs = macServicePIDs(raw, operations.Services)
		if partial {
			issues = append(issues, issue("native_services_incomplete", "Some visible launchd job records were unavailable or exceeded limits"))
		}
	} else {
		issues = append(issues, issue("native_services_unavailable", "Launchd jobs could not be collected in this bootstrap domain"))
	}
	if raw, err := command(ctx, "/usr/sbin/lsof", "-n", "-P", "-i", "-FpfPnT"); err == nil {
		operations.SocketSource = "macos-lsof"
		var partial bool
		operations.Sockets, partial = parseMacSockets(raw)
		if partial {
			issues = append(issues, issue("native_sockets_incomplete", "Some local socket records were unavailable or exceeded limits"))
		}
	} else {
		issues = append(issues, issue("native_sockets_unavailable", "Local sockets could not be collected; lsof may be unavailable or have no visible records"))
	}
	return certificates, operations, issues
}
