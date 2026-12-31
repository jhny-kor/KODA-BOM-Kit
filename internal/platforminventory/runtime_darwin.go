//go:build darwin

package platforminventory

import (
	"bufio"
	"bytes"
	"context"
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

// CollectRuntime reads public certificates from fixed system keychains and
// observes local processes and launchd jobs visible from the current domain.
func CollectRuntime(ctx context.Context) ([]model.Asset, RuntimeEvidence, []model.Issue) {
	operations := RuntimeEvidence{Platform: "darwin"}
	issues := []model.Issue{
		issue("native_crypto_scope", "Certificate metadata is limited to two macOS system keychains; trust, revocation, private keys, user keychains and loaded cryptographic libraries were not evaluated"),
		issue("native_operations_scope", "Process names and launchd jobs visible from the current bootstrap domain are point-in-time observations; arguments, dependencies and network sockets were not collected"),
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
		if partial {
			issues = append(issues, issue("native_services_incomplete", "Some visible launchd job records were unavailable or exceeded limits"))
		}
	} else {
		issues = append(issues, issue("native_services_unavailable", "Launchd jobs could not be collected in this bootstrap domain"))
	}
	return certificates, operations, issues
}
