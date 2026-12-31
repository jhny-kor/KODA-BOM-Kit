//go:build windows

package platforminventory

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"time"

	"koda.local/security-sbom-linux/internal/model"
)

var windowsProcessScript = `$r=@(Get-Process | Where-Object { $_.Id -gt 0 } | Select-Object -First ` +
	strconv.Itoa(maxNativeRuntimeRecords+1) + ` | ForEach-Object { @{pid=$_.Id;name=$_.ProcessName} }); ConvertTo-Json -InputObject $r -Depth 2 -Compress`
var windowsServiceScript = `$r=@(Get-Service | Select-Object -First ` +
	strconv.Itoa(maxNativeRuntimeRecords+1) + ` | ForEach-Object { @{name=$_.Name;state=$_.Status.ToString()} }); ConvertTo-Json -InputObject $r -Depth 2 -Compress`

func windowsCertScript(store string) string {
	// Callers supply one of the two fixed LocalMachine certificate store names.
	return `$r=@(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\` + store + `' | Select-Object -First ` +
		strconv.Itoa(maxNativeCertificates+1) + ` | ForEach-Object { $raw=$_.RawData; if ($raw.Length -le ` +
		strconv.Itoa(maxNativeCertificateDER) + `) { [Convert]::ToBase64String($raw) } else { '' } }); ConvertTo-Json -InputObject $r -Depth 2 -Compress`
}

func parseWindowsProcesses(raw []byte) ([]model.ProcessLink, bool) {
	var rows []nativeProcess
	if json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &rows) != nil {
		return nil, true
	}
	return processObservations(rows)
}

func parseWindowsServices(raw []byte) ([]model.Service, bool) {
	var rows []nativeService
	if json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &rows) != nil {
		return nil, true
	}
	states := map[string]string{
		"Running": "running", "Stopped": "stopped", "Paused": "paused",
		"StartPending": "start-pending", "StopPending": "stop-pending",
		"ContinuePending": "continue-pending", "PausePending": "pause-pending",
	}
	for i := range rows {
		rows[i].State = states[rows[i].State]
	}
	return serviceObservations(rows)
}

// CollectRuntime keeps only fixed metadata fields from native local sources.
func CollectRuntime(ctx context.Context) ([]model.Asset, RuntimeEvidence, []model.Issue) {
	operations := RuntimeEvidence{Platform: "windows"}
	issues := []model.Issue{
		issue("native_crypto_scope", "Certificate metadata is limited to the Windows LocalMachine Root and CA stores; trust, revocation, private keys, user stores and loaded cryptographic libraries were not evaluated"),
		issue("native_operations_scope", "Local process names and service states are point-in-time observations; arguments, dependencies and network sockets were not collected"),
	}
	var certificates []model.Asset
	now := time.Now()
	for _, store := range []struct{ name, source string }{
		{"Root", "windows-local-machine-root-store"},
		{"CA", "windows-local-machine-ca-store"},
	} {
		raw, err := nativePowerShell(ctx, windowsCertScript(store.name))
		if err != nil {
			issues = append(issues, issue("native_crypto_unavailable", store.source+" could not be read"))
			continue
		}
		observed, partial := jsonCertificates(raw, store.source, now)
		certificates = append(certificates, observed...)
		if partial {
			issues = append(issues, issue("native_crypto_incomplete", store.source+" contained unavailable or over-limit certificate records"))
		}
	}
	if raw, err := nativePowerShell(ctx, windowsProcessScript); err == nil {
		operations.ProcessSource = "windows-get-process"
		var partial bool
		operations.Processes, partial = parseWindowsProcesses(raw)
		if partial {
			issues = append(issues, issue("native_processes_incomplete", "Some Windows process records were unavailable or exceeded limits"))
		}
	} else {
		issues = append(issues, issue("native_processes_unavailable", "Windows process names could not be collected"))
	}
	if raw, err := nativePowerShell(ctx, windowsServiceScript); err == nil {
		operations.ServiceSource = "windows-get-service"
		var partial bool
		operations.Services, partial = parseWindowsServices(raw)
		if partial {
			issues = append(issues, issue("native_services_incomplete", "Some Windows service records were unavailable or exceeded limits"))
		}
	} else {
		issues = append(issues, issue("native_services_unavailable", "Windows service names and states could not be collected"))
	}
	return certificates, operations, issues
}
