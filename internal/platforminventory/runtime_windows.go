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
var windowsServiceScript = `$r=@(Get-CimInstance -ClassName Win32_Service | Select-Object -First ` +
	strconv.Itoa(maxNativeRuntimeRecords+1) + ` | ForEach-Object { @{name=$_.Name;state=$_.State.Replace(" ","");pid=$_.ProcessId} }); ConvertTo-Json -InputObject $r -Depth 2 -Compress`

func windowsSocketScript(protocol string) string {
	query := "Get-NetTCPConnection -State Listen"
	if protocol == "udp" {
		query = "Get-NetUDPEndpoint"
	}
	return `$r=@(` + query + ` -ErrorAction Stop | Select-Object -First ` + strconv.Itoa(maxNativeRuntimeRecords+1) + ` | ForEach-Object { @{pid=$_.OwningProcess;protocol='` + protocol + `';port=$_.LocalPort;address=$_.LocalAddress} }); ConvertTo-Json -InputObject $r -Depth 2 -Compress`
}

func parseWindowsSockets(raw []byte) ([]NativeSocket, bool) {
	var rows []nativeSocket
	if json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &rows) != nil {
		return nil, true
	}
	return socketObservations(rows)
}

func windowsServicePIDs(raw []byte, services []model.Service) map[string]int {
	var rows []nativeService
	if json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &rows) != nil {
		return nil
	}
	observed := map[string]bool{}
	for _, s := range services {
		if s.State == "running" || s.State == "paused" {
			observed[s.Unit] = true
		}
	}
	result := map[string]int{}
	for _, row := range rows {
		if observed[row.Name] && row.PID > 0 {
			result[row.Name] = row.PID
		}
	}
	return result
}

func windowsCertScript(store string) string {
	// Only RawData is read. Private-key providers are never accessed.
	return `$r=@(Get-ChildItem -LiteralPath 'Cert:\` + store + `' | Select-Object -First ` +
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
		issue("native_crypto_scope", "Certificate metadata is limited to the Windows LocalMachine and CurrentUser Root, CA and personal public certificate stores; trust, revocation, private keys, other user profiles and loaded cryptographic libraries were not evaluated"),
		issue("native_operations_scope", "Local process names and service states are point-in-time observations; local TCP listeners and UDP endpoints include observed owning PIDs and bind scope only; arguments, remote endpoints and dependencies were not collected"),
	}
	var certificates []model.Asset
	now := time.Now()
	for _, store := range []struct{ name, source string }{
		{`LocalMachine\Root`, "windows-local-machine-root-store"},
		{`LocalMachine\CA`, "windows-local-machine-ca-store"},
		{`CurrentUser\Root`, "windows-current-user-root-store"},
		{`CurrentUser\CA`, "windows-current-user-ca-store"},
		{`LocalMachine\My`, "windows-local-machine-personal-store"},
		{`CurrentUser\My`, "windows-current-user-personal-store"},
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
		operations.ServiceSource = "windows-win32-service"
		var partial bool
		operations.Services, partial = parseWindowsServices(raw)
		operations.ServicePIDs = windowsServicePIDs(raw, operations.Services)
		if partial {
			issues = append(issues, issue("native_services_incomplete", "Some Windows service records were unavailable or exceeded limits"))
		}
	} else {
		issues = append(issues, issue("native_services_unavailable", "Windows service names and states could not be collected"))
	}
	for _, protocol := range []string{"tcp", "udp"} {
		if raw, err := nativePowerShell(ctx, windowsSocketScript(protocol)); err == nil {
			operations.SocketSource = "windows-nettcpconnection-netudpendpoint"
			sockets, partial := parseWindowsSockets(raw)
			operations.Sockets = append(operations.Sockets, sockets...)
			if len(operations.Sockets) > maxNativeRuntimeRecords {
				operations.Sockets = operations.Sockets[:maxNativeRuntimeRecords]
				partial = true
			}
			if partial {
				issues = append(issues, issue("native_sockets_incomplete", "Some local "+protocol+" socket records were unavailable or exceeded limits"))
			}
		} else {
			issues = append(issues, issue("native_sockets_unavailable", "Local "+protocol+" sockets could not be collected"))
		}
	}

	return certificates, operations, issues
}
