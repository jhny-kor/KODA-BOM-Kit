package platforminventory

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"koda.local/security-sbom-linux/internal/model"
)

const (
	maxNativeRuntimeRecords = 4096
	maxNativeRuntimeName    = 256
	maxNativeCertificates   = 1024
	maxNativeCertificateDER = 16 << 10
)

// RuntimeEvidence is a native point-in-time view. Service records are neither
// systemd units nor declarations of which services start at boot.
type RuntimeEvidence struct {
	Platform      string              `json:"platform"`
	ProcessSource string              `json:"processSource,omitempty"`
	ServiceSource string              `json:"serviceSource,omitempty"`
	Processes     []model.ProcessLink `json:"processes,omitempty"`
	Services      []model.Service     `json:"services,omitempty"`
	SocketSource  string              `json:"socketSource,omitempty"`
	Sockets       []NativeSocket      `json:"sockets,omitempty"`
	ServicePIDs   map[string]int      `json:"servicePids,omitempty"`
}

// NativeSocket retains only local bind scope and port, never remote or local addresses.
// Multiple bindings with the same PID, protocol, port and scope collapse to one observation.
type NativeSocket struct {
	PID       int    `json:"pid"`
	Protocol  string `json:"protocol"`
	Port      int    `json:"port"`
	BindScope string `json:"bindScope"`
}

type nativeSocket struct {
	PID      int    `json:"pid"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Address  string `json:"address"`
}

func socketObservations(rows []nativeSocket) ([]NativeSocket, bool) {
	partial := len(rows) > maxNativeRuntimeRecords
	if partial {
		rows = rows[:maxNativeRuntimeRecords]
	}
	out := make([]NativeSocket, 0, len(rows))
	seen := map[NativeSocket]bool{}
	for _, row := range rows {
		address, err := netip.ParseAddr(row.Address)
		scope := "specific-interface"
		if row.Address == "*" || (err == nil && address.IsUnspecified()) {
			scope = "wildcard"
		} else if err == nil && address.IsLoopback() {
			scope = "loopback"
		} else if err != nil {
			partial = true
			continue
		}
		if row.PID <= 0 || row.Port <= 0 || row.Port > 65535 || (row.Protocol != "tcp" && row.Protocol != "udp") {
			partial = true
			continue
		}
		value := NativeSocket{PID: row.PID, Protocol: row.Protocol, Port: row.Port, BindScope: scope}
		if !seen[value] {
			out = append(out, value)
			seen[value] = true
		}
	}
	slices.SortFunc(out, func(a, b NativeSocket) int {
		if a.PID != b.PID {
			return a.PID - b.PID
		}
		if a.Protocol != b.Protocol {
			return strings.Compare(a.Protocol, b.Protocol)
		}
		if a.Port != b.Port {
			return a.Port - b.Port
		}
		return strings.Compare(a.BindScope, b.BindScope)
	})
	return out, partial
}

type nativeProcess struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

type nativeService struct {
	PID   int    `json:"pid"`
	Name  string `json:"name"`
	State string `json:"state"`
}

func runtimeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxNativeRuntimeName || !utf8.ValidString(name) ||
		strings.ContainsFunc(name, unicode.IsControl) || strings.ContainsAny(name, "/\\") {
		return ""
	}
	return name
}

func processObservations(rows []nativeProcess) ([]model.ProcessLink, bool) {
	partial := len(rows) > maxNativeRuntimeRecords
	if partial {
		rows = rows[:maxNativeRuntimeRecords]
	}
	out := make([]model.ProcessLink, 0, len(rows))
	seen := make(map[int]bool, len(rows))
	for _, row := range rows {
		// Keep the executable basename from the native name-only API.
		name := row.Name[strings.LastIndexAny(row.Name, "/\\")+1:]
		name = runtimeName(name)
		if row.PID <= 0 || name == "" || seen[row.PID] {
			partial = true
			continue
		}
		seen[row.PID] = true
		out = append(out, model.ProcessLink{PID: row.PID, Executable: name})
	}
	slices.SortFunc(out, func(a, b model.ProcessLink) int { return a.PID - b.PID })
	return out, partial
}

func serviceObservations(rows []nativeService) ([]model.Service, bool) {
	partial := len(rows) > maxNativeRuntimeRecords
	if partial {
		rows = rows[:maxNativeRuntimeRecords]
	}
	out := make([]model.Service, 0, len(rows))
	seen := make(map[string]bool, len(rows))
	for _, row := range rows {
		name := runtimeName(row.Name)
		switch row.State {
		case "running", "loaded-not-running", "stopped", "paused", "start-pending", "stop-pending", "continue-pending", "pause-pending":
		default:
			partial = true
			continue
		}
		if name == "" || seen[name] {
			partial = true
			continue
		}
		seen[name] = true
		out = append(out, model.Service{Unit: name, State: row.State})
	}
	slices.SortFunc(out, func(a, b model.Service) int { return strings.Compare(a.Unit, b.Unit) })
	return out, partial
}

func certificateObservation(der []byte, source string, now time.Time) (model.Asset, error) {
	if len(der) == 0 || len(der) > maxNativeCertificateDER {
		return model.Asset{}, errors.New("certificate exceeds native inventory size limit or is empty")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return model.Asset{}, err
	}
	sum := sha256.Sum256(cert.Raw)
	fingerprint := hex.EncodeToString(sum[:])
	observed := asset("cryptographic-asset", "X.509 certificate", "", source, fingerprint)
	observed.SHA256 = fingerprint
	observed.ObservedAt = now.UTC().Format(time.RFC3339)
	before := cert.NotBefore.UTC().Format(time.RFC3339)
	after := cert.NotAfter.UTC().Format(time.RFC3339)
	observed.Properties["notValidBefore"] = before
	observed.Properties["notValidAfter"] = after
	observed.Properties["signatureAlgorithm"] = cert.SignatureAlgorithm.String()
	observed.Properties["publicKey"] = cert.PublicKeyAlgorithm.String()
	observed.Properties["isCA"] = strconv.FormatBool(cert.IsCA)
	observed.Properties["trustState"] = "not-evaluated"
	switch {
	case now.Before(cert.NotBefore):
		observed.Properties["validity"] = "not-yet-valid"
	case now.After(cert.NotAfter):
		observed.Properties["validity"] = "expired"
	default:
		observed.Properties["validity"] = "valid"
	}
	observed.Crypto, _ = json.Marshal(map[string]any{
		"assetType": "certificate",
		"certificateProperties": map[string]string{
			"certificateFormat": "X.509", "notValidBefore": before, "notValidAfter": after,
		},
	})
	return observed, nil
}

func certificateObservations(entries [][]byte, source string, now time.Time) ([]model.Asset, bool) {
	partial := len(entries) > maxNativeCertificates
	if partial {
		entries = entries[:maxNativeCertificates]
	}
	out := make([]model.Asset, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	for _, der := range entries {
		observed, err := certificateObservation(der, source, now)
		if err != nil {
			partial = true
			continue
		}
		if !seen[observed.SHA256] {
			out = append(out, observed)
			seen[observed.SHA256] = true
		}
	}
	slices.SortFunc(out, func(a, b model.Asset) int { return strings.Compare(a.SHA256, b.SHA256) })
	return out, partial
}

func pemCertificates(raw []byte, source string, now time.Time) ([]model.Asset, bool) {
	var entries [][]byte
	partial := false
	for raw = bytes.TrimSpace(raw); len(raw) != 0; raw = bytes.TrimSpace(raw) {
		if len(entries) == maxNativeCertificates || !bytes.HasPrefix(raw, []byte("-----BEGIN CERTIFICATE-----")) {
			partial = true
			break
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" {
			partial = true
			break
		}
		entries = append(entries, block.Bytes)
		raw = rest
	}
	assets, incomplete := certificateObservations(entries, source, now)
	return assets, partial || incomplete
}

func jsonCertificates(raw []byte, source string, now time.Time) ([]model.Asset, bool) {
	var encoded []string
	if json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf}), &encoded) != nil {
		return nil, true
	}
	partial := len(encoded) > maxNativeCertificates
	if partial {
		encoded = encoded[:maxNativeCertificates]
	}
	entries := make([][]byte, 0, len(encoded))
	for _, text := range encoded {
		if len(text) > base64.StdEncoding.EncodedLen(maxNativeCertificateDER) {
			partial = true
			continue
		}
		der, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			partial = true
			continue
		}
		entries = append(entries, der)
	}
	assets, incomplete := certificateObservations(entries, source, now)
	return assets, partial || incomplete
}
