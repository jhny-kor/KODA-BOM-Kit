package model

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
)

// SBOMAuthor is the organization operating the collector, from --author. It is
// process-wide because every document one run writes has the same author.
var SBOMAuthor string

// BOMSerial derives a CycloneDX serialNumber (UUID version 8) from a seed.
func BOMSerial(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	sum[6] = (sum[6] & 0x0f) | 0x80
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

type Issue struct {
	Target    string `json:"target,omitempty"`
	Collector string `json:"collector"`
	Status    string `json:"status"`
	Path      string `json:"path,omitempty"`
	Message   string `json:"message"`
	Code      string `json:"code,omitempty"`
	Limit     int64  `json:"limit,omitempty"`
	Observed  int64  `json:"observed,omitempty"`
}
type Evidence struct {
	Path  string `json:"path"`
	Field string `json:"field"`
	Value string `json:"value"`
}
type Product struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Version     string     `json:"version,omitempty"`
	Vendor      string     `json:"vendor,omitempty"`
	Kind        string     `json:"kind"`
	InstallPath string     `json:"installPath"`
	Evidence    []Evidence `json:"evidence"`
	PatchIDs    []string   `json:"patchIds,omitempty"`
	PatchState  string     `json:"patchState"`
	Confidence  string     `json:"confidence"`
}
type Setting struct {
	Product string `json:"product"`
	Name    string `json:"name"`
	Value   string `json:"value"`
	Path    string `json:"path"`
	State   string `json:"state"`
}
type ProcessLink struct {
	Credentials           *ProcessCredentials    `json:"credentials,omitempty"`
	Limits                *ProcessLimits         `json:"cgroupLimits,omitempty"`
	ServiceUnit           string                 `json:"observedServiceUnit,omitempty"`
	TLSConfig             *TLSConfiguration      `json:"tlsConfigurationSelector,omitempty"`
	CertificateReferences []CertificateReference `json:"certificateReferences,omitempty"`
	MappedCryptoLibraries []MappedCryptoLibrary  `json:"mappedCryptoLibraries,omitempty"`
	PID                   int                    `json:"pid"`
	Executable            string                 `json:"executable"`
	Libraries             []string               `json:"libraries,omitempty"`
	InstallHints          []string               `json:"installHints,omitempty"`
	ExecutableDeleted     bool                   `json:"executableDeleted,omitempty"`
	FilesystemComparable  bool                   `json:"filesystemComparable,omitempty"`
	RuntimeFiles          []RuntimeFile          `json:"runtimeFiles,omitempty"`
	ListeningSockets      []Socket               `json:"listeningSockets,omitempty"`
	// Established outbound TCP connections, aggregated per remote endpoint.
	OutboundConnections []Connection `json:"outboundConnections,omitempty"`
	// Model paths (root-relative) or repository IDs a model server was started with.
	ModelPathReferences []string           `json:"modelPathReferences,omitempty"`
	ModelReferences     []string           `json:"modelReferences,omitempty"`
	ModelRuntime        *ModelRuntime      `json:"modelRuntime,omitempty"`
	NVIDIADevices       []NVIDIADeviceLink `json:"nvidiaDevices,omitempty"`
	NVIDIAModelBinding  string             `json:"nvidiaModelBinding,omitempty"`
	NVIDIAProcessKey    string             `json:"nvidiaProcessKey,omitempty"`
	NVIDIAModelRef      string             `json:"nvidiaModelRef,omitempty"`
	// The collection uses these witnesses to bind GPU evidence before publication.
	StartTicks         uint64 `json:"-"`
	IdentityObservedAt string `json:"-"`
}

// Connection is an established TCP connection whose local port is not a
// listening port in the same namespace. Count is the number of sockets the
// process held to this endpoint when observed; ephemeral local ports are dropped.
type Connection struct {
	Protocol      string `json:"protocol"`
	RemoteAddress string `json:"remoteAddress"`
	RemotePort    int    `json:"remotePort"`
	RemoteScope   string `json:"remoteScope"` // loopback, local-host (this namespace's address), private, link-local or public
	Count         int    `json:"count"`
}

// ScheduledJob is a declared cron entry or cron directory script. Only the
// absolute program path is kept; arguments may hold credentials.
type ScheduledJob struct {
	Source     string `json:"source"`
	Line       int    `json:"line,omitempty"`
	Schedule   string `json:"schedule"`
	User       string `json:"user,omitempty"`
	Executable string `json:"executable,omitempty"`
}

// FirewallDeclaration summarizes one firewall configuration file. It is a
// declaration: whether the ruleset is loaded, and rule order, interfaces and
// source restrictions, are not resolved.
type FirewallDeclaration struct {
	Framework          string   `json:"framework"`
	Path               string   `json:"path"`
	DefaultInputPolicy string   `json:"defaultInputPolicy,omitempty"`
	AllowedInbound     []string `json:"allowedInbound,omitempty"` // "tcp/22", "udp/53", "all"; " restricted" when limited by source or interface
	// State is "disabled" when the framework's own configuration turns it off, or
	// "not-enabled" when its systemd unit is installed but neither enabled nor running.
	State string `json:"state,omitempty"`
	// UnresolvedRules counts accept rules too complex to summarize (negation, sets, variables).
	UnresolvedRules int `json:"unresolvedRules,omitempty"`
}

// Socket is a listening TCP or unconnected bound UDP socket in the collector's
// network namespace. BindScope describes the local address only; firewall and
// routing reachability are not observed.
type Socket struct {
	Protocol  string `json:"protocol"`
	Address   string `json:"address"`
	Port      int    `json:"port"`
	BindScope string `json:"bindScope"`
}

type KernelModule struct {
	Name       string `json:"name"`
	Taint      string `json:"taint"`
	Version    string `json:"version,omitempty"`
	SrcVersion string `json:"srcVersion,omitempty"`
}

// Service is a systemd unit enabled at boot. State is set on a live host:
// "running" when the service's cgroup holds processes, else "stopped".
type Service struct {
	TLSConfig             *TLSConfiguration      `json:"tlsConfigurationSelector,omitempty"`
	CertificateReferences []CertificateReference `json:"certificateReferences,omitempty"`
	Unit                  string                 `json:"unit"`
	UnitFile              string                 `json:"unitFile,omitempty"`
	WantedBy              []string               `json:"wantedBy"`
	Executable            string                 `json:"executable,omitempty"`
	Activates             string                 `json:"activates,omitempty"` // service started by a socket unit
	Listen                []string               `json:"listen,omitempty"`
	Schedule              []string               `json:"schedule,omitempty"` // [Timer] On* declarations of a timer unit
	State                 string                 `json:"state,omitempty"`
	PURL                  string                 `json:"purl,omitempty"`
}

// KernelConfig lists the CONFIG_ options built in (y) or as modules (m).
type KernelConfig struct {
	Source  string            `json:"source"`
	Options map[string]string `json:"options"`
}

type UnidentifiedExecutable struct {
	Path string `json:"path"`
	PIDs []int  `json:"pids"`
}

// HostIdentity correlates repeated collections of one machine. Identifiers are
// SHA-256 digests of the normalized local value; low-entropy serials remain
// guessable from their digest, so this is pseudonymization, not anonymization.
type HostIdentity struct {
	AssetTag            string `json:"assetTag,omitempty"`
	MachineIDSHA256     string `json:"machineIdSha256,omitempty"`
	ProductUUIDSHA256   string `json:"productUuidSha256,omitempty"`
	ProductSerialSHA256 string `json:"productSerialSha256,omitempty"`
	BoardSerialSHA256   string `json:"boardSerialSha256,omitempty"`
	ObservationScope    string `json:"observationScope,omitempty"`
}

type RuntimeFile struct {
	ExecutableMapping bool   `json:"-"`
	Path              string `json:"path"`
	Deleted           bool   `json:"deleted,omitempty"`
	Device            string `json:"device,omitempty"`
	Inode             uint64 `json:"inode,omitempty"`
	DiskInode         uint64 `json:"diskInode,omitempty"`
	State             string `json:"state"`
	Package           string `json:"package,omitempty"`
	PURL              string `json:"purl,omitempty"`
	InstalledVersion  string `json:"installedVersion,omitempty"`
}

// Asset is a bounded observation of hardware, software or a cryptographic asset.
// ParentID points to the device that contains or uses the component.
type Asset struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	Vendor     string            `json:"vendor,omitempty"`
	Version    string            `json:"version,omitempty"`
	Model      string            `json:"model,omitempty"`
	Revision   string            `json:"revision,omitempty"`
	ParentID   string            `json:"parentId,omitempty"`
	DependsOn  []string          `json:"dependsOn,omitempty"`
	CPE        string            `json:"cpe,omitempty"`
	PURL       string            `json:"purl,omitempty"`
	SHA256     string            `json:"sha256,omitempty"`
	Source     string            `json:"source"`
	ObservedAt string            `json:"observedAt,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
	// Crypto holds CycloneDX cryptoProperties for kind "cryptographic-asset".
	Crypto json.RawMessage `json:"cryptoProperties,omitempty"`
}

// LivepatchStatus describes evidence from one local kernel or client source.
// Status is the observation result; each patch carries its own application state.
type LivepatchStatus struct {
	Provider         string           `json:"provider"`
	EvidenceKind     string           `json:"evidenceKind"`
	Source           string           `json:"source"`
	Status           string           `json:"status"`
	ObservedAt       string           `json:"observedAt,omitempty"`
	CapturedAt       string           `json:"capturedAt,omitempty"`
	ClientReportedAt string           `json:"clientReportedAt,omitempty"`
	ClientCheckState string           `json:"clientCheckState,omitempty"`
	ReportedKernel   string           `json:"reportedKernel,omitempty"`
	EffectiveKernel  string           `json:"effectiveKernel,omitempty"`
	EvidenceSHA256   string           `json:"evidenceSHA256,omitempty"`
	Patches          []LivepatchPatch `json:"patches"`
	Limitations      []string         `json:"limitations"`
}
type LivepatchPatch struct {
	ID            string   `json:"id"`
	State         string   `json:"state"`
	ReportedState string   `json:"reportedState,omitempty"`
	Enabled       *bool    `json:"enabled,omitempty"`
	Transition    *bool    `json:"transition,omitempty"`
	CVEs          []string `json:"cves,omitempty"`
}
type Context struct {
	NVIDIA        *NVIDIAObservation `json:"nvidiaObservation,omitempty"`
	Mode          string             `json:"mode"`
	Status        string             `json:"status"`
	RunningKernel string             `json:"runningKernel,omitempty"`
	KernelFlavor  string             `json:"kernelFlavor,omitempty"`
	LoadedModules []string           `json:"loadedModules,omitempty"`
	ProcessLinks  []ProcessLink      `json:"processLinks,omitempty"`
	Livepatch     []LivepatchStatus  `json:"livepatch,omitempty"`
	// Loaded modules that taint the kernel: out-of-tree (O), unsigned (E) or
	// proprietary (P). Distribution kernel advisories do not cover them.
	TaintedModules []KernelModule `json:"taintedModules,omitempty"`
	// Running executables that no installed package or collector accounts for.
	UnidentifiedExecutables []UnidentifiedExecutable `json:"unidentifiedExecutables,omitempty"`
	// Sockets whose owning process could not be read or was excluded.
	UnattributedSockets []Socket `json:"unattributedSockets,omitempty"`
	// systemd services and sockets enabled to start at boot.
	EnabledServices []Service `json:"enabledServices,omitempty"`
	// Cron entries and cron directory scripts.
	ScheduledJobs []ScheduledJob `json:"scheduledJobs,omitempty"`
	// Firewall configuration files and the inbound ports they accept.
	Firewall []FirewallDeclaration `json:"firewall,omitempty"`
	// Built-in and module options of the running kernel's build configuration.
	KernelConfig *KernelConfig `json:"kernelConfig,omitempty"`
	Settings     []Setting     `json:"settings"`
	Issues       []Issue       `json:"issues"`
}
