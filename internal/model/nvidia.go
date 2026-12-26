package model

// NVIDIAObservation contains sanitized, point-in-time vendor observations.
// Binding status distinguishes recorded data from associations made by the scan.
type NVIDIAObservation struct {
	DriverVersion            string      `json:"driverVersion,omitempty"`
	CUDACompatibilityVersion string      `json:"cudaCompatibilityVersion,omitempty"`
	CapturedAt               string      `json:"capturedAt"`
	SHA256                   string      `json:"sha256"`
	Status                   string      `json:"status"`
	UnconfirmedModelServers  int         `json:"unconfirmedModelServers,omitempty"`
	GPUs                     []NVIDIAGPU `json:"gpus,omitempty"`
}

type NVIDIAGPU struct {
	UUID           string          `json:"uuid"`
	PCIBusID       string          `json:"pciBusId"`
	MemoryTotalMiB *uint64         `json:"memoryTotalMiB,omitempty"`
	MemoryUsedMiB  *uint64         `json:"memoryUsedMiB,omitempty"`
	MIGMode        string          `json:"migMode,omitempty"`
	MIGDevices     []NVIDIAMIG     `json:"migDevices,omitempty"`
	Processes      []NVIDIAProcess `json:"processes,omitempty"`
	ProcessStatus  string          `json:"processStatus,omitempty"`
	AssetRef       string          `json:"assetRef,omitempty"`
	Sharing        string          `json:"sharing,omitempty"`
}

type NVIDIAMIG struct {
	GPUInstance     *uint32 `json:"gpuInstanceId,omitempty"`
	ComputeInstance *uint32 `json:"computeInstanceId,omitempty"`
	MemoryTotalMiB  *uint64 `json:"memoryTotalMiB,omitempty"`
	MemoryUsedMiB   *uint64 `json:"memoryUsedMiB,omitempty"`
}

type NVIDIAProcess struct {
	PID             int     `json:"pid"`
	StartTicks      uint64  `json:"startTicks,omitempty"`
	Type            string  `json:"type,omitempty"`
	MemoryUsedMiB   *uint64 `json:"memoryUsedMiB,omitempty"`
	GPUInstance     *uint32 `json:"gpuInstanceId,omitempty"`
	ComputeInstance *uint32 `json:"computeInstanceId,omitempty"`
	Binding         string  `json:"binding,omitempty"`
}

type NVIDIADeviceLink struct {
	ProcessType     string  `json:"processType,omitempty"`
	AssetRef        string  `json:"assetRef"`
	UUID            string  `json:"uuid"`
	MemoryUsedMiB   *uint64 `json:"memoryUsedMiB,omitempty"`
	GPUInstance     *uint32 `json:"gpuInstanceId,omitempty"`
	ComputeInstance *uint32 `json:"computeInstanceId,omitempty"`
	CapturedAt      string  `json:"capturedAt"`
	EvidenceSHA256  string  `json:"evidenceSha256"`
}

// ModelRuntime separates requested launch options from a validated report
// supplied by an operator for this specific model server process.
type ModelRuntime struct {
	Engine                     string `json:"engine"`
	RequestedTensorParallel    int    `json:"requestedTensorParallel,omitempty"`
	RequestedContextLength     int    `json:"requestedContextLength,omitempty"`
	RequestedLoRA              *bool  `json:"requestedLora,omitempty"`
	LoRAAdapterDeclaration     bool   `json:"loraAdapterDeclaration,omitempty"`
	ReportedTensorParallel     int    `json:"reportedTensorParallel,omitempty"`
	ReportedEffectiveContext   int    `json:"reportedEffectiveContextLength,omitempty"`
	ReportedLoRAEnabled        *bool  `json:"reportedLoraEnabled,omitempty"`
	ReportedActiveLoRAAdapters *int   `json:"reportedActiveLoraAdapters,omitempty"`
	ReportedAt                 string `json:"reportedAt,omitempty"`
	ReportSHA256               string `json:"reportSha256,omitempty"`
}
