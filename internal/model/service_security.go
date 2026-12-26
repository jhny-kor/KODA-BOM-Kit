package model

// ProcessCredentials contains values reported by procfs in the collector's
// user namespace. Capability masks use the kernel's hexadecimal representation.
type ProcessCredentials struct {
	UID             *ProcessIDs `json:"uid,omitempty"`
	GID             *ProcessIDs `json:"gid,omitempty"`
	UserNamespace   string      `json:"userNamespace,omitempty"`
	EffectiveCaps   string      `json:"effectiveCapabilities,omitempty"`
	PermittedCaps   string      `json:"permittedCapabilities,omitempty"`
	InheritableCaps string      `json:"inheritableCapabilities,omitempty"`
	BoundingCaps    string      `json:"boundingCapabilities,omitempty"`
	AmbientCaps     string      `json:"ambientCapabilities,omitempty"`
	NoNewPrivileges *bool       `json:"noNewPrivileges,omitempty"`
	SeccompMode     *uint32     `json:"seccompMode,omitempty"`
}

type ProcessIDs struct {
	Real       uint32 `json:"real"`
	Effective  uint32 `json:"effective"`
	Saved      uint32 `json:"saved"`
	Filesystem uint32 `json:"filesystem"`
}

type ProcessLimits struct {
	CPU    *CgroupCPULimit    `json:"cpu,omitempty"`
	Memory *CgroupMemoryLimit `json:"memory,omitempty"`
}

type CgroupCPULimit struct {
	Scope    string `json:"scope"`
	State    string `json:"state"`
	QuotaUS  uint64 `json:"quotaUs,omitempty"`
	PeriodUS uint64 `json:"periodUs,omitempty"`
}

type CgroupMemoryLimit struct {
	Scope string  `json:"scope"`
	State string  `json:"state"`
	Bytes *uint64 `json:"bytes,omitempty"`
}

// TLSConfiguration identifies an explicit daemon configuration argument.
// It is a selector, with no assertion that the configuration was loaded.
type TLSConfiguration struct {
	Consumer string `json:"consumer"`
	Path     string `json:"path"`
}

type CertificateReference struct {
	Key             string   `json:"key"`
	Evidence        string   `json:"evidence"`
	DeclarationRef  string   `json:"declarationRef"`
	CertificateRefs []string `json:"certificateRefs,omitempty"`
}

type MappedCryptoLibrary struct {
	Family    string `json:"family"`
	Path      string `json:"path"`
	Device    string `json:"device"`
	Inode     uint64 `json:"inode"`
	DiskState string `json:"diskState"`
	Deleted   bool   `json:"deleted,omitempty"`
	AssetRef  string `json:"assetRef,omitempty"`
}
