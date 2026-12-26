package domainbom

import (
	"encoding/json"
	"slices"
	"strings"

	"koda.local/security-sbom-linux/internal/model"
)

// MarkNVIDIAModels records associations only for a unique model selector
// whose local evidence and process namespace have both been corroborated.
func MarkNVIDIAModels(discoveries []ModelDiscovery, processes []model.ProcessLink) {
	for i := range processes {
		p := &processes[i]
		if p.NVIDIAProcessKey == "" || !p.FilesystemComparable || p.ModelRuntime == nil || len(p.ModelReferences) != 1 {
			continue
		}
		c := uniqueHostModel(discoveries, p.ModelReferences[0])
		if c == nil {
			continue
		}
		p.NVIDIAModelRef, _ = c["bom-ref"].(string)
		if p.NVIDIAModelRef == "" {
			continue
		}
		p.NVIDIAModelBinding = "matched"
		props, _ := c["properties"].([]property)
		raw, _ := json.Marshal(struct {
			ProcessKey string                   `json:"processKey"`
			Runtime    *model.ModelRuntime      `json:"runtime"`
			Devices    []model.NVIDIADeviceLink `json:"devices,omitempty"`
		}{p.NVIDIAProcessKey, p.ModelRuntime, p.NVIDIADevices})
		props = append(props, property{"koda:gpu:process-key", p.NVIDIAProcessKey},
			property{"koda:gpu:model-binding-evidence", "process-launch-selector"},
			property{"koda:gpu:model-runtime", string(raw)})
		for _, device := range p.NVIDIADevices {
			for _, pair := range []property{
				{"koda:gpu:asset-ref", device.AssetRef},
				{"koda:gpu:observation-sha256", device.EvidenceSHA256},
			} {
				if !slices.Contains(props, pair) {
					props = append(props, pair)
				}
			}
		}
		c["properties"] = props
	}
}

func uniqueHostModel(discoveries []ModelDiscovery, selector string) object {
	if selector == "" {
		return nil
	}
	var found object
	for _, d := range discoveries {
		if d.Scope != "" && !d.HostPath {
			continue
		}
		for _, c := range d.Components {
			if c["type"] != "machine-learning-model" {
				continue
			}
			props, _ := c["properties"].([]property)
			match := slices.ContainsFunc(props, func(p property) bool {
				switch p.Name {
				case "koda:domain:path":
					return d.Scope == "" && (p.Value == selector || strings.HasPrefix(p.Value, selector+"/"))
				case "koda:domain:cache-repository":
					return p.Value == selector
				}
				return false
			})
			if match {
				if found != nil || d.Scope != "" {
					return nil
				}
				found = c
			}
		}
	}
	return found
}
