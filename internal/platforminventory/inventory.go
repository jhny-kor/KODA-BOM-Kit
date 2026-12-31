package platforminventory

import (
	"encoding/json"
	"errors"
	"strconv"

	"koda.local/security-sbom-linux/internal/model"
)

// Profiler output is projected through explicit fields. Never retain raw records,
// volume names, serial numbers, UUIDs, device instance paths or user names.
func macDevices(doc map[string][]map[string]json.RawMessage) ([]model.Asset, error) {
	var out []model.Asset
	for _, category := range []string{"SPMemoryDataType", "SPDisplaysDataType", "SPNVMeDataType", "SPSerialATADataType", "SPUSBDataType", "SPPCIDataType", "SPExtensionsDataType"} {
		var walk func([]map[string]json.RawMessage, string, int) error
		walk = func(rows []map[string]json.RawMessage, parent string, depth int) error {
			if depth > 8 {
				return errors.New("hardware inventory exceeds nesting limit")
			}
			for i, row := range rows {
				if len(out) >= 4096 {
					return errors.New("hardware inventory exceeds 4096 entries")
				}
				identity := parent + "/" + strconv.Itoa(i)
				name := value(row, "_name")
				if name == "" && category == "SPMemoryDataType" && value(row, "SPMemoryDataType") != "" {
					name = "System memory"
				}
				if name != "" {
					kind := "device"
					if category == "SPExtensionsDataType" {
						kind = "device-driver"
					}
					a := asset(kind, name, value(row, "version"), "system-profiler", identity)
					a.Properties["category"] = category
					a.Revision = value(row, "revision")
					for _, key := range []string{"SPMemoryDataType", "dimm_size", "dimm_type", "dimm_speed", "dimm_manufacturer", "sppci_model", "sppci_vendor", "spdisplays_vram", "spdisplays_vendor", "device_model", "model", "vendor_id", "product_id", "manufacturer", "size", "link_speed", "link_width", "loaded", "signed_by"} {
						if v := value(row, key); v != "" {
							a.Properties[key] = v
						}
					}
					out = append(out, a)
					for _, key := range []string{"device_revision", "firmware_version", "spnvme_revision"} {
						if v := value(row, key); v != "" {
							fw := asset("firmware", name+" firmware", v, "system-profiler", identity+"/"+key)
							fw.ParentID = a.ID
							out = append(out, fw)
						}
					}
				}
				var children []map[string]json.RawMessage
				if raw, ok := row["_items"]; ok {
					if json.Unmarshal(raw, &children) != nil {
						return errors.New("invalid hardware children")
					}
					if err := walk(children, identity, depth+1); err != nil {
						return err
					}
				}
			}
			return nil
		}
		if err := walk(doc[category], category, 0); err != nil {
			return nil, err
		}
	}
	return out, nil
}
