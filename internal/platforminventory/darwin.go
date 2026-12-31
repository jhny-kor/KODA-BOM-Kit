//go:build darwin

package platforminventory

import (
	"context"
	"encoding/json"
	"koda.local/security-sbom-linux/internal/model"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func Collect(ctx context.Context) ([]model.Asset, []model.Issue, error) {
	raw, err := command(ctx, "/usr/sbin/system_profiler", "SPHardwareDataType", "SPSoftwareDataType", "-json")
	if err != nil {
		return nil, nil, err
	}
	assets, err := parseMac(raw)
	if err != nil {
		return nil, nil, err
	}
	assets = macCPUDetails(ctx, assets)
	issues := []model.Issue{issue("platform_scope", "Inventory uses native metadata and shallow known installation directories; package receipts may be stale, embedded dependencies are limited to unpacked package.json manifests, and unavailable device firmware or arbitrary portable locations are not inferred")}
	for _, category := range []string{"SPApplicationsDataType", "SPMemoryDataType", "SPDisplaysDataType", "SPNVMeDataType", "SPSerialATADataType", "SPUSBDataType", "SPPCIDataType", "SPExtensionsDataType"} {
		raw, err := command(ctx, "/usr/sbin/system_profiler", category, "-json")
		if err != nil {
			issues = append(issues, issue("native_category_unavailable", category+" could not be collected"))
			continue
		}
		// Empty categories are normal on hosts without those devices.
		var doc map[string][]map[string]json.RawMessage
		if json.Unmarshal(raw, &doc) == nil && len(doc[category]) == 0 {
			continue
		}
		found, err := parseMac(raw)
		if err != nil {
			issues = append(issues, issue("native_category_incomplete", category+" metadata could not be parsed"))
			continue
		}
		assets = append(assets, found...)
	}
	appPaths := []string{"/Applications", "/System/Applications"}
	if home, err := os.UserHomeDir(); err == nil {
		appPaths = append(appPaths, filepath.Join(home, "Applications"))
	}
	for _, source := range []struct {
		mode  string
		paths []string
	}{
		{"receipts", []string{"/var/db/receipts"}},
		{"homebrew", []string{"/opt/homebrew/Cellar", "/usr/local/Cellar"}},
		{"applications", appPaths},
	} {
		found, partial := collectInstallMetadata(ctx, source.paths, source.mode)
		assets = append(assets, found...)
		if partial {
			issues = append(issues, issue("native_metadata_incomplete", source.mode+" metadata was unavailable or exceeded bounded collection limits"))
		}
	}
	return assets, issues, nil
}

func macCPUDetails(ctx context.Context, assets []model.Asset) []model.Asset {
	cpuID := asset("device", "", "", "system-profiler", "cpu").ID
	for _, metric := range []struct{ key, property string }{{"hw.physicalcpu", "physicalCores"}, {"hw.logicalcpu", "logicalCores"}, {"hw.cpufrequency", "frequencyHz"}} {
		if value, err := command(ctx, "/usr/sbin/sysctl", "-n", metric.key); err == nil {
			if n, err := strconv.ParseUint(strings.TrimSpace(string(value)), 10, 64); err == nil && n > 0 {
				for i := range assets {
					if assets[i].ID == cpuID {
						assets[i].Properties[metric.property] = strconv.FormatUint(n, 10)
					}
				}
			}
		}
	}
	return assets
}
