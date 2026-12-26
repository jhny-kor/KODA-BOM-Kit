package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"koda.local/security-sbom-linux/internal/model"
)

const (
	maxCryptoBindings     = 4096
	maxMappedCryptoAssets = 2048
)

type declarationKey struct{ consumer, path string }
type certificateDeclaration struct {
	index        int
	certificates []string
}

// LinkServiceCrypto joins explicit configuration paths to existing certificate
// declarations and corroborated executable mappings to CBOM library evidence.
func LinkServiceCrypto(ctx *model.Context, assets []model.Asset) ([]model.Asset, []model.Issue) {
	certificateIDs := map[string]int{}
	for i, a := range assets {
		if cryptoAssetType(a) == "certificate" {
			certificateIDs[a.ID] = i
		}
	}
	declarations := map[declarationKey][]certificateDeclaration{}
	for i, a := range assets {
		p := a.Properties
		if p["observationState"] != "declared" || p["consumer"] == "" ||
			p["configurationPath"] == "" || p["configurationPath"] != a.Source ||
			!strings.Contains(strings.ToLower(p["directive"]), "certificate") || cryptoAssetType(a) != "protocol" {
			continue
		}
		key := declarationKey{p["consumer"], p["configurationPath"]}
		d := certificateDeclaration{index: i}
		for _, ref := range a.DependsOn {
			if _, known := certificateIDs[ref]; known {
				d.certificates = append(d.certificates, ref)
			}
		}
		slices.Sort(d.certificates)
		d.certificates = slices.Compact(d.certificates)
		declarations[key] = append(declarations[key], d)
	}

	reverse := map[int]map[string]bool{}
	links := 0
	bindingLimited := false
	link := func(config *model.TLSConfiguration, selector, evidence string) []model.CertificateReference {
		if config == nil {
			return nil
		}
		var refs []model.CertificateReference
		for _, d := range declarations[declarationKey{config.Consumer, config.Path}] {
			if links >= maxCryptoBindings {
				bindingLimited = true
				break
			}
			asset := assets[d.index]
			key := cryptoEvidenceRef("certificate", selector, asset.ID)
			refs = append(refs, model.CertificateReference{Key: key, Evidence: evidence,
				DeclarationRef: asset.ID, CertificateRefs: d.certificates})
			putCryptoKey(reverse, d.index, key)
			for _, cert := range d.certificates {
				putCryptoKey(reverse, certificateIDs[cert], key)
			}
			links++
		}
		return refs
	}
	for i := range ctx.EnabledServices {
		u := &ctx.EnabledServices[i]
		u.CertificateReferences = link(u.TLSConfig, u.Unit, "unit-launch-configuration-declared")
	}
	for i := range ctx.ProcessLinks {
		p := &ctx.ProcessLinks[i]
		if p.StartTicks == 0 || !p.FilesystemComparable || p.ExecutableDeleted {
			continue
		}
		selector := strconv.Itoa(p.PID) + "/" + strconv.FormatUint(p.StartTicks, 10)
		p.CertificateReferences = link(p.TLSConfig, selector, "process-launch-configuration-declared")
	}
	for i, keys := range reverse {
		value, _ := json.Marshal(slices.Sorted(maps.Keys(keys)))
		assets[i].Properties = maps.Clone(assets[i].Properties)
		if assets[i].Properties == nil {
			assets[i].Properties = map[string]string{}
		}
		assets[i].Properties["certificateReferenceKeys"] = string(value)
	}
	assets, libraryLimited := addMappedCryptoAssets(ctx.ProcessLinks, assets)
	if bindingLimited || libraryLimited {
		return assets, []model.Issue{{Collector: "service-crypto", Status: "incomplete", Code: "service_crypto_limit",
			Message: "service certificate reference or mapped crypto library output reached its limit"}}
	}
	return assets, nil
}

func cryptoAssetType(asset model.Asset) string {
	if asset.Kind != "cryptographic-asset" || asset.ID == "" {
		return ""
	}
	var p struct{ AssetType string }
	_ = json.Unmarshal(asset.Crypto, &p)
	return p.AssetType
}

func putCryptoKey(byAsset map[int]map[string]bool, index int, key string) {
	if byAsset[index] == nil {
		byAsset[index] = map[string]bool{}
	}
	byAsset[index][key] = true
}

func cryptoEvidenceRef(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "koda-crypto-" + hex.EncodeToString(sum[:12])
}

func addMappedCryptoAssets(processes []model.ProcessLink, assets []model.Asset) ([]model.Asset, bool) {
	seen := map[string]bool{}
	limited := false
	for i := range processes {
		p := &processes[i]
		if p.StartTicks == 0 || !p.FilesystemComparable {
			continue
		}
		for j := range p.MappedCryptoLibraries {
			library := &p.MappedCryptoLibraries[j]
			if library.DiskState != "observed" || library.Deleted {
				continue
			}
			key := cryptoEvidenceRef("mapped-library", library.Path, library.Device, strconv.FormatUint(library.Inode, 10))
			if !seen[key] {
				if len(seen) >= maxMappedCryptoAssets {
					limited = true
					continue
				}
				seen[key] = true
				assets = append(assets, model.Asset{ID: key, Kind: "library", Name: path.Base(library.Path), Source: library.Path,
					Properties: map[string]string{"cryptoLibraryObservation": "mapped-executable-segment", "cryptoLibraryFamily": library.Family,
						"identityEvidence": "executable-mapping-and-matching-disk-inode", "mappingDevice": library.Device,
						"mappingInode": strconv.FormatUint(library.Inode, 10), "cryptoLibraryFamilyEvidence": "known-library-filename"}})
			}
			library.AssetRef = key
		}
	}
	return assets, limited
}
