package platforminventory

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"howett.net/plist"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

const inventoryEntries = 4096
const inventoryMetadataBytes = 1 << 20

// Metadata discovery is shallow and confined to explicitly selected install roots.
// Symlinks are skipped; os.Root also prevents an in-tree link from escaping its root.
func inventoryDir(root *os.Root, path string) ([]os.DirEntry, bool) {
	f, err := root.Open(path)
	if err != nil {
		return nil, !os.IsNotExist(err)
	}
	defer f.Close()
	entries, err := f.ReadDir(inventoryEntries + 1)
	partial := err != nil && err != io.EOF
	if len(entries) > inventoryEntries {
		entries = entries[:inventoryEntries]
		partial = true
	}
	return entries, partial
}
func inventoryRead(root *os.Root, path string) ([]byte, error) {
	info, err := root.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > inventoryMetadataBytes {
		return nil, os.ErrInvalid
	}
	f, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, inventoryMetadataBytes+1))
	if len(raw) > inventoryMetadataBytes {
		return nil, os.ErrInvalid
	}
	return raw, err
}
func inventoryPlist(raw []byte) map[string]json.RawMessage {
	var doc map[string]interface{}
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	encoded, err := json.Marshal(doc)
	if err != nil {
		return nil
	}
	var row map[string]json.RawMessage
	if json.Unmarshal(encoded, &row) != nil {
		return nil
	}
	return row
}
func collectInstallMetadata(ctx context.Context, paths []string, mode string) ([]model.Asset, bool) {
	var out []model.Asset
	partial := false
	for _, path := range paths {
		if ctx.Err() != nil {
			return out, true
		}
		resolved, err := localfs.ResolveLocal(path)
		if err != nil {
			partial = true
			continue
		}
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			partial = true
			continue
		}
		root, err := os.OpenRoot(resolved)
		if err != nil {
			partial = true
			continue
		}
		entries, p := inventoryDir(root, ".")
		partial = partial || p
		for _, entry := range entries {
			if ctx.Err() != nil || len(out) >= inventoryEntries {
				partial = true
				break
			}
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := entry.Name()
			switch mode {
			case "receipts":
				if entry.IsDir() || !strings.HasSuffix(name, ".plist") {
					continue
				}
				raw, err := inventoryRead(root, name)
				if err != nil {
					partial = true
					continue
				}
				row := inventoryPlist(raw)
				id := value(row, "PackageIdentifier")
				if id == "" {
					partial = true
					continue
				}
				a := asset("application", id, value(row, "PackageVersion"), "macos-package-receipts", id)
				a.Properties["evidence"] = "installation-receipt"
				out = append(out, a)
			case "homebrew":
				if !entry.IsDir() {
					continue
				}
				versions, p := inventoryDir(root, name)
				partial = partial || p
				for _, v := range versions {
					if len(out) >= inventoryEntries {
						partial = true
						break
					}
					if !v.IsDir() || v.Type()&os.ModeSymlink != 0 {
						continue
					}
					// A receipt distinguishes an installed keg from an arbitrary directory.
					raw, err := inventoryRead(root, filepath.Join(name, v.Name(), "INSTALL_RECEIPT.json"))
					if err != nil {
						continue
					}
					var receipt map[string]json.RawMessage
					if json.Unmarshal(raw, &receipt) != nil {
						partial = true
						continue
					}
					a := asset("application", name, v.Name(), "homebrew-cellar", name+"/"+v.Name())
					a.Properties["evidence"] = "installed-keg-receipt"
					out = append(out, a)
				}
			case "applications":
				if !entry.IsDir() {
					continue
				}
				parent := ""
				if strings.HasSuffix(name, ".app") {
					raw, err := inventoryRead(root, filepath.Join(name, "Contents", "Info.plist"))
					if err == nil {
						row := inventoryPlist(raw)
						appName := value(row, "CFBundleName")
						if appName == "" {
							appName = strings.TrimSuffix(name, ".app")
						}
						version := value(row, "CFBundleShortVersionString")
						if version == "" {
							version = value(row, "CFBundleVersion")
						}
						a := asset("application", appName, version, "application-bundle", path+"/"+name)
						a.Properties["bundleIdentifier"] = value(row, "CFBundleIdentifier")
						parent = a.ID
						out = append(out, a)
					}
				}
				for _, relative := range []string{"package.json", "resources/app/package.json", "Contents/Resources/app/package.json"} {
					metadata := filepath.Join(name, filepath.FromSlash(relative))
					raw, err := inventoryRead(root, metadata)
					if err != nil {
						continue
					}
					a, ok := npmMetadata(raw, path+"/"+metadata, parent)
					if !ok {
						partial = true
						continue
					}
					out = append(out, a)
					modules := filepath.Join(filepath.Dir(metadata), "node_modules")
					packages, p := inventoryDir(root, modules)
					partial = partial || p
					for _, pkg := range packages {
						if len(out) >= inventoryEntries {
							partial = true
							break
						}
						if !pkg.IsDir() || pkg.Type()&os.ModeSymlink != 0 {
							continue
						}
						candidates := []string{filepath.Join(modules, pkg.Name(), "package.json")}
						if strings.HasPrefix(pkg.Name(), "@") {
							scoped, p := inventoryDir(root, filepath.Join(modules, pkg.Name()))
							partial = partial || p
							candidates = nil
							for _, child := range scoped {
								if child.IsDir() && child.Type()&os.ModeSymlink == 0 {
									candidates = append(candidates, filepath.Join(modules, pkg.Name(), child.Name(), "package.json"))
								}
							}
						}
						for _, candidate := range candidates {
							if len(out) >= inventoryEntries {
								partial = true
								break
							}
							raw, err := inventoryRead(root, candidate)
							if err != nil {
								partial = true
								continue
							}
							dep, ok := npmMetadata(raw, path+"/"+candidate, a.ID)
							if ok {
								dep.Kind = "library"
								out = append(out, dep)
							} else {
								partial = true
							}
						}
					}
				}
			}
		}
		root.Close()
	}
	return out, partial
}
func npmMetadata(raw []byte, identity, parent string) (model.Asset, bool) {
	var row map[string]json.RawMessage
	if json.Unmarshal(raw, &row) != nil {
		return model.Asset{}, false
	}
	name, version := value(row, "name"), value(row, "version")
	if name == "" || version == "" {
		return model.Asset{}, false
	}
	a := asset("application", name, version, "installed-package-json", identity)
	a.ParentID = parent
	a.Properties["evidence"] = "installed-manifest"
	return a, true
}
