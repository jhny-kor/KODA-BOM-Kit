package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

// Native discovery only visits dedicated model stores, never the user profile.
func nativeModelRoots(home string, getenv func(string) string) []string {
	roots := []string{}
	stores := map[string]bool{}
	addAliases := func(store string) {
		if !filepath.IsAbs(store) || stores[store] || localfs.Within(store, home) || filepath.Dir(store) == store {
			return
		}
		stores[store] = true
		roots = append(roots, lmStudioModelAliases(store)...)
	}
	add := func(p string) {
		if p != "" && filepath.IsAbs(p) {
			roots = append(roots, filepath.Clean(p))
		}
	}
	if home != "" {
		home, _ = localfs.ResolveLocal(home)
	}
	if home != "" {
		for _, p := range []string{".lmstudio/models", ".cache/lm-studio/models", ".ollama/models", ".cache/huggingface/hub", "models", "Models"} {
			add(filepath.Join(home, filepath.FromSlash(p)))
		}
		for _, p := range []string{".lmstudio/settings.json", ".cache/lm-studio/settings.json"} {
			// Settings may contain credentials; decode only the model-store field and never emit raw content.
			root, err := os.OpenRoot(home)
			if err != nil {
				continue
			}
			f, _, err := localfs.OpenRegularEvidence(root, filepath.FromSlash(p))
			if err == nil {
				var settings struct {
					DownloadsFolder string `json:"downloadsFolder"`
				}
				if json.NewDecoder(io.LimitReader(f, 1<<20)).Decode(&settings) == nil {
					add(settings.DownloadsFolder)
					addAliases(settings.DownloadsFolder)
				}
				f.Close()
			}
			root.Close()
		}
	}
	for _, key := range []string{"OLLAMA_MODELS", "HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE", "TRANSFORMERS_CACHE", "LM_STUDIO_MODELS", "LMSTUDIO_MODELS"} {
		add(getenv(key))
		if key == "LM_STUDIO_MODELS" || key == "LMSTUDIO_MODELS" {
			addAliases(getenv(key))
		}
	}
	if p := getenv("HF_HOME"); p != "" {
		add(filepath.Join(p, "hub"))
	}
	if p := getenv("XDG_CACHE_HOME"); p != "" {
		add(filepath.Join(p, "huggingface", "hub"))
	}
	// LM Studio permits publisher/model directory aliases to local external disks.
	for _, store := range append([]string(nil), roots...) {
		if strings.HasSuffix(filepath.ToSlash(store), "/.lmstudio/models") || strings.HasSuffix(filepath.ToSlash(store), "/.cache/lm-studio/models") {
			addAliases(store)
		}
	}
	return roots
}

func (options assetInventoryOptions) discoverNativeModelDirectories(ctx context.Context, out string) ([]domainbom.ModelDiscovery, error) {
	if len(options.domain.modelDirs) > 0 {
		return options.domain.discoverModelDirectories(ctx, out)
	}
	if !options.nativeDiscovery || options.skipModelDiscovery || options.format == "spdx" {
		return nil, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return []domainbom.ModelDiscovery{{Issues: []model.Issue{nativeModelIssue("", "model_home_unavailable")}}}, nil
	}
	return options.discoverNativeModelRoots(ctx, out, home, nativeModelRoots(home, os.Getenv))
}

func nativeModelIssue(scope, code string) model.Issue {
	return model.Issue{Collector: "ai-models", Target: scope, Status: "incomplete", Code: code, Message: "a dedicated local model store could not be inspected completely"}
}

func (options assetInventoryOptions) discoverNativeModelRoots(ctx context.Context, out, home string, roots []string) ([]domainbom.ModelDiscovery, error) {
	var found []domainbom.ModelDiscovery
	var seen []string
	var seenInfo []os.FileInfo
	roots = append([]string(nil), roots...)
	sort.SliceStable(roots, func(i, j int) bool { return len(roots[i]) < len(roots[j]) })
	canonicalHome, _ := localfs.ResolveLocal(home)
	for _, candidate := range roots {
		if err := ctx.Err(); err != nil {
			return found, err
		}
		scope := fmt.Sprintf("model-store-%d", len(found)+1)
		root, err := localfs.ResolveLocal(candidate)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			found = append(found, domainbom.ModelDiscovery{Issues: []model.Issue{nativeModelIssue(scope, "model_root_unavailable")}})
			continue
		}
		st, err := os.Lstat(candidate)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			found = append(found, domainbom.ModelDiscovery{Issues: []model.Issue{nativeModelIssue(scope, "model_root_unavailable")}})
			continue
		}
		// A store symlink is not permission to inspect a different tree.
		if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
			found = append(found, domainbom.ModelDiscovery{Issues: []model.Issue{nativeModelIssue(scope, "model_root_unsafe")}})
			continue
		}
		if root == filepath.VolumeName(root)+string(filepath.Separator) || (canonicalHome != "" && localfs.Within(root, canonicalHome)) {
			found = append(found, domainbom.ModelDiscovery{Issues: []model.Issue{nativeModelIssue(scope, "model_root_unsafe")}})
			continue
		}
		expected := filepath.Clean(candidate)
		if runtime.GOOS == "darwin" && (strings.HasPrefix(expected, "/var/") || strings.HasPrefix(expected, "/tmp/")) {
			expected = "/private" + expected
		}
		if expected != root && !(runtime.GOOS == "windows" && strings.EqualFold(expected, root)) {
			found = append(found, domainbom.ModelDiscovery{Issues: []model.Issue{nativeModelIssue(scope, "model_root_unsafe")}})
			continue
		}
		duplicate := false
		for i, previous := range seen {
			if os.SameFile(st, seenInfo[i]) || root == previous || (runtime.GOOS == "windows" && strings.EqualFold(root, previous)) || localfs.Within(previous, root) {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		seen = append(seen, root)
		seenInfo = append(seenInfo, st)
		exclusions, err := options.domain.hash.excludeInputs(nil, root)
		if err != nil {
			return found, err
		}
		if localfs.Within(out, root) {
			found = append(found, domainbom.ModelDiscovery{Issues: []model.Issue{nativeModelIssue(scope, "model_output_overlap")}})
			continue
		}
		if localfs.Within(root, out) {
			exclusions = append(exclusions, "/"+localfs.LiteralPathPattern(filepath.ToSlash(strings.TrimPrefix(out, root+string(filepath.Separator)))))
		}
		plan, err := localfs.BuildWithOptions(ctx, root, exclusions, localfs.Options{MaxFiles: 50000})
		if err != nil {
			if ctx.Err() != nil {
				return found, ctx.Err()
			}
			found = append(found, domainbom.ModelDiscovery{Issues: []model.Issue{nativeModelIssue(scope, "model_root_unavailable")}})
			continue
		}
		observed, err := domainbom.DiscoverModelsWithHashes(ctx, plan, scope, options.domain.discoveryHasher())
		if err != nil {
			if ctx.Err() != nil {
				return found, ctx.Err()
			}
			observed.Issues = append(observed.Issues, nativeModelIssue(scope, "model_root_unavailable"))
		}
		if len(plan.Issues) > 0 {
			observed.Issues = append(observed.Issues, nativeModelIssue(scope, "model_store_partial"))
		}
		found = append(found, observed)
	}
	return found, nil
}

// Admit only LM Studio's publisher/model aliases as new independent roots.
// Ordinary traversal remains confined to each admitted root.
func lmStudioModelAliases(store string) []string {
	if !filepath.IsAbs(store) {
		return nil
	}
	canonical, err := localfs.ResolveLocal(store)
	if err != nil {
		return nil
	}
	st, err := os.Lstat(store)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	root, err := os.OpenRoot(canonical)
	if err != nil {
		return nil
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return nil
	}
	publishers, err := dir.ReadDir(256)
	dir.Close()
	if err != nil && err != io.EOF {
		return nil
	}
	var aliases []string
	for _, publisher := range publishers {
		if len(aliases) >= 64 {
			break
		}
		if !publisher.IsDir() || publisher.Type()&os.ModeSymlink != 0 {
			continue
		}
		folder, err := root.Open(publisher.Name())
		if err != nil {
			continue
		}
		models, err := folder.ReadDir(256)
		folder.Close()
		if err != nil && err != io.EOF {
			continue
		}
		for _, entry := range models {
			if len(aliases) >= 64 {
				break
			}
			if entry.Type()&os.ModeSymlink == 0 {
				continue
			}
			target, err := localfs.ResolveLocal(filepath.Join(canonical, publisher.Name(), entry.Name()))
			if err != nil || localfs.Within(target, canonical) {
				continue
			}
			targetRoot, err := os.OpenRoot(target)
			if err != nil {
				continue
			}
			evidence := false
			for _, name := range []string{"config.json", "model.safetensors.index.json"} {
				f, _, err := localfs.OpenRegularEvidence(targetRoot, name)
				if err == nil {
					evidence = true
					f.Close()
					break
				}
			}
			if !evidence {
				folder, err := targetRoot.Open(".")
				if err == nil {
					entries, _ := folder.ReadDir(256)
					folder.Close()
					for _, file := range entries {
						lower := strings.ToLower(file.Name())
						if !file.Type().IsRegular() || !(strings.HasSuffix(lower, ".gguf") || strings.HasSuffix(lower, ".safetensors")) {
							continue
						}
						f, _, err := localfs.OpenRegularEvidence(targetRoot, file.Name())
						if err == nil {
							evidence = true
							f.Close()
							break
						}
					}
				}
			}
			targetRoot.Close()
			if evidence {
				aliases = append(aliases, target)
			}
		}
	}
	return aliases
}
