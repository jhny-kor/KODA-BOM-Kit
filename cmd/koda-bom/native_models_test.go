package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeModelFixture(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config.json"), []byte(`{"model_type":"qwen3","architectures":["Qwen3ForCausalLM"]}`), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestNativeModelRootsSettingsAndEnvironment(t *testing.T) {
	home := t.TempDir()
	store := filepath.Join(t.TempDir(), "configured")
	if err := os.MkdirAll(filepath.Join(home, ".lmstudio"), 0700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"downloadsFolder": store, "hfDownloadToken": "PRIVATE-CANARY"})
	if err := os.WriteFile(filepath.Join(home, ".lmstudio", "settings.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"OLLAMA_MODELS": filepath.Join(home, "ollama-env"), "HF_HOME": filepath.Join(home, "hf-env")}
	home, _ = filepath.EvalSymlinks(home)
	roots := nativeModelRoots(home, func(k string) string { return env[k] })
	for _, want := range []string{store, filepath.Join(home, ".lmstudio", "models"), filepath.Join(home, ".cache", "lm-studio", "models"), env["OLLAMA_MODELS"], filepath.Join(env["HF_HOME"], "hub")} {
		found := false
		for _, got := range roots {
			canonicalGot, _ := filepath.EvalSymlinks(filepath.Dir(got))
			canonicalWant, _ := filepath.EvalSymlinks(filepath.Dir(want))
			if got == want || (canonicalGot != "" && canonicalGot == canonicalWant && filepath.Base(got) == filepath.Base(want)) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing dedicated root %s", want)
		}
	}
	for _, root := range roots {
		if root == home || strings.Contains(root, "PRIVATE-CANARY") {
			t.Fatal("unsafe root")
		}
	}
}

func TestNativeModelDiscoveryBoundariesDedupAndPrivacy(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".lmstudio", "models")
	nested := filepath.Join(root, "Qwen")
	nativeModelFixture(t, nested)
	secret := filepath.Join(t.TempDir(), "private")
	nativeModelFixture(t, secret)
	if err := os.Symlink(secret, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(home, "linked-models")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	options := assetInventoryOptions{}
	found, err := options.discoverNativeModelRoots(t.Context(), t.TempDir(), home, []string{nested, root, root, link, home, filepath.Join(home, "absent")})
	if err != nil {
		t.Fatal(err)
	}
	components, issues := 0, 0
	for _, d := range found {
		components += len(d.Components)
		issues += len(d.Issues)
		if d.Artifacts.FullHashPaths != 0 {
			t.Fatal("automatic hashing")
		}
	}
	if components != 1 || issues < 2 {
		t.Fatalf("components=%d issues=%d", components, issues)
	}
	raw, _ := json.Marshal(found)
	if strings.Contains(string(raw), home) || strings.Contains(string(raw), secret) {
		t.Fatalf("absolute path leaked: %s", raw)
	}
}

func TestNativeModelExplicitOverrideAndOptOut(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	nativeModelFixture(t, filepath.Join(home, ".lmstudio", "models", "Default"))
	explicit := filepath.Join(t.TempDir(), "Explicit")
	nativeModelFixture(t, explicit)
	options := assetInventoryOptions{nativeDiscovery: true, skipModelDiscovery: true}
	found, err := options.discoverNativeModelDirectories(t.Context(), t.TempDir())
	if err != nil || len(found) != 0 {
		t.Fatalf("optout: %v %v", found, err)
	}
	options.domain.modelDirs = stringsFlag{explicit}
	found, err = options.discoverNativeModelDirectories(t.Context(), t.TempDir())
	if err != nil || len(found) != 1 || len(found[0].Components) != 1 || found[0].Components[0]["name"] != "Explicit" {
		t.Fatalf("explicit: %v %v", found, err)
	}
}

func TestNativeModelUnavailableStoreDoesNotStopOtherStores(t *testing.T) {
	home := t.TempDir()
	good := filepath.Join(home, "good")
	nativeModelFixture(t, good)
	bad := filepath.Join(home, "bad")
	if err := os.WriteFile(bad, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	found, err := (assetInventoryOptions{}).discoverNativeModelRoots(t.Context(), t.TempDir(), home, []string{bad, good})
	if err != nil {
		t.Fatal(err)
	}
	components, issues := 0, 0
	for _, d := range found {
		components += len(d.Components)
		issues += len(d.Issues)
	}
	if components != 1 || issues != 1 {
		t.Fatalf("components=%d issues=%d", components, issues)
	}
}

func TestLMStudioModelAliasesAreIndependentConfinedRoots(t *testing.T) {
	home := t.TempDir()
	store := filepath.Join(home, ".lmstudio", "models")
	publisher := filepath.Join(store, "publisher")
	if err := os.MkdirAll(publisher, 0700); err != nil {
		t.Fatal(err)
	}
	external := filepath.Join(t.TempDir(), "Qwen3.8-27B")
	nativeModelFixture(t, external)
	private := filepath.Join(t.TempDir(), "private")
	nativeModelFixture(t, private)
	if err := os.Symlink(private, filepath.Join(external, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(publisher, "Qwen3.8-27B")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(home, filepath.Join(publisher, "cycle")); err != nil {
		t.Fatal(err)
	}
	roots := nativeModelRoots(home, func(string) string { return "" })
	found, err := (assetInventoryOptions{}).discoverNativeModelRoots(t.Context(), t.TempDir(), home, roots)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, d := range found {
		count += len(d.Components)
	}
	if count != 1 {
		t.Fatalf("model count=%d", count)
	}
	raw, _ := json.Marshal(found)
	if strings.Contains(string(raw), external) || strings.Contains(string(raw), private) {
		t.Fatal("alias path leaked")
	}
}
