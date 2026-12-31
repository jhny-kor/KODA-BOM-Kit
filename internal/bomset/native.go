package bomset

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"koda.local/security-sbom-linux/internal/evidencefile"
	"koda.local/security-sbom-linux/internal/platforminventory"
)

const nativeEvidenceFilename = "platform-inventory.json"
const nativePlatformProperty = "koda:platform:inventory"

func nativeProfileCoverage(kind string, members int) (string, string) {
	if members == 0 {
		return "no-evidence", "No observations for this profile in the admitted sources; coverage is unknown."
	}
	switch kind {
	case "sbom":
		return "observed", "Software recorded by native providers or supplied evidence."
	case "hbom":
		return "observed", "Hardware and firmware recorded by native providers or supplied evidence."
	default:
		return "observed", "Public cryptographic assets recorded within the observed stores or supplied evidence."
	}
}

func (s source) metadataProperty(name string) (string, error) {
	var metadata struct {
		Properties []struct{ Name, Value string }
	}
	if err := json.Unmarshal(s.Header["metadata"], &metadata); err != nil {
		return "", err
	}
	value := ""
	found := false
	for _, p := range metadata.Properties {
		if p.Name != name {
			continue
		}
		if found || p.Value == "" {
			return "", fmt.Errorf("invalid or duplicate BOM property %s", name)
		}
		value, found = p.Value, true
	}
	return value, nil
}

func readNativeEvidence(ctx context.Context, root *os.Root, expected, platform string) (string, error) {
	if platform == "" {
		_, err := root.Lstat(nativeEvidenceFilename)
		if expected != "" || !os.IsNotExist(err) {
			return "", fmt.Errorf("native runtime evidence requires a declared platform")
		}
		return "", nil
	}
	if platform != "darwin" && platform != "windows" {
		return "", fmt.Errorf("unsupported native inventory platform")
	}
	if expected == "" {
		return "", fmt.Errorf("native runtime evidence is missing its checksum")
	}
	f, err := evidencefile.OpenRoot(root, nativeEvidenceFilename)
	if err != nil {
		return "", err
	}
	defer f.Close()
	const limit = 16 << 20
	reader := &limitedRecordReader{ctx: ctx, r: io.LimitReader(f, limit+1), remaining: limit + 2}
	raw, err := io.ReadAll(reader)
	if err != nil {
		return "", err
	}
	if len(raw) > limit {
		return "", fmt.Errorf("native runtime evidence is oversized")
	}
	actual := sha256.Sum256(raw)
	if hex.EncodeToString(actual[:]) != expected {
		return "", fmt.Errorf("checksum mismatch for %s", nativeEvidenceFilename)
	}
	var evidence platforminventory.RuntimeEvidence
	if err := json.Unmarshal(raw, &evidence); err != nil {
		return "", err
	}
	canonical, err := json.Marshal(evidence)
	if err != nil {
		return "", err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return "", err
	}
	// Native writers use the same typed representation. A second spelling
	// of a field, extra data or ambiguous duplicate keys cannot be attributed.
	if evidence.Platform != platform || !bytes.Equal(compact.Bytes(), canonical) {
		return "", fmt.Errorf("native runtime evidence differs from declared platform or format")
	}
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:]), nil
}

func bindNativeOperations(operation source, platform, digest string) error {
	if operation.Kind != "operations" {
		if platform == "" {
			return nil
		}
		return fmt.Errorf("native operations BOM required")
	}
	observedPlatform, err := operation.metadataProperty("koda:obom:platform")
	if err != nil {
		return err
	}
	if platform == "" {
		if observedPlatform != "" {
			return fmt.Errorf("native operations BOM requires a declared inventory platform")
		}
		return nil
	}
	observedDigest, err := operation.metadataProperty("koda:obom:runtime-evidence-sha256")
	if err != nil {
		return err
	}
	sum, err := hex.DecodeString(observedDigest)
	if (platform != "darwin" && platform != "windows") || observedPlatform != platform ||
		err != nil || len(sum) != sha256.Size || hex.EncodeToString(sum) != observedDigest ||
		(digest != "" && observedDigest != digest) {
		return fmt.Errorf("native operations BOM does not match recorded runtime evidence")
	}
	return nil
}
