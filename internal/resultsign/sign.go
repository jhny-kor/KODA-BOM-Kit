// Package resultsign signs complete result directories with an externally
// managed Ed25519 key. The directory signature covers path names, entry types
// and file bytes, including all existing checksum manifests.
package resultsign

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"koda.local/security-sbom-linux/internal/evidencefile"
)

const (
	SignatureFilename = "signature.json"
	schema            = "koda-bom-directory-signature-v1"
	signingDomain     = "KODA BOM result directory signature v1\x00"
	maxSignatureBytes = 16 << 10
)

type CollectorEvidence struct {
	Version          string `json:"version"`
	ExecutableSHA256 string `json:"executableSha256"`
}

type Payload struct {
	Schema          string            `json:"schema"`
	Algorithm       string            `json:"algorithm"`
	PublicKeySHA256 string            `json:"publicKeySha256"`
	Signer          CollectorEvidence `json:"signer"`
	Tree            treeEvidence      `json:"tree"`
}

type envelope struct {
	Payload   Payload `json:"payload"`
	Signature []byte  `json:"signature"`
}

func (c CollectorEvidence) valid() bool {
	return strings.TrimSpace(c.Version) != "" && len(c.Version) <= 256 && validDigest(c.ExecutableSHA256)
}

// CurrentCollector hashes the executing file. Linux exposes the original
// executable through procfs even if its installed pathname has been replaced.
func CurrentCollector(ctx context.Context, version string) (CollectorEvidence, error) {
	name := "/proc/self/exe"
	if runtime.GOOS != "linux" {
		var err error
		name, err = os.Executable()
		if err != nil {
			return CollectorEvidence{}, err
		}
	}
	f, err := os.Open(name)
	if err != nil {
		return CollectorEvidence{}, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() {
		return CollectorEvidence{}, fmt.Errorf("collector executable is not a regular file")
	}
	digest, err := hashFile(ctx, f, before.Size(), make([]byte, readBufferBytes+pemOverlapBytes), nil, false)
	if err != nil {
		return CollectorEvidence{}, err
	}
	after, err := f.Stat()
	if err != nil || !sameEntry(before, after) {
		return CollectorEvidence{}, fmt.Errorf("collector executable changed while hashing")
	}
	return CollectorEvidence{Version: version, ExecutableSHA256: digest}, nil
}

func signedMessage(p Payload) ([]byte, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return append([]byte(signingDomain), raw...), nil
}

func encodeEnvelope(e envelope) ([]byte, error) {
	raw, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func Sign(ctx context.Context, input, keyPath string, signer CollectorEvidence) error {
	if !signer.valid() {
		return fmt.Errorf("collector version and executable SHA-256 are required")
	}
	root, dir, err := openBundle(input)
	if err != nil {
		return err
	}
	defer root.Close()
	if _, err := root.Lstat(SignatureFilename); !os.IsNotExist(err) {
		return fmt.Errorf("cannot create %s: already exists or is unavailable", SignatureFilename)
	}
	key, info, err := privateKey(root, dir, keyPath)
	if err != nil {
		return err
	}
	defer clear(key)
	tree, err := scanTree(ctx, root, dir, info, false)
	if err != nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	p := Payload{Schema: schema, Algorithm: "Ed25519", PublicKeySHA256: keyDigest(pub), Signer: signer, Tree: tree}
	msg, err := signedMessage(p)
	if err != nil {
		return err
	}
	raw, err := encodeEnvelope(envelope{Payload: p, Signature: ed25519.Sign(key, msg)})
	if err != nil {
		return err
	}
	return publishSignature(ctx, root, raw)
}

func publishSignature(ctx context.Context, root *os.Root, raw []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stage := ".signature-" + rand.Text()
	f, err := root.OpenFile(stage, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(stage)
	_, writeErr := f.Write(raw)
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// An exclusive link publishes the complete file without replacing an
	// existing signature, including one from a concurrent signing attempt.
	return root.Link(stage, SignatureFilename)
}

func readSignature(root *os.Root) ([]byte, error) {
	f, err := evidencefile.OpenRoot(root, SignatureFilename)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %w", SignatureFilename, err)
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !before.Mode().IsRegular() || before.Size() > maxSignatureBytes {
		return nil, fmt.Errorf("invalid signature file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSignatureBytes+1))
	if err != nil || int64(len(raw)) != before.Size() {
		return nil, fmt.Errorf("cannot read signature file")
	}
	after, err := root.Lstat(SignatureFilename)
	if err != nil || !sameEntry(before, after) {
		return nil, fmt.Errorf("signature file changed during reading")
	}
	return raw, nil
}

func Verify(ctx context.Context, input, keyPath string) (Payload, error) {
	root, dir, err := openBundle(input)
	if err != nil {
		return Payload{}, err
	}
	defer root.Close()
	key, info, err := publicKey(root, dir, keyPath)
	if err != nil {
		return Payload{}, err
	}
	raw, err := readSignature(root)
	if err != nil {
		return Payload{}, err
	}
	var e envelope
	if err := json.Unmarshal(raw, &e); err != nil {
		return Payload{}, fmt.Errorf("invalid signature JSON")
	}
	p := e.Payload
	canonical, err := encodeEnvelope(e)
	if err != nil || !bytes.Equal(raw, canonical) || p.Schema != schema || p.Algorithm != "Ed25519" ||
		!p.Signer.valid() || !validDigest(p.Tree.SHA256) || !validDigest(p.Tree.RootManifestSHA256) ||
		p.Tree.Files < 1 || p.Tree.Directories < 0 || p.Tree.Files > maxEntries ||
		p.Tree.Directories > maxEntries-p.Tree.Files || len(e.Signature) != ed25519.SignatureSize {
		return Payload{}, fmt.Errorf("unsupported or invalid signature envelope")
	}
	msg, err := signedMessage(p)
	if err != nil || p.PublicKeySHA256 != keyDigest(key) || !ed25519.Verify(key, msg, e.Signature) {
		return Payload{}, fmt.Errorf("signature does not verify with the supplied public key")
	}
	tree, err := scanTree(ctx, root, dir, info, true)
	if err != nil {
		return Payload{}, err
	}
	if tree != p.Tree {
		return Payload{}, fmt.Errorf("signed result tree differs: file or directory changed, added or missing")
	}
	after, err := readSignature(root)
	if err != nil || !bytes.Equal(raw, after) {
		return Payload{}, fmt.Errorf("signature changed during verification")
	}
	return p, ctx.Err()
}
