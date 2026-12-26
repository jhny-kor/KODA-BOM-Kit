package resultsign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"koda.local/security-sbom-linux/internal/evidencefile"
	"koda.local/security-sbom-linux/internal/localfs"
)

const maxKeyBytes = 64 << 10

// resolveEntry permits a user-selected directory spelling such as /var on
// macOS, but the selected final entry itself must not be a symbolic link.
func resolveEntry(name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	if abs == filepath.Dir(abs) {
		return "", fmt.Errorf("expected a path below the filesystem root")
	}
	parent, err := localfs.ResolveLocal(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	entry := filepath.Join(parent, filepath.Base(abs))
	resolved, err := localfs.ResolveLocal(entry)
	if err != nil {
		return "", err
	}
	if resolved != entry {
		return "", fmt.Errorf("symbolic link is not an allowed input")
	}
	return entry, nil
}

func openBundle(name string) (*os.Root, string, error) {
	safe, err := resolveEntry(name)
	if err != nil {
		return nil, "", err
	}
	root, err := localfs.OpenCanonicalDirectory(safe)
	return root, safe, err
}

func loadKey(root *os.Root, directory, name, blockType string) ([]byte, os.FileInfo, error) {
	key, err := resolveEntry(name)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot resolve external key path: %w", err)
	}
	if localfs.Within(directory, key) {
		return nil, nil, fmt.Errorf("key must be outside the result directory")
	}
	bundle, err := root.Stat(".")
	if err != nil {
		return nil, nil, err
	}
	// Compare directory identities as well as paths for case-folded filesystems
	// and aliases such as a bind mount of the result directory.
	for p := filepath.Dir(key); ; p = filepath.Dir(p) {
		st, err := os.Stat(p)
		if err != nil {
			return nil, nil, fmt.Errorf("cannot check parent of key file")
		}
		if os.SameFile(bundle, st) {
			return nil, nil, fmt.Errorf("key must be outside the result directory")
		}
		if p == filepath.Dir(p) {
			break
		}
	}
	parent, err := localfs.OpenCanonicalDirectory(filepath.Dir(key))
	if err != nil {
		return nil, nil, fmt.Errorf("cannot open key directory")
	}
	defer parent.Close()
	f, err := evidencefile.OpenRoot(parent, filepath.Base(key))
	if err != nil {
		return nil, nil, fmt.Errorf("cannot open external key file")
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxKeyBytes {
		return nil, nil, fmt.Errorf("key must be a bounded regular PEM file")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxKeyBytes+1))
	defer clear(raw)
	if err != nil || int64(len(raw)) != st.Size() {
		return nil, nil, fmt.Errorf("cannot read external key file")
	}
	after, err := f.Stat()
	if err != nil || !sameEntry(st, after) {
		return nil, nil, fmt.Errorf("key file changed while reading")
	}
	raw = bytes.TrimSpace(raw)
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != blockType || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(raw, []byte("-----BEGIN "+blockType+"-----")) {
		if block != nil {
			clear(block.Bytes)
		}
		return nil, nil, fmt.Errorf("expected one PEM %s block", blockType)
	}
	return block.Bytes, st, nil
}

func privateKey(root *os.Root, dir, name string) (ed25519.PrivateKey, os.FileInfo, error) {
	raw, info, err := loadKey(root, dir, name, "PRIVATE KEY")
	if err != nil {
		return nil, nil, err
	}
	defer clear(raw)
	parsed, err := x509.ParsePKCS8PrivateKey(raw)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok || len(key) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("private key must be Ed25519 PKCS#8")
	}
	return key, info, nil
}

func publicKey(root *os.Root, dir, name string) (ed25519.PublicKey, os.FileInfo, error) {
	raw, info, err := loadKey(root, dir, name, "PUBLIC KEY")
	if err != nil {
		return nil, nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(raw)
	key, ok := parsed.(ed25519.PublicKey)
	if err != nil || !ok || len(key) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("public key must be Ed25519 SubjectPublicKeyInfo")
	}
	return key, info, nil
}

func keyDigest(key ed25519.PublicKey) string {
	encoded, _ := x509.MarshalPKIXPublicKey(key)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// LoadExternalKeyPair reads a matching pair outside the directory that will
// receive signed data. Both keys are supplied by the operator.
func LoadExternalKeyPair(directory, privatePath, publicPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	root, dir, err := openBundle(directory)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	priv, _, err := privateKey(root, dir, privatePath)
	if err != nil {
		return nil, nil, err
	}
	pub, _, err := publicKey(root, dir, publicPath)
	if err != nil {
		clear(priv)
		return nil, nil, err
	}
	if !pub.Equal(priv.Public()) {
		clear(priv)
		return nil, nil, fmt.Errorf("hash cache public and private keys do not match")
	}
	return priv, pub, nil
}
