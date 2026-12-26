package filehash

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"koda.local/security-sbom-linux/internal/evidencefile"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/resultsign"
)

const (
	cacheSchema        = "koda-model-hash-checkpoint-v1"
	cacheDomain        = "KODA model SHA-256 authenticated checkpoint v1\x00"
	maxCheckpointBytes = 4096
)

type Cache struct {
	root    *os.Root
	boot    string
	maxAge  time.Duration
	private ed25519.PrivateKey
	public  ed25519.PublicKey
}

type checkpoint struct {
	Schema      string    `json:"schema"`
	Boot        string    `json:"boot"`
	Identity    Identity  `json:"identity"`
	SHA256      string    `json:"sha256"`
	CompletedAt time.Time `json:"completedAt"`
}

type signedCheckpoint struct {
	Value     checkpoint `json:"value"`
	Signature []byte     `json:"signature"`
}

func OpenCache(directory, privatePath, publicPath string, maxAge time.Duration) (*Cache, error) {
	if directory == "" || privatePath == "" || publicPath == "" || maxAge <= 0 {
		return nil, fmt.Errorf("hash cache requires a directory, both external Ed25519 keys and a positive lifetime")
	}
	boot, err := bootScope()
	if err != nil {
		return nil, err
	}
	safe, err := localfs.ResolveLocal(directory)
	if err != nil {
		return nil, err
	}
	root, err := localfs.OpenOutputDirectory(safe)
	if err != nil {
		return nil, err
	}
	private, public, err := resultsign.LoadExternalKeyPair(safe, privatePath, publicPath)
	if err != nil {
		root.Close()
		return nil, err
	}
	return &Cache{root: root, boot: boot, maxAge: maxAge, private: private, public: public}, nil
}

func (c *Cache) Close() error {
	clear(c.private)
	return c.root.Close()
}

func (c *Cache) recordName(id Identity) string {
	key := c.boot + "/" + strconv.FormatUint(id.Device, 10) + "/" + strconv.FormatUint(id.Inode, 10)
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:]) + ".json"
}

func checkpointMessage(p checkpoint) []byte {
	data, _ := json.Marshal(p)
	return append([]byte(cacheDomain), data...)
}

func (c *Cache) lookup(id Identity, now time.Time) string {
	f, err := evidencefile.OpenRoot(c.root, c.recordName(id))
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxCheckpointBytes {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil || len(raw) > maxCheckpointBytes {
		return ""
	}
	var record signedCheckpoint
	if err := json.Unmarshal(raw, &record); err != nil {
		return ""
	}
	canonical, err := json.Marshal(record)
	p := record.Value
	if err != nil || !bytes.Equal(raw, canonical) || p.Schema != cacheSchema || p.Boot != c.boot || p.Identity != id ||
		p.CompletedAt.IsZero() || p.CompletedAt.After(now) || now.Sub(p.CompletedAt) > c.maxAge ||
		len(record.Signature) != ed25519.SignatureSize || len(p.SHA256) != sha256.Size*2 {
		return ""
	}
	if _, err := hex.DecodeString(p.SHA256); err != nil || !ed25519.Verify(c.public, checkpointMessage(p), record.Signature) {
		return ""
	}
	return p.SHA256
}

func (c *Cache) save(id Identity, digest string, now time.Time) error {
	p := checkpoint{Schema: cacheSchema, Boot: c.boot, Identity: id, SHA256: digest, CompletedAt: now.UTC()}
	raw, err := json.Marshal(signedCheckpoint{Value: p, Signature: ed25519.Sign(c.private, checkpointMessage(p))})
	if err != nil {
		return err
	}
	temp := ".checkpoint-" + rand.Text()
	f, err := c.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer c.root.Remove(temp)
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
	return c.root.Rename(temp, c.recordName(id))
}
