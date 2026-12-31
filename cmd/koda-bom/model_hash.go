package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"koda.local/security-sbom-linux/internal/filehash"
	"koda.local/security-sbom-linux/internal/localfs"
)

type modelHashFlags struct {
	weights                         bool
	cacheDir, privateKey, publicKey string
	protectedPaths                  []string
	cpuPercent, bufferMiB           int
	readMiBPerSec                   int64
	maxAge                          time.Duration
}

func (h *modelHashFlags) bind(flags *flag.FlagSet) {
	flags.BoolVar(&h.weights, "hash-model-weights", false, "hash discovered local model artifacts in full (automatic shared scans remain metadata-only)")
	flags.StringVar(&h.cacheDir, "hash-cache", "", "directory for authenticated completed model hash checkpoints (Linux)")
	flags.StringVar(&h.privateKey, "hash-cache-private-key", "", "external Ed25519 PKCS#8 PEM key for saving checkpoints")
	flags.StringVar(&h.publicKey, "hash-cache-public-key", "", "trusted external Ed25519 SPKI PEM key for resuming checkpoints")
	flags.DurationVar(&h.maxAge, "hash-cache-max-age", 24*time.Hour, "maximum age of a same-boot checkpoint")
	flags.IntVar(&h.cpuPercent, "hash-cpu-percent", 100, "active streaming duty cycle for the single hash worker (1–100)")
	flags.IntVar(&h.bufferMiB, "hash-buffer-mib", 1, "reusable model hash read buffer in MiB (1–64)")
	flags.Int64Var(&h.readMiBPerSec, "hash-read-mib-per-sec", 0, "model hash read rate in MiB/s, 0 disables pacing")
}

func (d *domainFlags) startHashing(discovery bool) (func(), error) {
	stop := func() {}
	if len(d.sharedModelDirs) > 0 && d.skipSharedModelDiscovery {
		return stop, fmt.Errorf("--shared-model-dir cannot be combined with --skip-shared-model-discovery")
	}
	if len(d.sharedModelDirs) > 0 && d.hash.weights {
		return stop, fmt.Errorf("--shared-model-dir supports metadata only; omit --hash-model-weights")
	}
	if !d.hashOptionsSet {
		return stop, nil
	}
	h := &d.hash
	if h.weights && !discovery {
		return stop, fmt.Errorf("--hash-model-weights requires model discovery")
	}
	if !h.weights && len(d.weights) == 0 {
		return stop, fmt.Errorf("model hash options require --hash-model-weights or --model-artifact")
	}
	if h.cpuPercent < 1 || h.cpuPercent > 100 || h.bufferMiB < 1 || h.bufferMiB > 64 ||
		h.readMiBPerSec < 0 || h.readMiBPerSec > 1<<30 || h.maxAge <= 0 {
		return stop, fmt.Errorf("invalid model hash limits")
	}
	var cache *filehash.Cache
	if h.cacheDir != "" {
		if h.privateKey == "" || h.publicKey == "" {
			return stop, fmt.Errorf("hash cache requires an external private and public key")
		}
		path, err := localfs.ResolveLocal(h.cacheDir)
		if err != nil {
			return stop, err
		}
		private, err := localfs.ResolveLocal(h.privateKey)
		if err != nil {
			return stop, err
		}
		public, err := localfs.ResolveLocal(h.publicKey)
		if err != nil {
			return stop, err
		}
		h.protectedPaths = []string{path, private, public}
		for _, artifact := range d.weights {
			resolved, err := localfs.ResolveLocal(artifact)
			if err != nil {
				return stop, err
			}
			if localfs.Within(path, resolved) || resolved == private || resolved == public {
				return stop, fmt.Errorf("model artifact must be outside the hash cache and must differ from its keys")
			}
		}
		cache, err = filehash.OpenCache(path, h.privateKey, h.publicKey, h.maxAge)
		if err != nil {
			return stop, err
		}
		stop = func() { _ = cache.Close() }
	} else if h.privateKey != "" || h.publicKey != "" {
		return stop, fmt.Errorf("hash cache keys require --hash-cache")
	}
	hasher, err := filehash.New(filehash.Options{
		BufferBytes: h.bufferMiB << 20, CPUPercent: h.cpuPercent, BytesPerSecond: h.readMiBPerSec << 20,
		Cache: cache, Progress: printModelHashProgress,
	})
	if err != nil {
		stop()
		return func() {}, err
	}
	d.hasher = hasher
	return stop, nil
}

func (d domainFlags) discoveryHasher() *filehash.Session {
	if d.hash.weights {
		return d.hasher
	}
	return nil
}

func (h modelHashFlags) excludeInputs(patterns []string, root string) ([]string, error) {
	for _, protected := range h.protectedPaths {
		if localfs.Within(protected, root) {
			return nil, fmt.Errorf("model scan target cannot be inside a hash cache input")
		}
		patterns = excludeScanPath(patterns, root, protected)
	}
	return patterns, nil
}

func (d *domainFlags) recordHashOptions(flags *flag.FlagSet) {
	flags.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "hash-model-weights", "hash-cache", "hash-cache-private-key", "hash-cache-public-key",
			"hash-cache-max-age", "hash-cpu-percent", "hash-buffer-mib", "hash-read-mib-per-sec":
			d.hashOptionsSet = true
		}
	})
}

func printModelHashProgress(p filehash.Progress) {
	switch p.Source {
	case filehash.SourceCache, filehash.SourceSession:
		fmt.Fprintf(os.Stderr, "model SHA-256 %q %s (%d bytes reused)\n", p.Label, p.Source, p.Total)
	case filehash.SourceRead:
		fmt.Fprintf(os.Stderr, "model SHA-256 %q completed (%d bytes read)\n", p.Label, p.Total)
	case "checkpoint-unavailable":
		fmt.Fprintf(os.Stderr, "model SHA-256 %q completed but its checkpoint could not be saved\n", p.Label)
	default:
		if p.ETA > 0 && p.Total > 0 {
			fmt.Fprintf(os.Stderr, "model SHA-256 %q %.1f%% (%d/%d bytes), ETA %s\n", p.Label,
				100*float64(p.Read)/float64(p.Total), p.Read, p.Total, p.ETA.Round(time.Second))
		} else {
			fmt.Fprintf(os.Stderr, "model SHA-256 %q %d/%d bytes\n", p.Label, p.Read, p.Total)
		}
	}
}
