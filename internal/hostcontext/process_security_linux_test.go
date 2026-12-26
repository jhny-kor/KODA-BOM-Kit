//go:build linux

package hostcontext

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"koda.local/security-sbom-linux/internal/model"
)

func TestProcessCredentialsAllowlistPreservesRootAndPrivileges(t *testing.T) {
	got := parseProcessCredentials("Name:\tPRIVATE_HELPER\nUid:\t1000\t0\t0\t1000\nGid:\t1000\t1\t1\t1000\n" +
		"CapEff:\t0000000000000400\nCapBnd:\t0000000000000500\nNoNewPrivs:\t0\nSeccomp:\t2\n")
	if got == nil || got.UID == nil || got.UID.Real != 1000 || got.UID.Effective != 0 || got.GID.Effective != 1 ||
		got.EffectiveCaps != "0000000000000400" || got.BoundingCaps != "0000000000000500" ||
		got.NoNewPrivileges == nil || *got.NoNewPrivileges || got.SeccompMode == nil || *got.SeccompMode != 2 {
		t.Fatalf("unexpected proc status evidence: %+v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil || strings.Contains(string(raw), "PRIVATE_HELPER") {
		t.Fatalf("raw proc status leaked: %s, %v", raw, err)
	}
	if got := parseProcessCredentials("Uid: not-a-uid\nCapEff: xyz\n"); got != nil {
		t.Fatal("malformed fields produced credentials")
	}
}

func TestCgroupV2ExposedRootAndAncestorLimits(t *testing.T) {
	const mountInfo = "29 23 0:26 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw\n"
	for _, test := range []struct {
		name, membership      string
		files                 map[string]string
		quota, period, memory uint64
	}{
		{
			name: "Docker namespace root", membership: "0::/\n",
			files: map[string]string{"cpu.max": "150000 100000\n", "memory.max": "1073741824\n"},
			quota: 150000, period: 100000, memory: 1073741824,
		},
		{
			name: "visible root without limit files", membership: "0::/\n",
		},
		{
			name: "ancestor ceilings", membership: "0::/system.slice/web.service\n",
			files: map[string]string{
				"cpu.max": "max 100000\n", "memory.max": "max\n",
				"system.slice/cpu.max": "75000 50000\n", "system.slice/memory.max": "4294967296\n",
				"system.slice/web.service/cpu.max":    "200000 100000\n",
				"system.slice/web.service/memory.max": "8589934592\n",
			},
			quota: 75000, period: 50000, memory: 4294967296,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, value := range test.files {
				p := filepath.Join(dir, "sys", "fs", "cgroup", name)
				if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(value), 0600); err != nil {
					t.Fatal(err)
				}
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			reader := cgroupReader{root: root, mounts: parseCgroupMounts(mountInfo), cache: map[cgroupMembership]*model.ProcessLimits{},
				v2: map[string]model.ProcessLimits{}}
			got := reader.limits(parseCgroupMembership(test.membership))
			if test.files == nil {
				if got != nil {
					t.Fatalf("missing root controller files treated as known: %+v", got)
				}
				return
			}
			if got == nil || got.CPU == nil || got.Memory == nil || got.CPU.State != "limited" || got.Memory.State != "limited" ||
				got.CPU.QuotaUS != test.quota || got.CPU.PeriodUS != test.period ||
				got.Memory.Bytes == nil || *got.Memory.Bytes != test.memory {
				t.Fatalf("incorrect limits: %+v", got)
			}
		})
	}
}

func TestSystemdCgroupUsesOuterSystemUnitAndRejectsUnsafePaths(t *testing.T) {
	for _, tc := range []struct{ membership, want string }{
		{"0::/system.slice/nginx.service/custom/another.service\n", "nginx.service"},
		{"1:name=systemd:/system.slice/system-getty.slice/getty@tty1.service\n", "getty@tty1.service"},
		{"0::/user.slice/user-1000.slice/web.service\n", ""},
		{"5:cpu:/system.slice/web.service\n", ""},
		{"0::/system.slice/../private.service\n", ""},
	} {
		if actual := parseCgroupMembership(tc.membership).serviceUnit(); actual != tc.want {
			t.Errorf("%q produced %q, want %q", tc.membership, actual, tc.want)
		}
	}
}

func TestCryptoMappingsRequireExecutableSegmentAndKeepDiskState(t *testing.T) {
	maps := "1-2 r--p 0 08:01 42 /usr/lib/libssl.so.3\n2-3 r-xp 0 08:01 42 /usr/lib/libssl.so.3\n" +
		"3-4 r--p 0 08:01 43 /tmp/libcrypto.so.3\n4-5 r-xp 0 08:01 44 /usr/lib/libgnutls.so.30 (deleted)\n" +
		"5-6 r-xp 0 08:01 45 /tmp/libssl.so.unrelated\n6-7 r-xp 0 08:01 46 /proc/libcrypto.so.3\n"
	files := parseRuntimeFiles(maps, []string{"proc"})
	got := mappedCryptoLibraries(files)
	if len(got) != 2 || got[0].Family != "gnutls" || !got[0].Deleted || got[1].Family != "openssl-compatible" ||
		got[1].Inode != 42 || got[1].AssetRef != "" {
		t.Fatalf("mapping evidence %+v", got)
	}
}
