package nvidia

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"koda.local/security-sbom-linux/internal/evidencefile"
)

const (
	Schema            = "koda-nvidia-observation-v1"
	modelSchema       = "koda-model-runtime-v1"
	beginSchema       = "koda-nvidia-capture-start-v1"
	maxCaptureWindow  = 45 * time.Second
	maxScanDelay      = 2 * time.Minute
	maxProcessEntries = 32768
)

var uuidToken = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var namespaceToken = regexp.MustCompile(`^pid:\[[0-9]+\]$`)
var busToken = regexp.MustCompile(`^(?:0000)?[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]$`)

type Identity struct {
	MachineIDSHA256    string `json:"machineIdSha256"`
	BootIDSHA256       string `json:"bootIdSha256"`
	PIDNamespaceSHA256 string `json:"pidNamespaceSha256"`
}

type CaptureStart struct {
	Schema string `json:"schema"`
	Identity
	StartedAt time.Time      `json:"startedAt"`
	Processes map[int]uint64 `json:"processStartTicks"`
}

func digest(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func validDigest(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 64 && err == nil && strings.ToLower(s) == s
}

func (i Identity) valid() bool {
	return validDigest(i.MachineIDSHA256) && validDigest(i.BootIDSHA256) && validDigest(i.PIDNamespaceSHA256)
}

func GPUUUID(raw string) string {
	u, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(raw)), "gpu-")
	if !ok || !uuidToken.MatchString(u) {
		return ""
	}
	return "GPU-" + u
}

func pciBus(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if !busToken.MatchString(s) {
		return ""
	}
	return s[len(s)-12:]
}

func readSmall(root *os.Root, name string) string {
	f, err := evidencefile.OpenRoot(root, name)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return ""
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func HostIdentity(root *os.Root) (Identity, error) {
	if runtime.GOOS != "linux" {
		return Identity{}, fmt.Errorf("NVIDIA host binding requires Linux procfs")
	}
	var machine string
	for _, p := range []string{"etc/machine-id", "var/lib/dbus/machine-id"} {
		// machine-id can legitimately be a link to the D-Bus machine-id.
		name := p
		if target, err := root.Readlink(p); err == nil {
			target = strings.TrimPrefix(target, "/")
			if target != "etc/machine-id" && target != "var/lib/dbus/machine-id" {
				continue
			}
			name = target
		}
		value := strings.ToLower(readSmall(root, name))
		if len(value) == 32 && strings.Trim(value, "0123456789abcdef") == "" && strings.Trim(value, "0") != "" {
			machine = value
			break
		}
	}
	boot := strings.ToLower(readSmall(root, "proc/sys/kernel/random/boot_id"))
	ns, err := root.Readlink("proc/self/ns/pid")
	if err != nil || machine == "" || !uuidToken.MatchString(boot) || !namespaceToken.MatchString(ns) ||
		!sameProcPIDView(readSmall(root, "proc/self/status"), os.Getpid()) {
		return Identity{}, fmt.Errorf("machine, boot or PID namespace identity unavailable")
	}
	return Identity{digest([]byte(machine)), digest([]byte(boot)), digest([]byte(ns))}, nil
}

func sameProcPIDView(status string, self int) bool {
	for line := range strings.SplitSeq(status, "\n") {
		if ids, ok := strings.CutPrefix(line, "NSpid:"); ok {
			fields := strings.Fields(ids)
			return len(fields) == 1 && fields[0] == strconv.Itoa(self)
		}
	}
	return false
}

func ProcessStartTicks(root *os.Root, pid int) uint64 {
	return parseStartTicks(readSmall(root, "proc/"+strconv.Itoa(pid)+"/stat"), pid)
}

func parseStartTicks(stat string, pid int) uint64 {
	if !strings.HasPrefix(stat, strconv.Itoa(pid)+" (") {
		return 0
	}
	end := strings.LastIndex(stat, ")")
	if end < 0 {
		return 0
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) <= 19 {
		return 0
	}
	start, _ := strconv.ParseUint(fields[19], 10, 64)
	return start
}

func Begin(ctx context.Context, root *os.Root) (CaptureStart, error) {
	identity, err := HostIdentity(root)
	if err != nil {
		return CaptureStart{}, err
	}
	out := CaptureStart{Schema: beginSchema, Identity: identity, Processes: map[int]uint64{}}
	proc, err := root.Open("proc")
	if err != nil {
		return CaptureStart{}, err
	}
	defer proc.Close()
	pids, err := proc.Readdirnames(maxProcessEntries + 1)
	if err != nil && err != io.EOF {
		return CaptureStart{}, err
	}
	if len(pids) > maxProcessEntries {
		return CaptureStart{}, fmt.Errorf("procfs entry limit reached before capture")
	}
	for _, name := range pids {
		if err := ctx.Err(); err != nil {
			return CaptureStart{}, err
		}
		if pid, err := strconv.Atoi(name); err == nil && pid > 0 {
			if ticks := ProcessStartTicks(root, pid); ticks != 0 {
				out.Processes[pid] = ticks
			}
		}
	}
	out.StartedAt = time.Now().UTC()
	return out, nil
}
