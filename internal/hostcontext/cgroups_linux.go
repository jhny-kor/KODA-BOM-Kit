//go:build linux

package hostcontext

import (
	"math/bits"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"koda.local/security-sbom-linux/internal/model"
)

const (
	cgroupMaxDepth      = 32
	cgroupMaxReadGroups = 8192
)

type cgroupMembership struct {
	unified, cpu, memory, systemd string
}

func processCgroup(root *os.Root, prefix string) cgroupMembership {
	data, err := readBounded(root, prefix+"/cgroup")
	if err != nil {
		return cgroupMembership{}
	}
	return parseCgroupMembership(string(data))
}

func parseCgroupMembership(data string) cgroupMembership {
	var out cgroupMembership
	for line := range strings.SplitSeq(data, "\n") {
		hierarchy, rest, ok := strings.Cut(line, ":")
		controllers, group, groupOK := strings.Cut(rest, ":")
		if !ok || !groupOK || !validCgroupPath(group) {
			continue
		}
		if hierarchy == "0" && controllers == "" {
			out.unified = group
			continue
		}
		for controller := range strings.SplitSeq(controllers, ",") {
			switch controller {
			case "cpu":
				out.cpu = group
			case "memory":
				out.memory = group
			case "name=systemd":
				out.systemd = group
			}
		}
	}
	return out
}

func validCgroupPath(p string) bool {
	return len(p) <= 4096 && strings.HasPrefix(p, "/") && p == path.Clean(p) &&
		!strings.ContainsFunc(p, unicode.IsControl)
}

// Only the first service in a system-manager cgroup can own descendants.
// A nested name inside the service (or a user manager's unit) is not a host unit.
func (m cgroupMembership) serviceUnit() string {
	group := m.systemd
	if group == "" {
		group = m.unified
	}
	remainder, ok := strings.CutPrefix(group, "/system.slice/")
	if !ok {
		return ""
	}
	for segment := range strings.SplitSeq(remainder, "/") {
		if strings.HasSuffix(segment, ".service") && unitName.MatchString(segment) && !strings.HasSuffix(segment, "@.service") {
			return segment
		}
		if !strings.HasSuffix(segment, ".slice") {
			break
		}
	}
	return ""
}

type cgroupMounts struct {
	unified, cpu, memory string
}

// Only use mounted controllers at the root of the visible hierarchy. Relative
// memberships cannot safely address a controller exposed through a subtree bind.
func parseCgroupMounts(data string) cgroupMounts {
	var out cgroupMounts
	for line := range strings.SplitSeq(data, "\n") {
		mount, fs, ok := strings.Cut(line, " - ")
		left, right := strings.Fields(mount), strings.Fields(fs)
		if !ok || len(left) < 6 || len(right) < 3 || left[3] != "/" || !validCgroupPath(left[4]) {
			continue
		}
		name := left[4]
		if (name != "/sys/fs/cgroup" && !strings.HasPrefix(name, "/sys/fs/cgroup/")) || strings.Contains(name, `\`) {
			continue
		}
		base := strings.TrimPrefix(name, "/")
		switch right[0] {
		case "cgroup2":
			out.unified = chooseController(out.unified, base)
		case "cgroup":
			controllers := strings.Split(right[2], ",")
			if slices.Contains(controllers, "cpu") {
				out.cpu = chooseController(out.cpu, base)
			}
			if slices.Contains(controllers, "memory") {
				out.memory = chooseController(out.memory, base)
			}
		}
	}
	return out
}

func chooseController(current, candidate string) string {
	if current == "" || len(candidate) < len(current) || len(candidate) == len(current) && candidate < current {
		return candidate
	}
	return current
}

type cgroupReader struct {
	root   *os.Root
	mounts cgroupMounts
	cache  map[cgroupMembership]*model.ProcessLimits
	v2     map[string]model.ProcessLimits
}

func newCgroupReader(root *os.Root) cgroupReader {
	data, _ := readBounded(root, "proc/"+strconv.Itoa(os.Getpid())+"/mountinfo")
	return cgroupReader{root: root, mounts: parseCgroupMounts(string(data)), cache: map[cgroupMembership]*model.ProcessLimits{},
		v2: map[string]model.ProcessLimits{}}
}

func (r *cgroupReader) limits(m cgroupMembership) *model.ProcessLimits {
	if cached, ok := r.cache[m]; ok {
		return cached
	}
	var out model.ProcessLimits
	if r.mounts.unified != "" && m.unified != "" {
		out = r.unifiedLimits(m.unified)
	}
	if out.CPU == nil && r.mounts.cpu != "" && m.cpu != "" {
		dir := path.Join(r.mounts.cpu, m.cpu)
		quota, err1 := readBounded(r.root, dir+"/cpu.cfs_quota_us")
		period, err2 := readBounded(r.root, dir+"/cpu.cfs_period_us")
		if err1 == nil && err2 == nil {
			out.CPU = parseCPULimit(strings.TrimSpace(string(quota)), strings.TrimSpace(string(period)), "cgroup-v1-local", "-1")
		}
	}
	if out.Memory == nil && r.mounts.memory != "" && m.memory != "" {
		dir := path.Join(r.mounts.memory, m.memory)
		if data, err := readBounded(r.root, dir+"/memory.limit_in_bytes"); err == nil {
			value := strings.TrimSpace(string(data))
			if n, err := strconv.ParseUint(value, 10, 64); err == nil && n == (uint64(^uint(0)>>1)&^(uint64(os.Getpagesize())-1)) {
				// v1 represents the kernel's unlimited ceiling with a page-rounded
				// maximum signed integer rather than a textual sentinel.
				out.Memory = &model.CgroupMemoryLimit{Scope: "cgroup-v1-local", State: "kernel-unlimited-sentinel"}
			} else {
				out.Memory = parseMemoryLimit(value, "cgroup-v1-local")
			}
		}
	}
	if out.CPU == nil && out.Memory == nil {
		r.cache[m] = nil
		return nil
	}
	r.cache[m] = &out
	return &out
}

// unifiedLimits walks the visible cgroup ancestors, keeping the tightest
// reported ceilings. An unreadable ancestor precludes an unlimited claim.
func (r *cgroupReader) unifiedLimits(group string) model.ProcessLimits {
	var cpu *model.CgroupCPULimit
	var memory *model.CgroupMemoryLimit
	unreadableCPU, unreadableMemory := false, false
	for depth := 0; ; depth++ {
		if depth == cgroupMaxDepth {
			unreadableCPU, unreadableMemory = true, true
			break
		}
		local, ok := r.v2[group]
		if !ok && len(r.v2) < cgroupMaxReadGroups {
			local = readUnifiedGroup(r.root, path.Join(r.mounts.unified, group))
			r.v2[group] = local
		}
		if local.CPU == nil {
			unreadableCPU = true
		} else if cpu == nil || cpuTighter(local.CPU, cpu) {
			copy := *local.CPU
			cpu = &copy
		}
		if local.Memory == nil {
			unreadableMemory = true
		} else if memory == nil || local.Memory.Bytes != nil &&
			(memory.Bytes == nil || *local.Memory.Bytes < *memory.Bytes) {
			copy := *local.Memory
			memory = &copy
		}
		if group == "/" {
			break
		}
		group = path.Dir(group)
	}
	if unreadableCPU && cpu != nil {
		if cpu.State == "limited" {
			cpu.State = "observed-upper-bound"
		} else {
			cpu = nil
		}
	}
	if unreadableMemory && memory != nil {
		if memory.State == "limited" {
			memory.State = "observed-upper-bound"
		} else {
			memory = nil
		}
	}
	return model.ProcessLimits{CPU: cpu, Memory: memory}
}

func readUnifiedGroup(root *os.Root, dir string) model.ProcessLimits {
	const scope = "cgroup-v2-visible-hierarchy"
	var out model.ProcessLimits
	if data, err := readBounded(root, dir+"/cpu.max"); err == nil {
		fields := strings.Fields(string(data))
		if len(fields) == 2 {
			out.CPU = parseCPULimit(fields[0], fields[1], scope, "max")
		}
	}
	if data, err := readBounded(root, dir+"/memory.max"); err == nil {
		out.Memory = parseMemoryLimit(strings.TrimSpace(string(data)), scope)
	}
	return out
}

func parseCPULimit(quota, period, scope, unlimited string) *model.CgroupCPULimit {
	p, err := strconv.ParseUint(period, 10, 64)
	if err != nil || p == 0 {
		return nil
	}
	if quota == unlimited {
		return &model.CgroupCPULimit{Scope: scope, State: "unlimited"}
	}
	q, err := strconv.ParseUint(quota, 10, 64)
	if err != nil || q == 0 {
		return nil
	}
	return &model.CgroupCPULimit{Scope: scope, State: "limited", QuotaUS: q, PeriodUS: p}
}

func cpuTighter(a, b *model.CgroupCPULimit) bool {
	if a.State != "limited" {
		return false
	}
	if b.State != "limited" {
		return true
	}
	leftHi, leftLo := bits.Mul64(a.QuotaUS, b.PeriodUS)
	rightHi, rightLo := bits.Mul64(b.QuotaUS, a.PeriodUS)
	return leftHi < rightHi || leftHi == rightHi && leftLo < rightLo
}

func parseMemoryLimit(value, scope string) *model.CgroupMemoryLimit {
	if value == "max" {
		return &model.CgroupMemoryLimit{Scope: scope, State: "unlimited"}
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return nil
	}
	return &model.CgroupMemoryLimit{Scope: scope, State: "limited", Bytes: &n}
}
