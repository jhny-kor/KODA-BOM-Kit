package main

import (
	"context"
	"io"
	"os"
	"path"
	"strconv"
	"strings"

	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/hostcontext"
	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/nvidia"
)

// associateRuntimeModels is called only for a live Linux host scan. Mount
// translation uses procfs, never Docker/Kubernetes sockets or network APIs.
func associateRuntimeModels(discoveries []domainbom.ModelDiscovery, links []model.ProcessLink) []domainbom.ModelDiscovery {
	root, err := os.OpenRoot("/")
	if err != nil {
		return discoveries
	}
	defer root.Close()
	hostMounts := readModelMountinfo(root, "proc/self/mountinfo")
	var evidence []domainbom.RuntimeModelEvidence
	for _, p := range links {
		if p.ModelRuntime == nil || p.StartTicks == 0 || nvidia.ProcessStartTicks(root, p.PID) != p.StartTicks {
			continue
		}
		prefix := "proc/" + strconv.Itoa(p.PID)
		mounts := readModelMountinfo(root, prefix+"/mountinfo")
		namespace, nsErr := root.Readlink(prefix + "/ns/mnt")
		selfNamespace, selfErr := root.Readlink("proc/self/ns/mnt")
		if nsErr != nil || selfErr != nil {
			continue
		}
		if p.FilesystemComparable {
			p.FilesystemComparable = namespace == selfNamespace && localModelPath(mounts, "")
			if p.FilesystemComparable {
				a, aerr := os.Stat("/" + prefix + "/root")
				b, berr := root.Stat(".")
				p.FilesystemComparable = aerr == nil && berr == nil && os.SameFile(a, b)
			}
		}
		e := domainbom.RuntimeModelEvidence{Process: p, HostPaths: map[string]string{}}
		if !p.FilesystemComparable {
			for _, selector := range p.ModelPathReferences {
				if mapped := mappedModelPath(mounts, hostMounts, selector); mapped != "" && admittedModelSelector(discoveries, mapped) && localModelPath(mounts, selector) && localModelPath(hostMounts, mapped) && noModelSymlinks("/"+prefix+"/root", selector) && noModelSymlinks("", mapped) {
					// Corroborate translation with the actual selected inode. No content is read.
					a, aerr := os.Stat("/" + prefix + "/root/" + selector)
					b, berr := root.Stat(mapped)
					if aerr == nil && berr == nil && os.SameFile(a, b) {
						e.HostPaths[selector] = mapped
					}
				}
			}
		}
		namespaceAfter, nsAfterErr := root.Readlink(prefix + "/ns/mnt")
		if nsAfterErr == nil && namespaceAfter == namespace && nvidia.ProcessStartTicks(root, p.PID) == p.StartTicks && readModelMountinfo(root, prefix+"/mountinfo") == mounts && readModelMountinfo(root, "proc/self/mountinfo") == hostMounts {
			evidence = append(evidence, e)
		}
	}
	return domainbom.AssociateRuntimeModels(discoveries, evidence)
}
func readModelMountinfo(root *os.Root, p string) string {
	f, err := root.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil || len(data) > 4<<20 {
		return ""
	}
	return string(data)
}

type modelMount struct{ device, root, point, filesystem string }

func modelMounts(raw string) []modelMount {
	var out []modelMount
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 10 || !strings.Contains(line, " - ") {
			continue
		}
		separator := 0
		for i, field := range fields {
			if field == "-" {
				separator = i
				break
			}
		}
		if separator < 6 || separator+1 >= len(fields) {
			continue
		}
		m := modelMount{fields[2], unescape.Replace(fields[3]), unescape.Replace(fields[4]), fields[separator+1]}
		if !strings.HasPrefix(m.root, "/") || !strings.HasPrefix(m.point, "/") {
			continue
		}
		out = append(out, m)
	}
	return out
}
func beneathModelPath(parent, child string) bool {
	return parent == "/" || child == parent || strings.HasPrefix(child, parent+"/")
}

// mappedModelPath supports Docker bind/volume mounts and Kubernetes hostPath
// mounts through mountinfo device/root evidence. Ambiguous host aliases fail closed.
func mappedModelPath(container, host, selector string) string {
	target := "/" + strings.TrimPrefix(selector, "/")
	var selected modelMount
	for _, m := range modelMounts(container) {
		if beneathModelPath(m.point, target) && len(m.point) >= len(selected.point) {
			selected = m
		}
	}
	if selected.point == "" {
		return ""
	}
	underlying := path.Join(selected.root, strings.TrimPrefix(target, selected.point))
	result := ""
	for _, m := range modelMounts(host) {
		if m.device != selected.device || !beneathModelPath(m.root, underlying) {
			continue
		}
		candidate := path.Join(m.point, strings.TrimPrefix(underlying, m.root))
		if result != "" && result != candidate {
			return ""
		}
		result = candidate
	}
	return strings.TrimPrefix(result, "/")
}

func admittedModelSelector(discoveries []domainbom.ModelDiscovery, selector string) bool {
	return domainbom.HasAdmittedModelPath(discoveries, selector)
}

func localModelPath(raw, selector string) bool {
	target := "/" + strings.TrimPrefix(selector, "/")
	var selected modelMount
	for _, m := range modelMounts(raw) {
		if beneathModelPath(m.point, target) && len(m.point) >= len(selected.point) {
			selected = m
		}
	}
	switch selected.filesystem {
	case "ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "overlay", "zfs", "f2fs", "bcachefs":
		return true
	}
	return false
}

// Reject symlinks component-by-component before stat can follow one outside
// the observed local mount. This does not open or read model content.
func noModelSymlinks(root, selector string) bool {
	current := root
	for _, part := range strings.Split(selector, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
		current += "/" + part
		st, err := os.Lstat(current)
		if err != nil || st.Mode()&os.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

// Shared paths are excluded from exported host process evidence. Read only
// allowlisted server selectors for scheduling; these hints cannot admit paths.
func sharedRuntimeHints(ctx context.Context) []string {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil
	}
	defer root.Close()
	links, _ := hostcontext.ModelProcesses(ctx, nil)
	host := readModelMountinfo(root, "proc/self/mountinfo")
	seen := map[string]bool{}
	var hints []string
	for _, p := range links {
		if ctx.Err() != nil || len(hints) >= 128 {
			break
		}
		if len(p.ModelPathReferences) == 0 || p.StartTicks == 0 || nvidia.ProcessStartTicks(root, p.PID) != p.StartTicks {
			continue
		}
		var mounts string
		if !p.FilesystemComparable {
			mounts = readModelMountinfo(root, "proc/"+strconv.Itoa(p.PID)+"/mountinfo")
		}
		for _, selector := range p.ModelPathReferences {
			if !p.FilesystemComparable {
				selector = mappedModelPath(mounts, host, selector)
			}
			if selector != "" && len(selector) < 4096 && !seen[selector] && len(hints) < 128 {
				hints = append(hints, "/"+selector)
				seen[selector] = true
			}
		}
	}
	return hints
}
