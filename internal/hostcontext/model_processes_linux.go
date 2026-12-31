//go:build linux

package hostcontext

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/nvidia"
)

// ModelProcesses collects minimal allowlisted launch evidence for a live host.
// It does not collect command lines, credentials, sockets, or arbitrary env vars.
func ModelProcesses(ctx context.Context, denied []string) ([]model.ProcessLink, []model.Issue) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, []model.Issue{{Collector: "ai-models", Status: "incomplete", Code: "runtime_unavailable", Message: "process model evidence unavailable"}}
	}
	defer root.Close()
	return modelProcesses(ctx, root, denied)
}
func modelProcesses(ctx context.Context, root *os.Root, denied []string) ([]model.ProcessLink, []model.Issue) {
	var links []model.ProcessLink
	out := &model.Context{}
	dir, err := root.Open("proc")
	if err != nil {
		issue(out, statusFor(err), "proc", "process model evidence unavailable")
		return nil, out.Issues
	}
	defer dir.Close()
	entries, err := dir.ReadDir(maxProcesses + 256)
	if err != nil && err != io.EOF {
		issue(out, statusFor(err), "proc", "process model evidence unavailable")
		return nil, out.Issues
	}
	if len(entries) == maxProcesses+256 {
		issue(out, "incomplete", "proc", "process model evidence count limit reached")
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			issue(out, "incomplete", "proc", "process model observation interrupted")
			break
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		prefix := "proc/" + entry.Name()
		start := nvidia.ProcessStartTicks(root, pid)
		if start == 0 {
			continue
		}
		exe, err := root.Readlink(prefix + "/exe")
		if err != nil || strings.HasSuffix(exe, " (deleted)") {
			continue
		}
		executable := safeRuntimePath(exe)
		if executable == "" || blocked(executable, denied) {
			continue
		}
		data, err := readBounded(root, prefix+"/cmdline")
		if err != nil {
			continue
		}
		refs, paths := modelReferenceEvidence(string(data), denied)
		if len(refs) == 0 {
			continue
		}
		namespace, err := root.Readlink(prefix + "/ns/mnt")
		if err != nil {
			continue
		}
		p := model.ProcessLink{PID: pid, Executable: executable, ModelReferences: refs, ModelPathReferences: paths, ModelRuntime: parseModelRuntime(string(data)), FilesystemComparable: sameProcessFilesystem(root, prefix), StartTicks: start, IdentityObservedAt: time.Now().UTC().Format(time.RFC3339Nano)}
		after, err := root.Readlink(prefix + "/exe")
		nsAfter, nsErr := root.Readlink(prefix + "/ns/mnt")
		if err == nil && nsErr == nil && after == exe && namespace == nsAfter && nvidia.ProcessStartTicks(root, pid) == start {
			links = append(links, p)
		}
	}
	return links, out.Issues
}
