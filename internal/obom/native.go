package obom

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"koda.local/security-sbom-linux/internal/platforminventory"
)

// WriteNative exports the recorded macOS or Windows processes and services.
// A graph edge denotes host membership within the native provider's scope.
func WriteNative(ctx context.Context, outputDir string, evidence platforminventory.RuntimeEvidence, startedAt, toolVersion, status string, include17 bool) (err error) {
	hostName := map[string]string{"darwin": "Observed macOS host", "windows": "Observed Windows host"}[evidence.Platform]
	if hostName == "" || (status != "completed" && status != "partial") {
		return fmt.Errorf("native OBOM requires a successful or partial macOS or Windows collection")
	}
	raw, err := json.Marshal(evidence)
	if err != nil {
		return err
	}
	// The source file is the same JSON with indentation. Bind both original
	// CycloneDX versions to that observation without copying raw records.
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	host := reference("native-host", evidence.Platform, startedAt, digest)
	g := newGraph()
	g.components[host] = component{Type: "device", Ref: host, Name: hostName, Properties: []property{
		prop("role", "host"), prop("platform", evidence.Platform), prop("collection-status", status),
	}}
	properties := []property{
		prop("platform", evidence.Platform), prop("source-status", status), prop("runtime-evidence-sha256", digest),
		prop("coverage", "local processes, services and sockets visible to the native providers at collection time"),
		prop("relationship-scope", "host membership and native PID associations observed at collection time; PID reuse and process exits between snapshots are possible"),
		prop("process-observation-status", nativeObservationStatus(evidence.ProcessSource, len(evidence.Processes))),
		prop("service-observation-status", nativeObservationStatus(evidence.ServiceSource, len(evidence.Services))),
		prop("socket-observation-status", nativeObservationStatus(evidence.SocketSource, len(evidence.Sockets))),
	}
	for _, p := range evidence.Processes {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := p.Executable[strings.LastIndexAny(p.Executable, `/\`)+1:]
		if p.PID <= 0 || name == "" || evidence.ProcessSource == "" {
			return fmt.Errorf("native process evidence requires a PID, name and source")
		}
		pid := strconv.Itoa(p.PID)
		ref := reference(host, "native-process", pid)
		if old, ok := g.components[ref]; ok && old.Name != name {
			return fmt.Errorf("native process evidence has conflicting PID observations")
		}
		g.components[ref] = component{Type: "application", Ref: ref, Name: name, Properties: []property{
			prop("scope", host), prop("pid", pid), prop("state", "running"), prop("source", evidence.ProcessSource),
		}}
		g.edge(host, ref)
	}
	serviceStates := map[string]string{}
	for _, s := range evidence.Services {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.Unit == "" || evidence.ServiceSource == "" {
			return fmt.Errorf("native service evidence requires an identifier and source")
		}
		state := s.State
		if state == "" {
			state = "unknown"
		}
		if old, ok := serviceStates[s.Unit]; ok && old != state {
			return fmt.Errorf("native service evidence has conflicting states for one identifier")
		}
		serviceStates[s.Unit] = state
		ref := reference(host, "native-service", s.Unit)
		g.services[ref] = service{Ref: ref, Name: s.Unit, Properties: []property{
			prop("scope", host), prop("state", state), prop("source", evidence.ServiceSource),
		}}
		g.edge(host, ref)
		if pid := evidence.ServicePIDs[s.Unit]; pid > 0 {
			observed := g.services[ref]
			observed.Properties = append(observed.Properties, prop("observed-pid", strconv.Itoa(pid)))
			g.services[ref] = observed
			processRef := reference(host, "native-process", strconv.Itoa(pid))
			if _, exists := g.components[processRef]; exists {
				g.edge(ref, processRef)
			}
		}
	}
	for _, socket := range evidence.Sockets {
		if err := ctx.Err(); err != nil {
			return err
		}
		if evidence.SocketSource == "" || socket.PID <= 0 || socket.Port <= 0 || socket.Port > 65535 || (socket.Protocol != "tcp" && socket.Protocol != "udp") {
			return fmt.Errorf("native socket evidence requires valid PID, protocol, port and source")
		}
		switch socket.BindScope {
		case "loopback", "wildcard", "specific-interface":
		default:
			return fmt.Errorf("native socket evidence requires a valid bind scope")
		}
		pid, port := strconv.Itoa(socket.PID), strconv.Itoa(socket.Port)
		ref := reference(host, "native-socket", pid, socket.Protocol, port, socket.BindScope)
		g.services[ref] = service{Ref: ref, Name: socket.Protocol + " port " + port, Properties: []property{
			prop("scope", host), prop("observed-pid", pid), prop("protocol", socket.Protocol), prop("port", port), prop("bind-scope", socket.BindScope), prop("source", evidence.SocketSource), prop("address-disclosure", "scope-only"),
		}}
		g.edge(host, ref)
		processRef := reference(host, "native-process", pid)
		if _, exists := g.components[processRef]; exists {
			g.edge(processRef, ref)
		}
	}
	root, err := os.OpenRoot(outputDir)
	if err != nil {
		return err
	}
	defer root.Close()
	var created []string
	defer func() {
		if err != nil {
			for _, name := range created {
				_ = root.Remove(name)
			}
		}
	}()
	for _, spec := range []string{"1.6", "1.7"} {
		if spec == "1.7" && !include17 {
			break
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		doc := g.document(spec, startedAt, toolVersion, host, properties)
		if len(g.edges) == 0 {
			doc["compositions"] = []map[string]any{{"aggregate": "unknown", "assemblies": []string{host}}}
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		raw, err = withSerial(raw)
		if err != nil {
			return err
		}
		name := "obom.cdx.json"
		if spec == "1.7" {
			name = "obom.cdx-1.7.json"
		}
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		created = append(created, name)
		_, writeErr := f.Write(append(raw, '\n'))
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

func nativeObservationStatus(source string, count int) string {
	if source == "" {
		return "not-collected"
	}
	if count == 0 {
		return "none-observed"
	}
	return "observed"
}
