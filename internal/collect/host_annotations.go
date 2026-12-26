package collect

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/sbom"
	"koda.local/security-sbom-linux/internal/model"
)

const (
	HostPropertyPrefix       = "koda:host:"
	RuntimeListeningProperty = "koda:runtime:listening"
	RuntimeBindScopeProperty = "koda:runtime:bind-scope"
	annotationTool           = "Tool: koda-bom"
)

// Exposure is the listening sockets of processes whose executable belongs to
// exactly one installed package, keyed by that package's PURL.
type Exposure map[string][]model.Socket

// ListeningByPURL joins listening sockets to the package that owns the
// executable file. The installed package is not proof of the loaded version.
func ListeningByPURL(context model.Context) Exposure {
	out := Exposure{}
	for _, process := range context.ProcessLinks {
		if len(process.ListeningSockets) == 0 || !process.FilesystemComparable {
			continue
		}
		for _, file := range process.RuntimeFiles {
			if file.Path == process.Executable && file.PURL != "" {
				for _, socket := range process.ListeningSockets {
					if !slices.Contains(out[file.PURL], socket) {
						out[file.PURL] = append(out[file.PURL], socket)
					}
				}
				break
			}
		}
	}
	return out
}

// EnabledServiceProperty names a systemd unit that starts the component at boot.
const EnabledServiceProperty = "koda:runtime:enabled-service"

// LinkServices sets the package of each enabled service's executable and
// returns component properties naming the unit and, on a live host, its state.
func LinkServices(context *model.Context, inventory *sbom.SBOM, root string) ComponentProperties {
	var executables []string
	for _, s := range context.EnabledServices {
		if s.Executable != "" {
			executables = append(executables, s.Executable)
		}
	}
	purls := ExecutablePURLs(inventory, root, executables)
	out := ComponentProperties{}
	for i := range context.EnabledServices {
		s := &context.EnabledServices[i]
		if s.PURL = purls[s.Executable]; s.PURL == "" {
			continue
		}
		value := s.Unit
		if s.State != "" {
			value += " (" + s.State + ")"
		}
		out[s.PURL] = append(out[s.PURL], [2]string{EnabledServiceProperty, value})
	}
	return out
}

func socketLabel(s model.Socket) string {
	return s.Protocol + "/" + net.JoinHostPort(s.Address, strconv.Itoa(s.Port)) + " (" + s.BindScope + ")"
}

// widestScope orders bind scopes by how many interfaces they accept.
func widestScope(list []model.Socket) string {
	rank := map[string]int{"loopback": 1, "address": 2, "all-interfaces": 3}
	best := ""
	for _, s := range list {
		if rank[s.BindScope] > rank[best] {
			best = s.BindScope
		}
	}
	return best
}

// HostProperties lists the non-empty host identity fields as SBOM properties.
func HostProperties(host model.HostIdentity) [][2]string {
	var pairs [][2]string
	for _, p := range [][2]string{
		{"asset-tag", host.AssetTag}, {"machine-id-sha256", host.MachineIDSHA256},
		{"product-uuid-sha256", host.ProductUUIDSHA256}, {"product-serial-sha256", host.ProductSerialSHA256},
		{"board-serial-sha256", host.BoardSerialSHA256}, {"observation-scope", host.ObservationScope},
	} {
		if p[1] != "" {
			pairs = append(pairs, [2]string{HostPropertyPrefix + p[0], p[1]})
		}
	}
	return pairs
}

// ComponentProperties are SBOM properties to add to components, keyed by PURL.
type ComponentProperties map[string][][2]string

// Properties converts listening sockets into component properties.
func (e Exposure) Properties() ComponentProperties {
	out := ComponentProperties{}
	for purl, sockets := range e {
		pairs := [][2]string{{RuntimeBindScopeProperty, widestScope(sockets)}}
		for _, s := range sockets {
			pairs = append(pairs, [2]string{RuntimeListeningProperty, socketLabel(s)})
		}
		out[purl] = pairs
	}
	return out
}

// MergeProperties combines component property sets.
func MergeProperties(sets ...ComponentProperties) ComponentProperties {
	out := ComponentProperties{}
	for _, set := range sets {
		for purl, pairs := range set {
			out[purl] = append(out[purl], pairs...)
		}
	}
	return out
}

// AnnotateSBOMs adds document properties (host or container identity) and
// component properties (runtime exposure, integrity) to the SBOM files already
// written in dir. It must run before Checksums.
func AnnotateSBOMs(dir string, pairs [][2]string, components ComponentProperties, integrity IntegrityResult) error {
	packageChecks := integrity.annotations()
	if len(pairs) == 0 && len(components) == 0 && len(packageChecks) == 0 {
		return nil
	}
	for _, name := range []string{"sbom.cdx.json", CycloneDX17Filename, "sbom.spdx.json"} {
		p := filepath.Join(dir, name)
		raw, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(raw, &doc); err != nil {
			return err
		}
		if name == "sbom.spdx.json" {
			err = annotateSPDX(doc, pairs, components, packageChecks)
		} else {
			err = annotateCycloneDX(doc, pairs, components, packageChecks)
		}
		if err != nil {
			return err
		}
		out, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(p, append(out, '\n'), 0600); err != nil {
			return err
		}
	}
	return nil
}

type namedValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func annotateCycloneDX(doc map[string]json.RawMessage, pairs [][2]string, components ComponentProperties, packageChecks map[artifact.ID]integrityAnnotation) error {
	if len(pairs) > 0 {
		metadata := map[string]json.RawMessage{}
		if raw := doc["metadata"]; len(raw) > 0 {
			if err := json.Unmarshal(raw, &metadata); err != nil {
				return err
			}
		}
		var props []namedValue
		for _, p := range pairs {
			props = append(props, namedValue{p[0], p[1]})
		}
		if err := appendRecords(metadata, "properties", props); err != nil {
			return err
		}
		var err error
		if doc["metadata"], err = json.Marshal(metadata); err != nil {
			return err
		}
	}
	if (len(components) == 0 && len(packageChecks) == 0) || len(doc["components"]) == 0 {
		return nil
	}
	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(doc["components"], &rows); err != nil {
		return err
	}
	for _, row := range rows {
		var purl, ref string
		_ = json.Unmarshal(row["purl"], &purl)
		_ = json.Unmarshal(row["bom-ref"], &ref)
		id := ref
		if _, query, ok := strings.Cut(ref, "?"); ok {
			query, _, _ = strings.Cut(query, "#")
			for qualifier := range strings.SplitSeq(query, "&") {
				if value, ok := strings.CutPrefix(qualifier, "package-id="); ok {
					id = value
					break
				}
			}
		}
		check := packageChecks[artifact.ID(id)]
		var props []namedValue
		for _, p := range components[purl] {
			props = append(props, namedValue{p[0], p[1]})
		}
		for _, p := range check.properties {
			props = append(props, namedValue{p[0], p[1]})
		}
		if len(props) == 0 {
			continue
		}
		if check.complete {
			if err := hashKnown(row); err != nil {
				return err
			}
		}
		if err := appendRecords(row, "properties", props); err != nil {
			return err
		}
	}
	var err error
	doc["components"], err = json.Marshal(rows)
	return err
}

// hashKnown clears the unknown flag after every targeted installed file
// has been read and compared for this package occurrence.
func hashKnown(row map[string]json.RawMessage) error {
	var props []namedValue
	if len(row["properties"]) == 0 || json.Unmarshal(row["properties"], &props) != nil {
		return nil
	}
	for i, p := range props {
		if p.Name != UnknownProperty {
			continue
		}
		rest := slices.DeleteFunc(strings.Split(p.Value, ","), func(s string) bool { return s == "hash" })
		if props[i].Value = strings.Join(rest, ","); len(rest) == 0 {
			props = slices.Delete(props, i, i+1)
		}
		break
	}
	var err error
	row["properties"], err = json.Marshal(props)
	return err
}

type spdxAnnotation struct {
	AnnotationDate string `json:"annotationDate"`
	AnnotationType string `json:"annotationType"`
	Annotator      string `json:"annotator"`
	Comment        string `json:"comment"`
}

func annotateSPDX(doc map[string]json.RawMessage, pairs [][2]string, components ComponentProperties, packageChecks map[artifact.ID]integrityAnnotation) error {
	var creation struct {
		Created string `json:"created"`
	}
	_ = json.Unmarshal(doc["creationInfo"], &creation)
	note := func(name, value string) spdxAnnotation {
		return spdxAnnotation{creation.Created, "OTHER", annotationTool, name + " " + value}
	}
	var notes []spdxAnnotation
	for _, p := range pairs {
		notes = append(notes, note(p[0], p[1]))
	}
	if len(notes) > 0 {
		if err := appendRecords(doc, "annotations", notes); err != nil {
			return err
		}
	}
	if (len(components) == 0 && len(packageChecks) == 0) || len(doc["packages"]) == 0 {
		return nil
	}
	var packages []map[string]json.RawMessage
	if err := json.Unmarshal(doc["packages"], &packages); err != nil {
		return err
	}
	for _, item := range packages {
		var refs []struct {
			Type    string `json:"referenceType"`
			Locator string `json:"referenceLocator"`
		}
		_ = json.Unmarshal(item["externalRefs"], &refs)
		var props [][2]string
		for _, ref := range refs {
			if ref.Type == "purl" && len(components[ref.Locator]) > 0 {
				props = components[ref.Locator]
				break
			}
		}
		var ref string
		_ = json.Unmarshal(item["SPDXID"], &ref)
		check := packageChecks[artifact.ID(ref)]
		if name, ok := strings.CutPrefix(ref, "SPDXRef-"); ok && len(check.properties) == 0 {
			check = packageChecks[artifact.ID(name)]
			// Syft appends the package ID to generated SPDX package identifiers.
			if len(check.properties) == 0 && strings.HasPrefix(name, "Package-") {
				check = packageChecks[artifact.ID(name[strings.LastIndex(name, "-")+1:])]
			}
		}
		var notes []spdxAnnotation
		for _, p := range props {
			notes = append(notes, note(p[0], p[1]))
		}
		for _, p := range check.properties {
			notes = append(notes, note(p[0], p[1]))
		}
		if len(notes) == 0 {
			continue
		}
		if err := appendRecords(item, "annotations", notes); err != nil {
			return err
		}
	}
	var err error
	doc["packages"], err = json.Marshal(packages)
	return err
}
