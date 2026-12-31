package collect

import (
	"encoding/json"
	"slices"
	"strings"

	"koda.local/security-sbom-linux/internal/model"
)

// Component properties that state, per the CISA 2026 minimum elements, which
// fields are unknown to the collector and which it knows but withholds. Values
// are comma-separated element names: producer, version, identifier, hash, license.
const (
	UnknownProperty  = "koda:component:unknown"
	WithheldProperty = "koda:component:withheld"
)

// Lifecycle phases of the observed data (CycloneDX metadata.lifecycles).
const (
	PhaseOperations = "operations" // installed software observed on a host
	PhasePostBuild  = "post-build" // analysis of a directory, archive or image
)

var softwareTypes = map[string]bool{"application": true, "framework": true, "library": true, "container": true, "operating-system": true, "platform": true}

// standardizeCycloneDX fills the document fields that minimum-element
// baselines ask for and the Syft encoder leaves out or attributes to Anchore:
// SBOM author, generation context, component producer and hash, explicit
// unknowns, a root dependency entry and the scope of the completeness claim.
// It runs after hardware and cryptographic assets are appended, so the root
// reaches them too.
// serial carries the serial number from the first file to its companion: the
// 1.6 and 1.7 files are one BOM in two specification versions.
func standardizeCycloneDX(raw []byte, phase string, serial *json.RawMessage) ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	if len(*serial) == 0 {
		*serial = document["serialNumber"]
	} else {
		document["serialNumber"] = *serial
	}
	metadata := map[string]json.RawMessage{}
	if value := document["metadata"]; len(value) > 0 {
		if err := json.Unmarshal(value, &metadata); err != nil {
			return nil, err
		}
	}
	// The collector is not an Anchore product; Syft's encoder names its own vendor.
	var tools struct {
		Components []map[string]json.RawMessage `json:"components"`
	}
	if json.Unmarshal(metadata["tools"], &tools) == nil && len(tools.Components) > 0 {
		for _, tool := range tools.Components {
			delete(tool, "author")
		}
		metadata["tools"], _ = json.Marshal(tools)
	}
	if model.SBOMAuthor != "" {
		metadata["authors"], _ = json.Marshal([]map[string]string{{"name": model.SBOMAuthor}})
	}
	if phase != "" {
		metadata["lifecycles"], _ = json.Marshal([]map[string]string{{"phase": phase}})
	}
	var root struct {
		Ref string `json:"bom-ref"`
	}
	_ = json.Unmarshal(metadata["component"], &root)
	var err error
	if document["metadata"], err = json.Marshal(metadata); err != nil {
		return nil, err
	}

	var components []json.RawMessage
	if value := document["components"]; len(value) > 0 {
		if err = json.Unmarshal(value, &components); err != nil {
			return nil, err
		}
	}
	refs := make([]string, 0, len(components))
	for i, item := range components {
		var ref string
		if components[i], ref, err = standardizeComponent(item); err != nil {
			return nil, err
		}
		if ref != "" {
			refs = append(refs, ref)
		}
	}
	if components != nil {
		if document["components"], err = json.Marshal(components); err != nil {
			return nil, err
		}
	}
	if root.Ref != "" {
		if err = linkRoot(document, root.Ref, refs); err != nil {
			return nil, err
		}
		// An unscoped completeness claim describes nothing; bind it to the scanned target.
		var compositions []map[string]json.RawMessage
		if json.Unmarshal(document["compositions"], &compositions) == nil && len(compositions) > 0 {
			for _, c := range compositions {
				if len(c["assemblies"]) == 0 && len(c["dependencies"]) == 0 {
					c["assemblies"], _ = json.Marshal([]string{root.Ref})
				}
			}
			document["compositions"], _ = json.Marshal(compositions)
		}
	}
	return json.MarshalIndent(document, "", "  ")
}

func standardizeComponent(raw json.RawMessage) (json.RawMessage, string, error) {
	var c map[string]json.RawMessage
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, "", err
	}
	var ref, publisher string
	_ = json.Unmarshal(c["bom-ref"], &ref)
	_ = json.Unmarshal(c["publisher"], &publisher)
	var properties []assetProperty
	_ = json.Unmarshal(c["properties"], &properties)
	for _, p := range properties {
		if p.Name == "syft:package:foundBy" {
			switch p.Value {
			case pythonWheelCollector:
				properties = append(properties, assetProperty{Name: "koda:component:observation", Value: "distribution-archive"}, assetProperty{Name: "koda:component:installation", Value: "not-established"})
			case pythonSourceCollector:
				properties = append(properties, assetProperty{Name: "koda:component:observation", Value: "static-source-version-declaration"}, assetProperty{Name: "koda:component:installation", Value: "not-established"}, assetProperty{Name: "koda:component:identity", Value: "unverified"})
			}
		}
	}
	// What survives the privacy filter as publisher is an organization, such as an RPM vendor.
	if len(c["supplier"]) == 0 && publisher != "" {
		c["supplier"], _ = json.Marshal(map[string]string{"name": publisher})
	}
	var kind string
	_ = json.Unmarshal(c["type"], &kind)
	// The minimum elements describe software components. Files, devices,
	// firmware and cryptographic assets carry their own evidence.
	if !softwareTypes[kind] {
		out, err := json.Marshal(c)
		return out, ref, err
	}
	var unknown, withheld []string
	if len(c["supplier"]) == 0 && len(c["manufacturer"]) == 0 {
		id := ref
		if _, after, found := strings.Cut(ref, "package-id="); found {
			id, _, _ = strings.Cut(after, "&") // other qualifiers such as upstream may follow
		}
		if _, removed := producerWithheld.Load(id); removed {
			withheld = append(withheld, "producer")
		} else {
			unknown = append(unknown, "producer")
		}
	}
	for _, field := range [][2]string{{"version", "version"}, {"purl", "identifier"}, {"hashes", "hash"}, {"licenses", "license"}} {
		if len(c[field[0]]) == 0 && !(field[0] == "purl" && (len(c["cpe"]) > 0 || len(c["swid"]) > 0)) {
			unknown = append(unknown, field[1])
		}
	}
	properties = slices.DeleteFunc(properties, func(p assetProperty) bool { return p.Name == UnknownProperty || p.Name == WithheldProperty })
	if len(unknown) > 0 {
		properties = append(properties, assetProperty{UnknownProperty, strings.Join(unknown, ",")})
	}
	if len(withheld) > 0 {
		properties = append(properties, assetProperty{WithheldProperty, strings.Join(withheld, ",")})
	}
	if len(properties) > 0 {
		c["properties"], _ = json.Marshal(properties)
	}
	out, err := json.Marshal(c)
	return out, ref, err
}

// linkRoot makes the scanned target depend on every component that no other
// component depends on, so the dependency graph starts at the root.
// ponytail: a cycle that nothing outside it depends on stays unlinked.
func linkRoot(document map[string]json.RawMessage, root string, refs []string) error {
	var dependencies []map[string]json.RawMessage
	if value := document["dependencies"]; len(value) > 0 {
		if err := json.Unmarshal(value, &dependencies); err != nil {
			return err
		}
	}
	targeted := map[string]bool{root: true}
	var rootRow map[string]json.RawMessage
	for _, row := range dependencies {
		var ref string
		var targets []string
		_ = json.Unmarshal(row["ref"], &ref)
		_ = json.Unmarshal(row["dependsOn"], &targets)
		if ref == root {
			rootRow = row
		}
		for _, target := range targets {
			targeted[target] = true
		}
	}
	var top []string
	for _, ref := range refs {
		if !targeted[ref] {
			top = append(top, ref)
		}
	}
	if len(top) == 0 {
		return nil
	}
	if rootRow == nil {
		rootRow = map[string]json.RawMessage{}
		rootRow["ref"], _ = json.Marshal(root)
		dependencies = append(dependencies, rootRow)
	}
	var existing []string
	_ = json.Unmarshal(rootRow["dependsOn"], &existing)
	top = append(existing, top...)
	slices.Sort(top)
	rootRow["dependsOn"], _ = json.Marshal(slices.Compact(top))
	var err error
	document["dependencies"], err = json.Marshal(dependencies)
	return err
}

// standardizeSPDX removes the Anchore attribution that Syft's encoder writes
// into the creators and the document namespace, and names the SBOM author.
func standardizeSPDX(raw []byte) ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(raw, &document); err != nil {
		return nil, err
	}
	var creation map[string]json.RawMessage
	if json.Unmarshal(document["creationInfo"], &creation) == nil && creation != nil {
		var creators []string
		_ = json.Unmarshal(creation["creators"], &creators)
		creators = slices.DeleteFunc(creators, func(c string) bool { return strings.HasPrefix(c, "Organization: Anchore") })
		if model.SBOMAuthor != "" {
			creators = append([]string{"Organization: " + model.SBOMAuthor}, creators...)
		}
		creation["creators"], _ = json.Marshal(creators)
		document["creationInfo"], _ = json.Marshal(creation)
	}
	var namespace string
	// Without a site of the author's own, SPDX documents conventionally use spdx.org/spdxdocs.
	if json.Unmarshal(document["documentNamespace"], &namespace) == nil {
		if rest, ok := strings.CutPrefix(namespace, "https://anchore.com/"); ok {
			document["documentNamespace"], _ = json.Marshal("https://spdx.org/spdxdocs/" + rest)
		}
	}
	return json.MarshalIndent(document, "", "  ")
}
