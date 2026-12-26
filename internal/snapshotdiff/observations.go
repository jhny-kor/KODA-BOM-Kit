package snapshotdiff

import (
	"encoding/json"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"

	packageurl "github.com/anchore/packageurl-go"
	"koda.local/security-sbom-linux/internal/collect"
	"koda.local/security-sbom-linux/internal/model"
)

type property struct{ Name, Value string }

type cdxRecord struct {
	Type, Name, Version, PURL string
	Properties                []property
	Hashes                    []struct{ Alg, Content string }
	Endpoints                 []string
	Components                []cdxRecord
}

func (s *snapshot) add(category, name, location string, value fields) {
	if name == "" || len(value) == 0 {
		return
	}
	id := identity{category, name, location}
	if s.rows[id] == nil {
		s.rows[id] = map[string]fields{}
	}
	s.rows[id][canonical(value)] = value
}

func usable(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "unknown", "none", "noassertion", "n/a", "unavailable", "not-observed", "not_observed", "not_collected", "unsupported", "unreadable", "incomplete":
		return false
	}
	return true
}

func assign(value fields, key, text string) {
	if usable(text) {
		value[key] = text
	}
}

func packageKey(purl, name string) string {
	if p, err := packageurl.FromString(purl); err == nil {
		p.Version = ""
		p.Qualifiers = slices.DeleteFunc(p.Qualifiers, func(q packageurl.Qualifier) bool {
			return q.Key == "package-id" || q.Key == "distro"
		})
		return p.ToString()
	}
	return name
}

func portablePath(p string) string {
	if p == "" {
		return ""
	}
	return strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(p, "/")), "/")
}

func (s *snapshot) addFileHash(pkg, entry string) {
	digest, name, ok := strings.Cut(entry, "  ")
	if !ok || !validSHA256(digest) || portablePath(name) == "" {
		return
	}
	s.add("installed_file", pkg, portablePath(name), fields{"state": "hashed", "sha256": strings.ToLower(digest)})
}

func (s *snapshot) addMissingFile(pkg, name string) {
	if portablePath(name) != "" {
		s.add("installed_file", pkg, portablePath(name), fields{"state": "missing"})
	}
}

func (s *snapshot) addMissingIntegrity() {
	if s.report.Integrity != nil {
		for _, f := range s.report.Integrity.Findings {
			if f.State == "missing" {
				s.addMissingFile(packageKey(f.PURL, f.Package), f.Path)
			}
		}
	}
}

// A one-sided hash can establish a package-file association change only when
// the other snapshot accounted for all targets and exported every hash.
func (s *snapshot) recordFileCoverage() {
	if s.report.Integrity == nil || len(s.report.Integrity.Packages) == 0 {
		return
	}
	hashes := map[string]int{}
	uncertain := map[string]bool{}
	for id, rows := range s.rows {
		if id.category != "installed_file" {
			continue
		}
		for _, row := range rows {
			if len(rows) == 1 && row["state"] == "hashed" {
				hashes[id.name]++
			} else {
				uncertain[id.name] = true
			}
		}
	}
	s.fileCoverage = map[string]bool{}
	for _, p := range s.report.Integrity.Packages {
		key := packageKey(p.PURL, p.Package)
		_, duplicate := s.fileCoverage[key]
		s.fileCoverage[key] = !duplicate && !uncertain[key] && p.CheckedFiles > 0 && p.CheckedFiles == p.TargetFiles &&
			p.MissingFiles == 0 && p.SkippedFiles == 0 && hashes[key] == p.CheckedFiles
	}
}

func (s *snapshot) addSoftware(name, version, purl string) string {
	key := packageKey(purl, name)
	if key != "" {
		evidence := fields{"name": name}
		assign(evidence, "version", version)
		s.add("software", key, "", evidence)
	}
	return key
}

func (s *snapshot) readSoftware(r io.Reader) error {
	var visit func(cdxRecord)
	visit = func(c cdxRecord) {
		for _, p := range c.Properties {
			if p.Name == "koda:asset:evidence:cryptoLibraryObservation" && p.Value == "mapped-executable-segment" {
				return // runtime mapping evidence is not an installed package row
			}
		}
		if (c.Type == "application" || c.Type == "framework" || c.Type == "library" ||
			c.Type == "container" || c.Type == "operating-system" || c.Type == "platform") && c.Name != "" {
			key := s.addSoftware(c.Name, c.Version, c.PURL)
			for _, p := range c.Properties {
				switch p.Name {
				case collect.IntegrityHashProperty:
					s.addFileHash(key, p.Value)
				case collect.IntegrityMissingProperty:
					s.addMissingFile(key, p.Value)
				}
			}
		}
		for _, child := range c.Components {
			visit(child)
		}
	}
	err := readBOM(r, "bomFormat", "CycloneDX", "components", nil, func(c cdxRecord) error {
		visit(c)
		return nil
	})
	s.evidence["software"] = err == nil
	return err
}

type spdxPackage struct {
	SPDXID, Name, VersionInfo, Comment string
	ExternalRefs                       []struct{ ReferenceType, ReferenceLocator string }
	Annotations                        []struct{ Comment string }
}

func (s *snapshot) readSPDX(r io.Reader) error {
	err := readBOM(r, "spdxVersion", "SPDX-2.", "packages", nil, func(p spdxPackage) error {
		if p.Name == "" || strings.HasPrefix(p.SPDXID, "SPDXRef-DocumentRoot-") || strings.HasPrefix(p.Comment, collect.AssetPropertyPrefix) {
			return nil
		}
		purl := ""
		for _, ref := range p.ExternalRefs {
			if ref.ReferenceType == "purl" {
				purl = ref.ReferenceLocator
				break
			}
		}
		key := s.addSoftware(p.Name, p.VersionInfo, purl)
		for _, a := range p.Annotations {
			if value, ok := strings.CutPrefix(a.Comment, collect.IntegrityHashProperty+" "); ok {
				s.addFileHash(key, value)
			}
			if value, ok := strings.CutPrefix(a.Comment, collect.IntegrityMissingProperty+" "); ok {
				s.addMissingFile(key, value)
			}
		}
		return nil
	})
	s.evidence["software"] = err == nil
	return err
}

func (s *snapshot) readAssets(r io.Reader) error {
	var doc struct {
		Schema string
		Assets []model.Asset
	}
	if err := decode(r, &doc); err != nil {
		return err
	}
	if doc.Schema != "koda-asset-observations-v1" {
		return fmt.Errorf("unrecognized asset evidence")
	}
	s.evidence["assets"] = true
	for _, a := range doc.Assets {
		values := fields{}
		assign(values, "vendor", a.Vendor)
		assign(values, "version", a.Version)
		assign(values, "model", a.Model)
		assign(values, "revision", a.Revision)
		if validSHA256(a.SHA256) {
			values["sha256"] = strings.ToLower(a.SHA256)
		}
		switch a.Kind {
		case "device", "device-driver", "firmware":
			for _, field := range []string{"vendorId", "deviceId", "subsystemVendorId", "subsystemDeviceId", "serialSHA256",
				"deviceType", "model", "firmwareVersion", "biosVersion", "runningVersion", "storedVersion", "applicationState",
				"updateState", "partNumber", "capacityMiB", "capacityBytes", "powerCapacityWatts"} {
				assign(values, field, a.Properties[field])
			}
			values["name"] = a.Name
			kind := "device"
			if a.Kind == "firmware" {
				kind = "firmware"
			}
			s.add(kind, a.Name, a.Source, values)
		case "cryptographic-asset":
			var crypto struct {
				AssetType             string
				CertificateProperties struct{ NotValidBefore, NotValidAfter string }
			}
			if len(a.Crypto) > 0 {
				if err := json.Unmarshal(a.Crypto, &crypto); err != nil {
					return fmt.Errorf("invalid cryptographic asset: %w", err)
				}
			}
			if crypto.AssetType == "certificate" || a.Name == "X.509 certificate" {
				assign(values, "notValidBefore", crypto.CertificateProperties.NotValidBefore)
				assign(values, "notValidAfter", crypto.CertificateProperties.NotValidAfter)
				for _, field := range []string{"signatureAlgorithm", "keystoreAliasSHA256", "keystoreEntryType"} {
					assign(values, field, a.Properties[field])
				}
				s.add("certificate", a.Name, a.Source, values)
			}
			if directive := a.Properties["directive"]; directive != "" {
				if value := a.Properties["configuredValue"]; usable(value) {
					values["value"] = value
				}
				s.add("security_configuration", directive, a.Source, values)
			}
		}
	}
	return nil
}

func (s *snapshot) readContext(r io.Reader) error {
	var c model.Context
	if err := decode(r, &c); err != nil {
		return err
	}
	if c.Mode == "" || c.Status == "" {
		return fmt.Errorf("invalid context evidence")
	}
	s.context = &c
	if c.Mode == "disabled" {
		return nil
	}
	for _, x := range c.EnabledServices {
		values := fields{}
		assign(values, "unitFile", x.UnitFile)
		assign(values, "executable", x.Executable)
		assign(values, "activates", x.Activates)
		assign(values, "state", x.State)
		if x.Schedule != nil {
			values["schedule"] = sortedSet(x.Schedule)
		}
		if x.WantedBy != nil {
			values["wantedBy"] = sortedSet(x.WantedBy)
		}
		if x.Listen != nil {
			values["listen"] = sortedSet(x.Listen)
		}
		s.add("service", x.Unit, "", values)
	}
	addSocket := func(socket model.Socket) {
		if socket.Port <= 0 || socket.Port > 65535 || socket.Protocol == "" {
			return
		}
		values := fields{"protocol": socket.Protocol, "address": socket.Address, "port": socket.Port}
		assign(values, "bindScope", socket.BindScope)
		s.add("listening_port", socket.Protocol+":"+socket.Address+":"+strconv.Itoa(socket.Port), "", values)
	}
	for _, p := range c.ProcessLinks {
		for _, socket := range p.ListeningSockets {
			addSocket(socket)
		}
	}
	for _, socket := range c.UnattributedSockets {
		addSocket(socket)
	}
	for _, setting := range c.Settings {
		values := fields{}
		assign(values, "value", setting.Value)
		assign(values, "state", setting.State)
		label := setting.Name
		if setting.Product != "" {
			label = setting.Product + "/" + label
		}
		s.add("security_setting", label, setting.Path, values)
	}
	if usable(c.RunningKernel) {
		s.add("security_setting", "kernel/release", "", fields{"value": c.RunningKernel})
	}
	if c.KernelConfig != nil {
		for name, value := range c.KernelConfig.Options {
			for _, prefix := range []string{"CONFIG_SECURITY", "CONFIG_LOCK_DOWN", "CONFIG_MODULE_SIG", "CONFIG_STRICT_", "CONFIG_HARDENED_", "CONFIG_RANDOMIZE_"} {
				if strings.HasPrefix(name, prefix) && usable(value) {
					s.add("kernel_security_option", name, "", fields{"value": value})
					break
				}
			}
		}
	}
	for _, firewall := range c.Firewall {
		values := fields{"unresolvedRules": firewall.UnresolvedRules}
		if firewall.UnresolvedRules == 0 {
			values["allowedInbound"] = sortedSet(firewall.AllowedInbound)
		}
		assign(values, "defaultInputPolicy", firewall.DefaultInputPolicy)
		assign(values, "state", firewall.State)
		s.add("firewall", firewall.Framework, firewall.Path, values)
	}
	return nil
}

type cdxMetadata struct{ Properties []property }

func (s *snapshot) readModels(r io.Reader) error {
	return readBOM(r, "bomFormat", "CycloneDX", "components", func(metadata cdxMetadata) {
		for _, p := range metadata.Properties {
			s.discovered = s.discovered || p.Name == "koda:domain:discovery" && p.Value == "admitted-local-files"
		}
	}, func(c cdxRecord) error {
		if c.Type != "machine-learning-model" && c.Type != "file" {
			return nil
		}
		values := fields{"name": c.Name}
		assign(values, "version", c.Version)
		category, location, evidence := "model", "", false
		discoveredWeightHash := false
		if c.Type == "file" {
			category = "model_artifact"
		}
		for _, p := range c.Properties {
			key, ok := strings.CutPrefix(p.Name, "koda:domain:")
			if !ok {
				continue
			}
			switch key {
			case "path":
				location = portablePath(p.Value)
			case "artifact-binding":
				if p.Value == "sha256-matched" || p.Value == "sha256-calculated" {
					category, evidence = "explicit_model", true
				}
			case "observation":
				evidence = evidence || p.Value == "local-model-metadata"
			case "weight-digest":
				discoveredWeightHash = discoveredWeightHash || p.Value == "sha256-observed"
			case "format", "artifact-size", "weight-files-referenced", "cache-repository", "tensor-count", "artifact-pickle-safety", "metadata-sha256":
				assign(values, key, p.Value)
			case "manifest:model-layer-sha256":
				if validSHA256(p.Value) {
					appendValue(values, "declaredLayerSha256", strings.ToLower(p.Value))
				}
			default:
				if strings.HasPrefix(key, "config:") {
					appendValue(values, key, p.Value)
				}
			}
		}
		if !evidence {
			return nil
		}
		if category == "explicit_model" || discoveredWeightHash {
			for _, h := range c.Hashes {
				if h.Alg == "SHA-256" && validSHA256(h.Content) {
					appendValue(values, "sha256", strings.ToLower(h.Content))
				}
			}
		}
		s.add(category, c.Name, location, values)
		return nil
	})
}

func appendValue(values fields, key, value string) {
	if usable(value) {
		prior, _ := values[key].([]string)
		values[key] = sortedSet(append(prior, value))
	}
}

func (s *snapshot) readServices(r io.Reader) error {
	return readBOM(r, "bomFormat", "CycloneDX", "services", nil, func(c cdxRecord) error {
		values := fields{"endpoints": sortedSet(c.Endpoints)}
		assign(values, "version", c.Version)
		s.add("declared_service", c.Name, "", values)
		return nil
	})
}

// readBOM decodes selected records one at a time. Other metadata, relationships
// and nested archive graphs are consumed without retaining the entire BOM.
func readBOM[T any](reader io.Reader, formatKey, format, list string, metadata func(cdxMetadata), visit func(T) error) error {
	input := &io.LimitedReader{R: reader, N: maxRecord}
	dec := json.NewDecoder(input)
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return fmt.Errorf("expected a BOM object")
	}
	formatSeen := false
	members := map[string]bool{}
	for dec.More() {
		key, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok || members[name] {
			return fmt.Errorf("invalid or duplicate BOM member")
		}
		members[name] = true
		input.N = maxRecord
		switch name {
		case formatKey:
			var actual string
			if err := dec.Decode(&actual); err != nil {
				return err
			}
			formatSeen = actual == format || formatKey == "spdxVersion" && strings.HasPrefix(actual, format)
		case list:
			t, err := dec.Token()
			if err != nil || t != json.Delim('[') {
				return fmt.Errorf("expected a %s array", list)
			}
			for {
				input.N = maxRecord
				if !dec.More() {
					break
				}
				var row T
				if err := dec.Decode(&row); err != nil {
					return err
				}
				if err := visit(row); err != nil {
					return err
				}
			}
			input.N = maxRecord
			if _, err := dec.Token(); err != nil {
				return err
			}
		default:
			if name == "metadata" && metadata != nil {
				var m cdxMetadata
				if err := dec.Decode(&m); err != nil {
					return err
				}
				metadata(m)
			} else if err := skipValue(dec, input); err != nil {
				return err
			}
		}
		input.N = maxRecord
	}
	if _, err := dec.Token(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF || !formatSeen {
		return fmt.Errorf("invalid BOM format or trailing content")
	}
	return nil
}

func skipValue(d *json.Decoder, input *io.LimitedReader) error {
	depth := 0
	for {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
		input.N = maxRecord
	}
}
