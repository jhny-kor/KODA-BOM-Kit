package collect

import (
	"encoding/json"
	"strings"
	"testing"

	"koda.local/security-sbom-linux/internal/model"
)

func TestStandardizeCycloneDXFillsMinimumElements(t *testing.T) {
	model.SBOMAuthor = "Example Agency"
	defer func() { model.SBOMAuthor = "" }()
	in := `{"metadata":{"component":{"bom-ref":"root","type":"file","name":"local-filesystem"},
	  "tools":{"components":[{"type":"application","author":"anchore","name":"koda-bom","version":"1"}]}},
	 "compositions":[{"aggregate":"incomplete"}],
	 "components":[
	  {"bom-ref":"rpm","type":"library","name":"bash","version":"5","purl":"pkg:rpm/ol/bash@5","publisher":"Oracle America","licenses":[{"license":{"id":"GPL-3.0-or-later"}}]},
	  {"bom-ref":"pkg:deb/debian/zlib@1?package-id=d1&upstream=zlib","type":"library","name":"zlib","version":"1","purl":"pkg:deb/debian/zlib@1"},
	  {"bom-ref":"go","type":"library","name":"m","version":"v1","purl":"pkg:golang/m@v1","properties":[{"name":"syft:metadata:h1Digest","value":"h1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}]},
	  {"bom-ref":"bare","type":"library","name":"x"},
	  {"bom-ref":"board","type":"device","name":"System board","properties":[{"name":"koda:asset:id","value":"board"}]},
	  {"bom-ref":"db","type":"application","name":"database","version":"19","manufacturer":{"name":"Example Corp"},"properties":[{"name":"koda:asset:id","value":"db"}]}],
	 "dependencies":[{"ref":"rpm","dependsOn":["pkg:deb/debian/zlib@1?package-id=d1&upstream=zlib"]}]}`
	// The privacy filter removed this package's maintainer.
	producerWithheld.Store("d1", struct{}{})
	defer producerWithheld.Delete("d1")
	var serial json.RawMessage
	raw, err := standardizeCycloneDX([]byte(in), PhaseOperations, &serial)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Metadata struct {
			Authors    []map[string]string
			Lifecycles []map[string]string
			Tools      struct{ Components []map[string]string }
		}
		Components []struct {
			Ref        string `json:"bom-ref"`
			Supplier   map[string]string
			Hashes     []map[string]string
			Properties []assetProperty
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
		Compositions []struct{ Assemblies []string }
	}
	if err = json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	m := doc.Metadata
	if len(m.Authors) != 1 || m.Authors[0]["name"] != "Example Agency" || m.Lifecycles[0]["phase"] != "operations" || m.Tools.Components[0]["author"] != "" || m.Tools.Components[0]["name"] != "koda-bom" {
		t.Fatalf("metadata %+v", m)
	}
	got := map[string][2]string{}
	for _, c := range doc.Components {
		var state [2]string
		for _, p := range c.Properties {
			switch p.Name {
			case UnknownProperty:
				state[0] = p.Value
			case WithheldProperty:
				state[1] = p.Value
			}
		}
		got[c.Ref] = state
		switch c.Ref {
		case "rpm":
			if c.Supplier["name"] != "Oracle America" {
				t.Fatalf("publisher not recorded as supplier: %+v", c)
			}
		case "go": // a Go h1 digest covers a file list, not an artifact
			if len(c.Hashes) != 0 {
				t.Fatalf("module digest recorded as an artifact hash: %+v", c.Hashes)
			}
		}
	}
	want := map[string][2]string{"rpm": {"hash", ""}, "pkg:deb/debian/zlib@1?package-id=d1&upstream=zlib": {"hash,license", "producer"}, "go": {"producer,hash,license", ""},
		"bare": {"producer,version,identifier,hash,license", ""}, "board": {"", ""},
		"db": {"identifier,hash,license", ""}} // imported software is marked too; its manufacturer is its producer
	for ref, state := range want {
		if got[ref] != state {
			t.Errorf("%s unknown/withheld = %q, want %q", ref, got[ref], state)
		}
	}
	// The deb is a dependency of rpm, so the target depends on the other five only.
	rooted := false
	for _, d := range doc.Dependencies {
		if d.Ref == "root" {
			rooted = strings.Join(d.DependsOn, ",") == "bare,board,db,go,rpm"
		}
	}
	if !rooted || len(doc.Compositions) != 1 || len(doc.Compositions[0].Assemblies) != 1 || doc.Compositions[0].Assemblies[0] != "root" {
		t.Fatalf("root not linked or completeness unscoped: %s", raw)
	}
	// Without --author nothing is invented.
	model.SBOMAuthor = ""
	raw, _ = standardizeCycloneDX([]byte(in), "", new(json.RawMessage))
	var bare struct{ Metadata map[string]json.RawMessage }
	if json.Unmarshal(raw, &bare) != nil || bare.Metadata["authors"] != nil || bare.Metadata["lifecycles"] != nil {
		t.Fatalf("invented metadata: %s", raw)
	}
}

func TestStandardizeSPDXNamesTheAuthorNotAnchore(t *testing.T) {
	in := `{"creationInfo":{"created":"2026-12-13T00:00:00Z","creators":["Organization: Anchore, Inc","Tool: koda-bom-1"]},"documentNamespace":"https://anchore.com/koda-bom/dir/x-1"}`
	read := func() (creators []string, namespace string) {
		raw, err := standardizeSPDX([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			CreationInfo      struct{ Creators []string }
			DocumentNamespace string
		}
		if err = json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		return doc.CreationInfo.Creators, doc.DocumentNamespace
	}
	creators, namespace := read()
	if len(creators) != 1 || creators[0] != "Tool: koda-bom-1" || namespace != "https://spdx.org/spdxdocs/koda-bom/dir/x-1" {
		t.Fatalf("%v %s", creators, namespace)
	}
	model.SBOMAuthor = "Example Agency"
	defer func() { model.SBOMAuthor = "" }()
	if creators, _ = read(); len(creators) != 2 || creators[0] != "Organization: Example Agency" {
		t.Fatalf("%v", creators)
	}
}

func TestHadProducerSeesOnlyRecordedPeople(t *testing.T) {
	type entry struct{ Maintainer, Vendor string }
	if !hadProducer(entry{Maintainer: "someone"}) || !hadProducer(&entry{Maintainer: "someone"}) || hadProducer(entry{Vendor: "Example"}) || hadProducer(nil) {
		t.Fatal("producer detection")
	}
}

func TestCompanionFilesShareOneSerialNumber(t *testing.T) {
	var serial json.RawMessage
	first, err := standardizeCycloneDX([]byte(`{"serialNumber":"urn:uuid:11111111-1111-4111-8111-111111111111"}`), "", &serial)
	if err != nil {
		t.Fatal(err)
	}
	second, err := standardizeCycloneDX([]byte(`{"serialNumber":"urn:uuid:22222222-2222-4222-8222-222222222222"}`), "", &serial)
	if err != nil {
		t.Fatal(err)
	}
	var a, b struct{ SerialNumber string }
	if json.Unmarshal(first, &a) != nil || json.Unmarshal(second, &b) != nil || a.SerialNumber != b.SerialNumber || !strings.HasSuffix(a.SerialNumber, "1111") {
		t.Fatalf("%s %s", a.SerialNumber, b.SerialNumber)
	}
}

func TestPythonObservationStatesSurviveEncoding(t *testing.T) {
	for _, collector := range []string{pythonWheelCollector, pythonSourceCollector} {
		raw := []byte(`{"bom-ref":"p","type":"library","name":"example","version":"1","properties":[{"name":"syft:package:foundBy","value":"` + collector + `"}]}`)
		got, _, err := standardizeComponent(raw)
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]any
		if err := json.Unmarshal(got, &obj); err != nil {
			t.Fatal(err)
		}
		seen := false
		for _, p := range obj["properties"].([]any) {
			v := p.(map[string]any)
			if v["name"] == "koda:component:installation" && v["value"] == "not-established" {
				seen = true
			}
		}
		if !seen {
			t.Fatalf("missing installation observation %s", got)
		}
	}
}
