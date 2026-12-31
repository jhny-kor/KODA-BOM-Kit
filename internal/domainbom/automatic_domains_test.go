package domainbom

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAutomaticServiceIncludesAndApplications(t *testing.T) {
	root := t.TempDir()
	modelFixture(t, root, "etc/nginx/nginx.conf", "http { include /opt/proxy/*.inc; include /outside/missing; }")
	modelFixture(t, root, "opt/proxy/extra.inc", "include /etc/nginx/nginx.conf; server { location / { proxy_pass https://included.invalid/private?token=CANARY; } }")
	modelFixture(t, root, "etc/apache2/httpd.conf", "Include /opt/proxy/apache.fragment\n")
	modelFixture(t, root, "opt/proxy/apache.fragment", "ProxyPass / https://apache.invalid/private\n")
	modelFixture(t, root, "apps/openapi.json", `{"openapi":"3.1.0","info":{"title":"api","version":"1"},"servers":[{"url":"https://api.invalid"}],"paths":{}}`)
	modelFixture(t, root, "apps/settings.env", "PAYMENT_API=https://user:CANARY@payments.invalid/path?token=CANARY\nAPI_TOKEN=https://CANARY.invalid\n")
	d, err := DiscoverServices(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Services) != 4 {
		t.Fatalf("%+v", d)
	}
	raw, _ := json.Marshal(d.Services)
	if strings.Contains(string(raw), "CANARY") || strings.Contains(string(raw), "private") {
		t.Fatal(string(raw))
	}
	codes := map[string]bool{}
	for _, i := range d.Issues {
		codes[i.Code] = true
	}
	if !codes["proxy_include_cycle"] || !codes["proxy_include_unavailable"] {
		t.Fatal(d.Issues)
	}
	docs, err := Generate(context.Background(), Options{SaaS: []string{filepath.Join(root, "apps/openapi.json")}, Include17: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := AddDiscoveredServices(context.Background(), docs, []ServiceDiscovery{d}, true); err != nil {
		t.Fatal(err)
	}
	var merged map[string]any
	json.Unmarshal(docs["saasbom.cdx.json"], &merged)
	if len(merged["services"].([]any)) != 4 {
		t.Fatal("duplicate explicit OpenAPI service")
	}
	d, err = DiscoverServices(context.Background(), testPlan(t, root, []string{"/opt/proxy"}), "")
	if err != nil || len(d.Services) != 2 {
		t.Fatalf("scope escaped: %+v %v", d, err)
	}
}

func TestAutomaticManufacturingEvidence(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"manufacturing.json", "provenance.json", "product.bin"} {
		raw, err := os.ReadFile(fixture(name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	d, err := DiscoverManufacturing(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Formulation) != 2 || len(d.Components) < 3 || len(d.Issues) != 0 {
		t.Fatalf("%+v", d)
	}
	docs := map[string][]byte{}
	if err := AddDiscoveredManufacturing(context.Background(), docs, []ManufacturingDiscovery{d}, true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"mbom.cdx.json", "mbom.cdx-1.7.json"} {
		if !strings.Contains(string(docs[name]), "unverified") {
			t.Fatal(name)
		}
	}
	explicit, err := Generate(context.Background(), Options{Provenance: []ProvenanceInput{{filepath.Join(root, "manufacturing.json"), ""}, {filepath.Join(root, "provenance.json"), filepath.Join(root, "product.bin")}}, Include17: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = AddDiscoveredManufacturing(context.Background(), explicit, []ManufacturingDiscovery{d}, true); err != nil {
		t.Fatal(err)
	}
	var combined map[string]any
	if err = json.Unmarshal(explicit["mbom.cdx.json"], &combined); err != nil {
		t.Fatal(err)
	}
	if len(combined["components"].([]any)) != len(d.Components) || len(combined["formulation"].([]any)) != 2 {
		t.Fatal("duplicate automatic and explicit manufacturing")
	}
	if strings.Contains(string(explicit["mbom.cdx.json"]), "PRIVATE-BUILD-TOKEN") {
		t.Fatal("private source leaked")
	}
	if err := os.WriteFile(filepath.Join(root, "product.bin"), []byte("tampered"), 0600); err != nil {
		t.Fatal(err)
	}
	d, err = DiscoverManufacturing(context.Background(), testPlan(t, root, nil), "")
	if err != nil || len(d.Formulation) != 1 || len(d.Issues) != 1 || d.Issues[0].Code != "manufacturing_subject_unverified" {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestServiceBudgetsAndRelativeIncludes(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 1100; i++ {
		modelFixture(t, root, fmt.Sprintf("aaa/%04d/config.json", i), `{"ordinary":"application"}`)
	}
	modelFixture(t, root, "etc/nginx/nginx.conf", "http { include conf.d/*.inc; }")
	modelFixture(t, root, "etc/nginx/conf.d/first.inc", "include parts/backend.inc;")
	modelFixture(t, root, "etc/nginx/parts/backend.inc", "server {location / {proxy_pass https://nginx.invalid;}}")
	modelFixture(t, root, "etc/apache2/apache2.conf", "ServerRoot /opt/apache\nInclude pieces/*.inc\n")
	modelFixture(t, root, "opt/apache/pieces/start.inc", "Include backend.inc\n")
	modelFixture(t, root, "opt/apache/backend.inc", "ProxyPass / https://apache.invalid\n")
	modelFixture(t, root, "zzz/openapi.json", `{"openapi":"3.1.0","info":{"title":"API"},"servers":[{"url":"https://api.invalid"}],"paths":{}}`)
	modelFixture(t, root, "zzz/settings.env", "PAYMENT_API=https://payments.invalid\n")
	d, err := DiscoverServices(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Services) != 4 {
		t.Fatalf("%+v", d)
	}
	saw := false
	for _, i := range d.Issues {
		if i.Code == "application_configuration_limit" {
			saw = true
		}
	}
	if !saw {
		t.Fatal("missing generic application budget diagnostic")
	}
}

func TestServiceSensitiveNestedSettings(t *testing.T) {
	root := t.TempDir()
	modelFixture(t, root, "apps/settings.json", `{"credentials":{"apiUrl":"https://CREDENTIALCANARY.invalid"},"password":{"URL":"https://PASSWORDCANARY.invalid"},"tokens":{"endpoint":"https://TOKENCANARY.invalid"},"api_key":{"endpoint":"https://KEYCANARY.invalid"},"ordinary":{"endpoint":"https://user:VALUECANARY@public.invalid/PRIVATEPATH?token=QUERYCANARY"},"noturl":{"api":"plain-canary"},"foo_url":"plain-canary"}`)
	modelFixture(t, root, "apps/.env", "API_TOKEN_URL=https://TOKENCANARY.invalid\nURL=plain-canary\nAPI_URL=https://user:VALUECANARY@env.invalid/PRIVATEPATH?token=QUERYCANARY\n")
	d, err := DiscoverServices(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Services) != 2 {
		t.Fatalf("%+v", d)
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), "CANARY") || strings.Contains(string(raw), "plain-canary") || strings.Contains(string(raw), "PRIVATEPATH") {
		t.Fatal(string(raw))
	}
}

func TestServiceIncludeBudgetAndCancellation(t *testing.T) {
	root := t.TempDir()
	modelFixture(t, root, "etc/nginx/nginx.conf", strings.Repeat("include /missing/*.inc;\n", 2100))
	d, err := DiscoverServices(context.Background(), testPlan(t, root, nil), "")
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Issues) > 100 {
		t.Fatal("unbounded diagnostics")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := DiscoverServices(ctx, testPlan(t, root, nil), ""); err == nil {
		t.Fatal("cancel ignored")
	}
}
