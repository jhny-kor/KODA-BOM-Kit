package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeProxyEvidence(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	locations := []proxyLocation{}
	for _, tc := range []struct{ provider, file, body string }{
		{"nginx", "nginx.conf", "location / { proxy_pass https://user:SECRET@nginx.example.invalid/path?q=SECRET; }"},
		{"apache", "httpd.conf", "ProxyPass / http://httpd.example.invalid:80/SECRET\n"},
		{"haproxy", "haproxy.cfg", "backend api\n server one haproxy.example.invalid:4443 check\n"},
		{"iis", "web.config", `<configuration><system.webServer><rewrite><rules><rule name="SECRET"><action type="Rewrite" url="https://user:SECRET@iis.example.invalid/{R:1}?key=SECRET"/></rule><rule><action type="Redirect" url="https://SECRET.invalid/"/></rule><rule><action type="Rewrite" url="http://{HTTP_HOST}/"/></rule></rules></rewrite></system.webServer></configuration>`},
	} {
		path := filepath.Join(dir, tc.provider)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(path, tc.file)
		if err := os.WriteFile(file, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		if tc.provider == "iis" {
			path = file
		}
		locations = append(locations, proxyLocation{tc.provider, "test-" + tc.provider, path})
	}
	docs := map[string][]byte{}
	issues, err := collectProxyLocations(context.Background(), docs, true, locations)
	if err != nil || len(issues) > 0 {
		t.Fatal(err, issues)
	}
	for _, name := range []string{"saasbom.cdx.json", "saasbom.cdx-1.7.json"} {
		var doc struct {
			Services []struct{ Endpoints []string }
		}
		raw := docs[name]
		if json.Unmarshal(raw, &doc) != nil || len(doc.Services) != 4 || strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), dir) {
			t.Fatalf("%s invalid service collection (%d services)", name, len(doc.Services))
		}
		for _, host := range []string{"nginx", "httpd", "haproxy", "iis"} {
			if !strings.Contains(string(raw), host+".example.invalid") {
				t.Fatalf("missing %s", host)
			}
		}
	}
	if err := os.WriteFile(locations[3].path, []byte("<broken>"), 0600); err != nil {
		t.Fatal(err)
	}
	issues, err = collectProxyLocations(context.Background(), map[string][]byte{}, false, locations)
	if err != nil || len(issues) != 1 {
		t.Fatalf("expected partial result, got %v %v", issues, err)
	}
}
