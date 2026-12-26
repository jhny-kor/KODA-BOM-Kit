package hostcontext

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTLSSelectorUsesExplicitDaemonConfigurationOnly(t *testing.T) {
	got := declaredTLSConfig([]string{`/usr/sbin/nginx -g 'env PRIVATE_TOKEN=secret-value;' -c "/etc/nginx/selected.conf"`}, "usr/sbin/nginx")
	if got == nil || got.Path != "etc/nginx/selected.conf" || got.Consumer != "nginx" {
		t.Fatalf("explicit unit selector missing: %+v", got)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "secret-value") {
		t.Fatalf("raw launch argument retained: %s", raw)
	}
	for _, args := range []struct{ raw, executable string }{
		{"nginx: master process nginx -c /etc/nginx/selected.conf", "usr/sbin/nginx"},
		{"wrapper\x00-c\x00/etc/nginx/selected.conf", "usr/bin/wrapper"},
		{"nginx\x00-c\x00/etc/nginx/default.conf\x00-c\x00/etc/nginx/selected.conf", "usr/sbin/nginx"},
		{"nginx\x00-g\x00-c\x00/etc/nginx/selected.conf", "usr/sbin/nginx"},
		{"httpd\x00-f\x00/etc/apache2/../other.conf", "usr/sbin/httpd"},
		{"nginx\x00-c\x00$NGINX_CONF", "usr/sbin/nginx"},
	} {
		if got := runtimeTLSConfig(args.raw, args.executable); got != nil {
			t.Errorf("unproven selector accepted for %s: %+v", args.executable, got)
		}
	}
	if got := runtimeTLSConfig("httpd\x00-DFOREGROUND\x00-f\x00/etc/httpd/secure.conf\x00", "usr/sbin/httpd"); got == nil || got.Path != "etc/httpd/secure.conf" {
		t.Fatalf("explicit Apache selector missing: %+v", got)
	}
}
