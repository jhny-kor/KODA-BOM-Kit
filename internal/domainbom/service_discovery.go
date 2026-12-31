package domainbom

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

// ServiceDiscovery holds backend services declared by local reverse proxies
// and load balancers. Declarations show intended routing; whether a backend
// is reachable or in use needs runtime evidence such as OBOM connections.
type ServiceDiscovery struct {
	Services []map[string]any
	Issues   []model.Issue
}

const (
	maxProxyFiles    = 1000
	maxProxyServices = 2000
	maxProxyBytes    = 1 << 20
)

type declaredBackend struct {
	consumer, name string
	endpoints      map[string]bool
	declaredAt     map[string]bool
}

type proxyScanner struct {
	ctx      context.Context
	plan     localfs.Plan
	scope    string
	backends map[string]*declaredBackend
	// nginx upstream and Apache balancer groups by name, resolved after all files are read.
	groups map[string]map[string]bool
	// Proxy targets that may name a group: consumer, group name, declaration.
	references []struct{ consumer, scheme, name, at string }
	issues     []model.Issue
	declared   []object
}

func proxyConsumer(p string) string {
	base := path.Base(p)
	switch {
	case strings.HasPrefix(p, "etc/nginx/") || strings.HasPrefix(p, "usr/local/nginx/conf/") || strings.HasPrefix(p, "usr/local/openresty/nginx/conf/"):
		if strings.HasSuffix(base, ".conf") || strings.Contains(p, "/sites-enabled/") {
			return "nginx"
		}
	case strings.HasPrefix(p, "etc/httpd/") || strings.HasPrefix(p, "etc/apache2/"):
		if strings.HasSuffix(base, ".conf") || strings.Contains(p, "/sites-enabled/") {
			return "apache"
		}
	case p == "etc/haproxy/haproxy.cfg" || strings.HasPrefix(p, "etc/haproxy/conf.d/") && strings.HasSuffix(base, ".cfg"):
		return "haproxy"
	}
	return ""
}

// DiscoverServices reads proxy and load balancer configuration admitted by plan.
func DiscoverServices(ctx context.Context, plan localfs.Plan, scope string) (ServiceDiscovery, error) {
	return discoverServices(ctx, plan, scope, "")
}

// DiscoverProxyDirectory accepts a plan rooted at a single native server's
// configuration directory, rather than at a Linux filesystem root.
func DiscoverProxyDirectory(ctx context.Context, plan localfs.Plan, scope, consumer string) (ServiceDiscovery, error) {
	switch consumer {
	case "apache", "nginx", "haproxy":
		return discoverServices(ctx, plan, scope, consumer)
	default:
		return ServiceDiscovery{}, fmt.Errorf("unsupported proxy provider")
	}
}

func discoverServices(ctx context.Context, plan localfs.Plan, scope, provider string) (ServiceDiscovery, error) {
	root, err := plan.OpenRoot()
	if err != nil {
		return ServiceDiscovery{}, err
	}
	defer root.Close()
	s := proxyScanner{ctx: ctx, plan: plan, scope: scope, backends: map[string]*declaredBackend{}, groups: map[string]map[string]bool{}}
	candidates := append(append([]string{}, plan.Paths...), plan.IndexedLinks()...)
	sort.Strings(candidates)
	linked := plan.LinkTargets()
	prefix := ""
	if provider != "" {
		folder := provider
		if provider == "apache" {
			folder = "httpd"
		}
		prefix = "etc/" + folder + "/"
	}
	files, applications, openAPIs, matchChecks, includes := 0, 0, 0, 0, 0
	enablementReported := false
	seen, active := map[string]bool{}, map[string]bool{}
	admitted := map[string]bool{}
	for _, p := range candidates {
		admitted[p] = true
	}
	var inspect func(string, string, string, int)
	inspect = func(p, consumer, includeRoot string, depth int) {
		if ctx.Err() != nil {
			return
		}
		key := consumer + "\x00" + p
		if active[key] {
			s.issue(p, "proxy_include_cycle")
			return
		}
		if seen[key] {
			return
		}
		if depth > 16 {
			s.issue(p, "proxy_include_depth")
			return
		}
		if !admitted[p] || plan.ExcludesPath(p) {
			s.issue(p, "proxy_include_unavailable")
			return
		}
		seen[key] = true
		active[key] = true
		defer delete(active, key)
		if consumer == "application" {
			if isOpenAPI(p) {
				openAPIs++
				if openAPIs > 256 {
					s.issue(p, "openapi_configuration_limit")
					return
				}
			} else {
				applications++
				if applications > 1000 {
					s.issue(p, "application_configuration_limit")
					return
				}
			}
		} else {
			files++
			if files > maxProxyFiles {
				s.issue(p, "proxy_configuration_limit")
				return
			}
		}

		f, st, err := plan.OpenIndexedRegular(root, p)
		if err != nil {
			s.issue(p, "proxy_configuration_unreadable")
			return
		}
		data, err := io.ReadAll(io.LimitReader(&contextReader{ctx, f}, maxProxyBytes+1))
		f.Close()
		if err != nil || st.Size() > maxProxyBytes || len(data) > maxProxyBytes {
			s.issue(p, "proxy_configuration_unreadable")
			return
		}
		if consumer == "apache" {
			for _, line := range strings.Split(string(data), "\n") {
				words := strings.Fields(line)
				if len(words) == 2 && strings.EqualFold(words[0], "ServerRoot") {
					v := strings.Trim(words[1], "\"'")
					if path.IsAbs(v) {
						includeRoot = strings.TrimPrefix(path.Clean(v), "/")
					} else {
						includeRoot = path.Join(includeRoot, v)
					}
				}
			}
		}
		include := func(pattern string, optional bool) {
			includes++
			if includes > 2000 {
				s.issue(p, "proxy_include_limit")
				return
			}
			if len(pattern) > 1024 || strings.ContainsAny(pattern, "$%{}\x00") {
				s.issue(p, "proxy_include_unresolved")
				return
			}
			pattern = path.Clean(pattern)
			if strings.HasPrefix(pattern, "/") {
				pattern = strings.TrimPrefix(pattern, "/")
			} else {
				pattern = path.Join(includeRoot, pattern)
			}
			if pattern == ".." || strings.HasPrefix(pattern, "../") {
				s.issue(p, "proxy_include_unavailable")
				return
			}
			if !strings.ContainsAny(pattern, "*?[") {
				if admitted[pattern] && !plan.ExcludesPath(pattern) {
					inspect(pattern, consumer, includeRoot, depth+1)
				} else if !optional {
					s.issue(p, "proxy_include_unavailable")
				}
				return
			}
			matched := false
			for _, candidate := range candidates {
				if ctx.Err() != nil {
					return
				}
				matchChecks++
				if matchChecks > 200000 {
					s.issue(p, "proxy_include_match_limit")
					return
				}
				ok, err := doublestar.Match(pattern, candidate)
				if err != nil {
					s.issue(p, "proxy_include_unresolved")
					return
				}
				if ok && !plan.ExcludesPath(candidate) {
					matched = true
					inspect(candidate, consumer, includeRoot, depth+1)
				}
			}
			if !matched && !optional {
				s.issue(p, "proxy_include_unavailable")
			}
		}

		switch consumer {
		case "nginx":
			s.nginx(p, string(data))
			statements(string(data), func(words []string, term byte, line int) {
				if term == ';' && len(words) == 2 && words[0] == "include" {
					include(words[1], false)
				}
			})
		case "apache":
			s.apache(p, string(data))
			for _, line := range strings.Split(string(data), "\n") {
				words := strings.Fields(line)
				if len(words) == 2 && (strings.EqualFold(words[0], "Include") || strings.EqualFold(words[0], "IncludeOptional")) {
					include(strings.Trim(words[1], "\"'"), strings.EqualFold(words[0], "IncludeOptional"))
				}
			}
		case "haproxy":
			s.haproxy(p, string(data))
		case "application":
			s.application(p, data)
		}
	}
	// Read proxy declarations before unrelated application JSON can consume a budget.
	sort.SliceStable(candidates, func(i, j int) bool { return proxyMain(candidates[i]) && !proxyMain(candidates[j]) })
	for _, p := range candidates {
		if err := ctx.Err(); err != nil {
			return ServiceDiscovery{}, err
		}
		consumer := proxyConsumer(prefix + p)
		if consumer == "" {
			continue
		}
		read, unresolved := plan.DebianAvailable(p, linked)
		if !read {
			continue
		}
		if unresolved && !enablementReported {
			s.issue(p, "config_enablement_unresolved")
			enablementReported = true
		}
		base := proxyRoot(prefix+p, consumer)
		if provider != "" {
			base = "."
		}
		inspect(p, consumer, base, 0)
	}
	if provider == "" {
		// OpenAPI has its own budget. Named application settings precede generic JSON.
		for pass := 0; pass < 3; pass++ {
			for _, p := range candidates {
				if err := ctx.Err(); err != nil {
					return ServiceDiscovery{}, err
				}
				if !applicationConfig(p) {
					continue
				}
				class := 1
				if isOpenAPI(p) {
					class = 0
				} else if path.Base(p) == "config.json" {
					class = 2
				}
				if class == pass {
					inspect(p, "application", ".", 0)
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return ServiceDiscovery{}, err
	}
	for _, r := range s.references {
		if members, ok := s.groups[r.consumer+"\x00"+r.name]; ok {
			for m := range members {
				if !strings.Contains(m, "://") {
					m = endpoint(r.scheme, m) // nginx upstream servers take the proxy_pass scheme
				}
				s.add(r.consumer, r.name, m, r.at)
			}
			if len(members) == 0 {
				s.add(r.consumer, r.name, "", r.at)
			}
		} else {
			s.add(r.consumer, r.name, endpoint(r.scheme, r.name), r.at)
		}
	}
	return ServiceDiscovery{Services: append(s.objects(), s.declared...), Issues: s.issues}, nil
}

func (s *proxyScanner) issue(p, code string) {
	if len(s.issues) < 100 {
		s.issues = append(s.issues, model.Issue{Collector: "service-discovery", Target: s.scope, Status: "incomplete", Code: code, Path: p, Message: "proxy configuration could not be inspected completely"})
	}
}

func (s *proxyScanner) location(p string, line int) string {
	at := p + ":" + strconv.Itoa(line)
	if s.scope != "" {
		at = s.scope + "/" + at
	}
	return at
}

func (s *proxyScanner) add(consumer, name, ep, at string) {
	key := consumer + "\x00" + name
	b := s.backends[key]
	if b == nil {
		if len(s.backends) >= maxProxyServices {
			return
		}
		b = &declaredBackend{consumer: consumer, name: name, endpoints: map[string]bool{}, declaredAt: map[string]bool{}}
		s.backends[key] = b
	}
	if ep != "" {
		b.endpoints[ep] = true
	}
	b.declaredAt[at] = true
}

func (s *proxyScanner) member(consumer, group, hostport string) {
	key := consumer + "\x00" + group
	if s.groups[key] == nil {
		s.groups[key] = map[string]bool{}
	}
	if hostport != "" {
		s.groups[key][hostport] = true
	}
}

// target splits a proxy URL into scheme and host[:port]. Paths, queries and
// credentials are dropped; variables and unix sockets are unresolved.
func target(raw, defaultScheme string) (scheme, hostport string, ok bool) {
	if strings.ContainsAny(raw, "$%{}") {
		return "", "", false
	}
	if !strings.Contains(raw, "://") {
		raw = defaultScheme + "://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || strings.HasPrefix(u.Host, "unix:") || !textOK(u.Host, true) {
		return "", "", false
	}
	return strings.ToLower(u.Scheme), strings.ToLower(u.Host), true
}

func endpoint(scheme, hostport string) string { return scheme + "://" + hostport }

// statements splits nginx configuration into ';', '{' and '}' terminated
// statements with the line each starts on. Quoted strings are kept literal.
func statements(data string, visit func(words []string, term byte, line int)) {
	var words []string
	var token strings.Builder
	var quote byte
	line, start := 1, 1
	flush := func() {
		if token.Len() > 0 {
			if len(words) == 0 {
				start = line
			}
			words = append(words, token.String())
			token.Reset()
		}
	}
	for i := 0; i < len(data); i++ {
		c := data[i]
		if c == '\n' {
			line++
		}
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				token.WriteByte(c)
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			flush()
			for i < len(data) && data[i] != '\n' {
				i++
			}
			line++
		case c == ';' || c == '{' || c == '}':
			flush()
			visit(words, c, start)
			words = nil
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			flush()
		default:
			token.WriteByte(c)
		}
	}
}

func (s *proxyScanner) nginx(p, data string) {
	var stack []string
	statements(data, func(words []string, term byte, line int) {
		switch term {
		case '{':
			name := ""
			if len(words) == 2 && words[0] == "upstream" {
				name = strings.ToLower(words[1]) // nginx matches upstream names case-insensitively
				s.member("nginx", name, "")
			}
			stack = append(stack, name)
			return
		case '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			return
		}
		if len(words) < 2 {
			return
		}
		upstream := ""
		if len(stack) > 0 {
			upstream = stack[len(stack)-1]
		}
		switch {
		case upstream != "" && words[0] == "server":
			if _, hostport, ok := target(words[1], "tcp"); ok {
				s.member("nginx", upstream, hostport)
			}
		case words[0] == "proxy_pass" || words[0] == "grpc_pass":
			defaultScheme := "http"
			if words[0] == "grpc_pass" {
				defaultScheme = "grpc"
			}
			scheme, hostport, ok := target(words[1], defaultScheme)
			if !ok {
				s.issue(p, "proxy_target_unresolved")
				return
			}
			s.references = append(s.references, struct{ consumer, scheme, name, at string }{"nginx", scheme, hostport, s.location(p, line)})
		}
	})
}

func (s *proxyScanner) apache(p, data string) {
	balancer := ""
	for i, raw := range strings.Split(data, "\n") {
		fields := strings.Fields(strings.TrimSpace(raw))
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		directive := strings.ToLower(strings.Trim(fields[0], "<>"))
		if directive == "proxy" && len(fields) >= 2 && strings.HasPrefix(fields[0], "<") {
			if _, name, ok := target(strings.Trim(strings.TrimSuffix(fields[1], ">"), `"`), "http"); ok && strings.HasPrefix(strings.ToLower(strings.Trim(fields[1], `"`)), "balancer://") {
				balancer = name
				s.member("apache", name, "")
			}
			continue
		}
		if strings.HasPrefix(fields[0], "</") && strings.EqualFold(fields[0], "</Proxy>") {
			balancer = ""
			continue
		}
		switch directive {
		case "balancermember":
			if balancer != "" && len(fields) >= 2 {
				if scheme, hostport, ok := target(strings.Trim(fields[1], `"`), "http"); ok {
					s.member("apache", balancer, endpoint(scheme, hostport))
				}
			}
		case "proxypass", "proxypassmatch":
			for _, f := range fields[1:] {
				f = strings.Trim(f, `"`)
				if !strings.Contains(f, "://") {
					continue
				}
				scheme, hostport, ok := target(f, "http")
				if !ok {
					s.issue(p, "proxy_target_unresolved")
					break
				}
				if scheme == "balancer" {
					s.references = append(s.references, struct{ consumer, scheme, name, at string }{"apache", "http", hostport, s.location(p, i+1)})
				} else {
					s.add("apache", hostport, endpoint(scheme, hostport), s.location(p, i+1))
				}
				break
			}
		}
	}
}

func (s *proxyScanner) haproxy(p, data string) {
	section := ""
	for i, raw := range strings.Split(data, "\n") {
		line, _, _ := strings.Cut(raw, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "backend", "listen", "frontend", "defaults", "global", "resolvers", "peers", "userlist", "cache", "program", "mailers", "ring", "log-forward", "http-errors", "crt-store", "traces":
			section = ""
			if (fields[0] == "backend" || fields[0] == "listen") && len(fields) >= 2 {
				section = fields[1]
			}
			continue
		}
		if section == "" || fields[0] != "server" || len(fields) < 3 {
			continue
		}
		addr := fields[2]
		if strings.HasPrefix(addr, "/") || strings.HasPrefix(addr, "unix@") || strings.HasPrefix(addr, "abns@") {
			continue
		}
		addr = strings.TrimPrefix(strings.TrimPrefix(addr, "ipv4@"), "ipv6@")
		if host, port, err := net.SplitHostPort(addr); err == nil && port == "" {
			addr = host
		}
		if _, hostport, ok := target(addr, "tcp"); ok {
			s.add("haproxy", section, endpoint("tcp", hostport), s.location(p, i+1))
		}
	}
}

func (s *proxyScanner) objects() []object {
	keys := make([]string, 0, len(s.backends))
	for k := range s.backends {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []object
	for _, k := range keys {
		b := s.backends[k]
		props := []property{prop("observation", "declared-service-endpoint"), prop("verification", "unverified"), prop("consumer", b.consumer), prop("runtime-state", "not-observed")}
		for _, at := range sortedSet(b.declaredAt) {
			props = append(props, prop("declared-at", at))
		}
		item := object{"bom-ref": ref("proxy-backend", s.scope, b.consumer, b.name), "name": b.name, "properties": props}
		if eps := sortedSet(b.endpoints); len(eps) > 0 {
			item["endpoints"] = eps
		}
		out = append(out, item)
	}
	return out
}

func sortedSet(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func applicationConfig(p string) bool {
	b := strings.ToLower(path.Base(p))
	return strings.HasPrefix(b, "openapi.") || strings.HasPrefix(b, "swagger.") || b == ".env" || strings.HasSuffix(b, ".env") || b == "application.properties" || b == "appsettings.json" || b == "settings.json" || b == "config.json"
}
func (s *proxyScanner) application(p string, data []byte) {
	add := func(value string, line int) {
		scheme, host, ok := target(value, "https")
		if !ok || !(scheme == "http" || scheme == "https" || scheme == "grpc" || scheme == "grpcs") {
			return
		}
		s.add("application", host, endpoint(scheme, host), s.location(p, line))
	}
	base := strings.ToLower(path.Base(p))
	if strings.HasPrefix(base, "openapi.") || strings.HasPrefix(base, "swagger.") {
		raw := data
		if trimmed := bytes.TrimSpace(raw); len(trimmed) > 0 && trimmed[0] != '{' {
			var err error
			raw, err = yamlJSON(raw)
			if err != nil {
				s.issue(p, "openapi_unreadable")
				return
			}
		}
		if uniqueJSON(raw) != nil {
			s.issue(p, "openapi_unreadable")
			return
		}
		var api struct{ OpenAPI string }
		if json.Unmarshal(raw, &api) != nil || !strings.HasPrefix(api.OpenAPI, "3.") {
			return
		}
		services, err := openAPI(raw)
		if err != nil {
			s.issue(p, "openapi_unreadable")
			return
		}
		sum := sha256.Sum256(data)
		for _, service := range services {
			item := object{"bom-ref": ref("service", hex.EncodeToString(sum[:]), service.ID), "name": service.Name, "properties": []property{prop("source-sha256", hex.EncodeToString(sum[:])), prop("observation", "declared-service"), prop("verification", "unverified")}}
			if service.Version != "" {
				item["version"] = service.Version
			}
			var endpoints []string
			for _, ep := range service.Endpoints {
				scheme, host, ok := target(ep, "https")
				if ok {
					endpoints = append(endpoints, endpoint(scheme, host))
				}
			}
			if len(endpoints) > 0 {
				item["endpoints"] = endpoints
			}
			if service.Authenticated != nil {
				item["authenticated"] = *service.Authenticated
			}
			s.declared = append(s.declared, item)
		}
		return
	}
	keyAllowed := func(key string) bool {
		key = strings.ToLower(key)
		return !sensitiveServiceKey(key) && (strings.Contains(key, "url") || strings.Contains(key, "endpoint") || strings.HasSuffix(key, "api"))
	}
	if strings.HasSuffix(base, ".json") {
		if uniqueJSON(data) != nil {
			return
		}
		var obj any
		if json.Unmarshal(data, &obj) != nil {
			return
		}
		var walk func(any, int)
		walk = func(v any, depth int) {
			if depth > 8 || s.ctx.Err() != nil {
				return
			}
			if m, ok := v.(map[string]any); ok {
				for k, val := range m {
					if sensitiveServiceKey(k) {
						continue
					}
					if text, ok := val.(string); ok && keyAllowed(k) && strings.Contains(text, "://") {
						add(text, 1)
					} else {
						walk(val, depth+1)
					}
				}
			}
		}
		walk(obj, 0)
		return
	}
	for i, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
		v = strings.Trim(strings.TrimSpace(v), "\"'")
		if ok && keyAllowed(strings.TrimSpace(k)) && strings.Contains(v, "://") {
			add(v, i+1)
		}
	}
}

func isOpenAPI(p string) bool {
	b := strings.ToLower(path.Base(p))
	return strings.HasPrefix(b, "openapi.") || strings.HasPrefix(b, "swagger.")
}
func proxyMain(p string) bool {
	b := path.Base(p)
	return b == "nginx.conf" || b == "httpd.conf" || b == "apache2.conf"
}
func proxyRoot(p, consumer string) string {
	for _, root := range []string{"etc/nginx", "usr/local/nginx/conf", "usr/local/openresty/nginx/conf", "etc/apache2", "etc/httpd"} {
		if strings.HasPrefix(p, root+"/") {
			return root
		}
	}
	return path.Dir(p)
}
func sensitiveServiceKey(key string) bool {
	key = strings.ToLower(key)
	for _, word := range []string{"secret", "password", "passwd", "token", "credential", "authorization", "apikey", "api_key", "private"} {
		if strings.Contains(key, word) {
			return true
		}
	}
	return false
}
