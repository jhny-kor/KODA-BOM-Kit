package domainbom

import (
	"bytes"
	"encoding/xml"
	"io"
	"strings"
)

// DiscoverIIS reads only inbound URL Rewrite declarations. IIS configuration
// may also contain credentials, connection strings and authentication headers.
func DiscoverIIS(data []byte, scope string) ServiceDiscovery {
	s := proxyScanner{scope: scope, backends: map[string]*declaredBackend{}}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	var stack []string
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil || len(stack) > 64 {
			s.issue("iis", "proxy_configuration_unreadable")
			return ServiceDiscovery{Issues: s.issues}
		}
		switch node := token.(type) {
		case xml.StartElement:
			stack = append(stack, node.Name.Local)
			if node.Name.Local != "action" || len(stack) < 4 {
				continue
			}
			parent := stack[len(stack)-4:]
			if parent[0] != "rewrite" || (parent[1] != "rules" && parent[1] != "globalRules") || parent[2] != "rule" {
				continue
			}
			var kind, raw string
			for _, a := range node.Attr {
				switch a.Name.Local {
				case "type":
					kind = a.Value
				case "url":
					raw = a.Value
				}
			}
			if !strings.EqualFold(kind, "rewrite") {
				continue
			}
			scheme, rest, ok := strings.Cut(raw, "://")
			if !ok || (scheme != "http" && scheme != "https") {
				continue
			}
			// Placeholders in a suffix such as /{R:1} don't change a literal authority.
			if i := strings.IndexAny(rest, "/?#"); i >= 0 {
				rest = rest[:i]
			}
			if _, host, ok := target(scheme+"://"+rest, scheme); ok {
				line, _ := decoder.InputPos()
				s.add("iis", host, endpoint(scheme, host), s.location("iis", line))
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		}
	}
	return ServiceDiscovery{Services: s.objects(), Issues: s.issues}
}
