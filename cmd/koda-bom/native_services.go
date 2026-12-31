package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

type proxyLocation struct{ provider, scope, path string }

func nativeProxyLocations() []proxyLocation {
	var roots []proxyLocation
	switch runtime.GOOS {
	case "darwin":
		roots = append(roots, proxyLocation{"apache", "system-apache", "/private/etc/apache2"})
		for _, prefix := range []struct{ label, path string }{{"homebrew", "/opt/homebrew/etc"}, {"local", "/usr/local/etc"}, {"macports", "/opt/local/etc"}} {
			for _, folder := range []string{"nginx", "httpd", "haproxy"} {
				provider := folder
				if folder == "httpd" {
					provider = "apache"
				}
				roots = append(roots, proxyLocation{provider, prefix.label + "-" + folder, filepath.Join(prefix.path, folder)})
			}
		}
	case "windows":
		if win := os.Getenv("SystemRoot"); filepath.IsAbs(win) {
			drive := filepath.VolumeName(win) + string(filepath.Separator)
			roots = append(roots, proxyLocation{"iis", "iis-global", filepath.Join(win, "System32", "inetsrv", "config", "applicationHost.config")},
				proxyLocation{"iis", "iis-default", filepath.Join(drive, "inetpub", "wwwroot", "web.config")},
				proxyLocation{"apache", "apache24", filepath.Join(drive, "Apache24", "conf")},
				proxyLocation{"apache", "xampp", filepath.Join(drive, "xampp", "apache", "conf")},
				proxyLocation{"nginx", "nginx", filepath.Join(drive, "nginx", "conf")})
		}
		if pf := os.Getenv("ProgramFiles"); filepath.IsAbs(pf) {
			roots = append(roots, proxyLocation{"apache", "program-apache", filepath.Join(pf, "Apache24", "conf")},
				proxyLocation{"nginx", "program-nginx", filepath.Join(pf, "nginx", "conf")})
		}
	}
	return roots
}

func discoverNativeServices(ctx context.Context, docs map[string][]byte, dual bool) ([]model.Issue, error) {
	return collectProxyLocations(ctx, docs, dual, nativeProxyLocations())
}

func collectProxyLocations(ctx context.Context, docs map[string][]byte, dual bool, roots []proxyLocation) ([]model.Issue, error) {
	var found []domainbom.ServiceDiscovery
	var issues []model.Issue
	for _, source := range roots {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		discovery, err := source.read(ctx)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			discovery = domainbom.ServiceDiscovery{Issues: []model.Issue{{Collector: "service-discovery", Target: source.scope, Status: "incomplete", Code: "proxy_configuration_unreadable", Message: "Native proxy configuration was inaccessible or exceeded collection limits"}}}
		}
		issues = append(issues, discovery.Issues...)
		found = append(found, discovery)
	}
	return issues, domainbom.AddDiscoveredServices(ctx, docs, found, dual)
}

func (p proxyLocation) read(ctx context.Context) (domainbom.ServiceDiscovery, error) {
	var empty domainbom.ServiceDiscovery
	path, err := localfs.ResolveLocal(p.path)
	if err != nil {
		return empty, err
	}
	if path != filepath.Clean(p.path) && !(runtime.GOOS == "windows" && strings.EqualFold(path, p.path)) {
		return empty, os.ErrPermission
	}
	info, err := os.Lstat(path)
	if err != nil {
		return empty, err
	}
	if p.provider == "iis" {
		const limit = 1 << 20
		if !info.Mode().IsRegular() || info.Size() > limit {
			return empty, os.ErrInvalid
		}
		root, err := os.OpenRoot(filepath.Dir(path))
		if err != nil {
			return empty, err
		}
		defer root.Close()
		file, _, err := localfs.OpenRegularEvidence(root, filepath.Base(path))
		if err != nil {
			return empty, err
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, limit+1))
		if err != nil || len(data) > limit {
			return empty, os.ErrInvalid
		}
		return domainbom.DiscoverIIS(data, p.scope), nil
	}
	plan, err := localfs.BuildWithOptions(ctx, path, nil, localfs.Options{MaxFiles: 4096})
	if err != nil {
		return empty, err
	}
	result, err := domainbom.DiscoverProxyDirectory(ctx, plan, p.scope, p.provider)
	if len(plan.Issues) > 0 {
		result.Issues = append(result.Issues, model.Issue{Collector: "service-discovery", Target: p.scope, Status: "incomplete", Code: "proxy_configuration_partial", Message: "Some proxy configuration files were not readable"})
	}
	return result, err
}
