package collect

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"koda.local/security-sbom-linux/internal/localfs"
)

func TestVerifyPackageFiles(t *testing.T) {
	root := t.TempDir()
	put := func(p, s string) {
		t.Helper()
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0755); err != nil {
			t.Fatal(err)
		}
	}
	md5hex := func(s string) string { h := md5.Sum([]byte(s)); return hex.EncodeToString(h[:]) }
	sha256hex := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	q1 := func(s string) string { h := sha1.Sum([]byte(s)); return "Q1" + base64.StdEncoding.EncodeToString(h[:]) }
	put("usr/bin/dash", "dash")
	put("usr/bin/good", "good")
	put("usr/bin/replaced", "patched by hand")
	put("etc/tool.conf", "edited")
	put("usr/sbin/nginx", "nginx")
	put("usr/lib64/libssl.so.3", "ssl")
	put("opt/excluded/bin/tool", "changed")
	if err := os.Symlink("usr/bin", filepath.Join(root, "bin")); err != nil {
		t.Fatal(err)
	}
	digest := func(alg, value string) *file.Digest { return &file.Digest{Algorithm: alg, Value: value} }
	deb := pkg.Package{Name: "tools", Version: "1", Type: pkg.DebPkg, PURL: "pkg:deb/debian/tools@1", Metadata: pkg.DpkgDBEntry{Files: []pkg.DpkgFileRecord{
		{Path: "/bin/dash", Digest: digest("md5", md5hex("dash"))},
		{Path: "/usr/bin/good", Digest: digest("md5", md5hex("good"))},
		{Path: "/usr/bin/replaced", Digest: digest("md5", md5hex("original"))},
		{Path: "/etc/tool.conf", Digest: digest("md5", md5hex("default")), IsConfigFile: true},
		{Path: "/usr/bin/removed", Digest: digest("md5", md5hex("gone"))},
		{Path: "/opt/excluded/bin/tool", Digest: digest("md5", md5hex("original"))},
		{Path: "/usr/share/doc/README", Digest: digest("md5", md5hex("not a binary"))},
	}}}
	rpm := pkg.Package{Name: "openssl-libs", Version: "3", Type: pkg.RpmPkg, PURL: "pkg:rpm/redhat/openssl-libs@3", Metadata: pkg.RpmDBEntry{Files: []pkg.RpmFileRecord{
		{Path: "/usr/lib64/libssl.so.3", Digest: file.Digest{Algorithm: "sha256", Value: sha256hex("ssl")}},
	}}}
	apk := pkg.Package{Name: "nginx", Version: "1", Type: pkg.ApkPkg, PURL: "pkg:apk/alpine/nginx@1", Metadata: pkg.ApkDBEntry{Files: []pkg.ApkFileRecord{
		{Path: "usr/sbin/nginx", Digest: digest("'Q1'+base64(sha1)", q1("nginx"))},
	}}}
	for _, p := range []*pkg.Package{&deb, &rpm, &apk} {
		p.SetID()
	}
	inventory := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(deb, rpm, apk)}}
	plan, err := localfs.Build(context.Background(), root, []string{"/opt/excluded"})
	if err != nil {
		t.Fatal(err)
	}
	result := VerifyPackageFiles(context.Background(), inventory, plan, DefaultIntegrityBudget)
	if result.Status != "partial" || result.TargetFiles != 7 || result.CheckedFiles != 5 || result.ModifiedFiles != 1 || result.MissingFiles != 1 || result.SkippedFiles != 1 {
		t.Fatalf("unexpected result %+v", result)
	}
	result.ResolvePURLs(inventory)
	annotations := result.annotations()
	props := annotations[deb.ID()].properties
	if len(props) != 5 || props[0] != [2]string{IntegrityModifiedProperty, "/usr/bin/replaced"} || props[1] != [2]string{IntegrityMissingProperty, "/usr/bin/removed"} {
		t.Fatalf("properties %v", props)
	}
	// Every file that was read carries the SHA-256 of what is installed,
	// whatever algorithm the package database used.
	if got := annotations[apk.ID()].properties; len(got) != 1 || got[0] != [2]string{IntegrityHashProperty, sha256hex("nginx") + "  /usr/sbin/nginx"} {
		t.Fatalf("apk file hashes %v", got)
	}
	if props[4] != [2]string{IntegrityHashProperty, sha256hex("patched by hand") + "  /usr/bin/replaced"} {
		t.Fatalf("deb file hashes %v", props)
	}
	if got := annotations[rpm.ID()].properties; len(got) != 1 || got[0][1] != sha256hex("ssl")+"  /usr/lib64/libssl.so.3" {
		t.Fatalf("rpm file hashes %v", got)
	}
	if p := packageCoverage(t, result, "tools"); p.TargetFiles != 5 || p.CheckedFiles != 3 || p.MissingFiles != 1 || p.SkipReasons["excluded"] != 1 ||
		p.VerificationRate == nil || *p.VerificationRate != 0.6 || annotations[deb.ID()].complete {
		t.Fatalf("deb coverage: %+v", p)
	}
	if budget := VerifyPackageFiles(context.Background(), inventory, plan, 1); budget.Status != "partial" || budget.BytesHashed != 0 || budget.CheckedFiles != 0 {
		t.Fatalf("exhausted budget must be partial: %+v", budget)
	}
}

func packageCoverage(t *testing.T, result IntegrityResult, name string) PackageIntegrityCoverage {
	t.Helper()
	for _, p := range result.Packages {
		if p.Package == name {
			return p
		}
	}
	t.Fatalf("no integrity coverage for %s", name)
	return PackageIntegrityCoverage{}
}

func TestIntegritySharedTargetsAndBudgets(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "usr", "bin")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("usr/bin", filepath.Join(root, "bin")); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"shared": "word", "too-large-for-budget": "abcde", "empty": "", "unknown": "test"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	large, err := os.Create(filepath.Join(dir, "over-file-limit"))
	if err != nil {
		t.Fatal(err)
	}
	err = large.Truncate(maxIntegrityFileBytes + 1)
	large.Close()
	if err != nil {
		t.Fatal(err)
	}

	md5Digest := func(body string) *file.Digest {
		d := md5.Sum([]byte(body))
		return &file.Digest{Algorithm: "md5", Value: hex.EncodeToString(d[:])}
	}
	makePackage := func(name string, files ...pkg.DpkgFileRecord) pkg.Package {
		p := pkg.Package{Name: name, Version: "1", PURL: "pkg:deb/debian/" + name + "@1", Type: pkg.DebPkg, Metadata: pkg.DpkgDBEntry{Files: files}}
		p.SetID()
		return p
	}
	primary := makePackage("primary",
		pkg.DpkgFileRecord{Path: "/usr/bin/too-large-for-budget", Digest: md5Digest("abcde")},
		pkg.DpkgFileRecord{Path: "/bin/shared", Digest: md5Digest("word")},
		pkg.DpkgFileRecord{Path: "/usr/bin/empty", Digest: md5Digest("")},
		pkg.DpkgFileRecord{Path: "/usr/bin/over-file-limit", Digest: md5Digest("x")},
		pkg.DpkgFileRecord{Path: "/usr/bin/unknown"},
		pkg.DpkgFileRecord{Path: "/usr/bin/missing", Digest: md5Digest("gone")},
	)
	s256 := sha256.Sum256([]byte("different"))
	secondary := makePackage("secondary",
		pkg.DpkgFileRecord{Path: "/usr/bin/shared", Digest: &file.Digest{Algorithm: "sha256", Value: strings.ToUpper(hex.EncodeToString(s256[:]))}},
		pkg.DpkgFileRecord{Path: "/usr/bin/missing", Digest: md5Digest("gone")},
	)
	unsupported := makePackage("unsupported", pkg.DpkgFileRecord{Path: "/bin/shared", Digest: &file.Digest{Algorithm: "unsupported", Value: "aabb"}})
	inventory := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection(primary, secondary, unsupported)}}
	plan, err := localfs.Build(context.Background(), root, nil)
	if err != nil {
		t.Fatal(err)
	}
	result := VerifyPackageFiles(context.Background(), inventory, plan, 4)
	result.ResolvePURLs(inventory)
	if result.Status != "partial" || result.BytesHashed != 4 || result.TargetFiles != 6 || result.CheckedFiles != 2 ||
		result.ModifiedFiles != 1 || result.MissingFiles != 1 || result.SkippedFiles != 3 || result.Issue() == nil {
		t.Fatalf("shared path totals: %+v", result)
	}
	first := packageCoverage(t, result, "primary")
	if first.TargetFiles != 6 || first.CheckedFiles != 2 || first.ModifiedFiles != 0 || first.MissingFiles != 1 ||
		first.SkippedFiles != 3 || first.SkipReasons["budget"] != 1 || first.SkipReasons["file_size_limit"] != 1 || first.SkipReasons["no_database_digest"] != 1 {
		t.Fatalf("primary coverage: %+v", first)
	}
	second := packageCoverage(t, result, "secondary")
	if second.TargetFiles != 2 || second.CheckedFiles != 1 || second.ModifiedFiles != 1 || second.MissingFiles != 1 || *second.VerificationRate != 0.5 {
		t.Fatalf("secondary coverage: %+v", second)
	}
	third := packageCoverage(t, result, "unsupported")
	if third.SkipReasons["unsupported_digest"] != 1 || third.CheckedFiles != 0 || *third.VerificationRate != 0 {
		t.Fatalf("unsupported coverage: %+v", third)
	}
	sum := sha256.Sum256([]byte("word"))
	property := [2]string{IntegrityHashProperty, hex.EncodeToString(sum[:]) + "  /usr/bin/shared"}
	annotations := result.annotations()
	for _, owner := range []pkg.Package{primary, secondary, unsupported} {
		found := false
		for _, p := range annotations[owner.ID()].properties {
			found = found || p == property
		}
		if !found || annotations[owner.ID()].complete {
			t.Fatalf("%s: %+v", owner.Name, annotations[owner.ID()])
		}
	}
	raw, err := json.Marshal(result)
	if err != nil || !strings.Contains(string(raw), `"verificationRate":0`) || !strings.Contains(string(raw), `"purl":"pkg:deb/debian/secondary@1"`) {
		t.Fatalf("serialized coverage: %s (%v)", raw, err)
	}

	for _, budget := range []int64{0, -1, 3} {
		t.Run("budget-"+strconv.FormatInt(budget, 10), func(t *testing.T) {
			got := VerifyPackageFiles(context.Background(), inventory, plan, budget)
			if got.BytesHashed != 0 || got.CheckedFiles != 1 || got.Status != "partial" {
				t.Fatalf("budget %d: %+v", budget, got)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := VerifyPackageFiles(ctx, inventory, plan, 4)
	cancelledPrimary := packageCoverage(t, cancelled, "primary")
	if cancelled.Status != "partial" || cancelled.BytesHashed != 0 || cancelled.SkippedFiles != 6 || cancelledPrimary.SkipReasons["cancelled"] != 6 {
		t.Fatalf("cancelled: %+v", cancelled)
	}
}
