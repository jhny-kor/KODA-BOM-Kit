package collect

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"koda.local/security-sbom-linux/internal/localfs"
)

func TestJavaUnpackedWebApplication(t *testing.T) {
	// Two unpacked web applications; each WEB-INF/lib is its own classpath.
	root := t.TempDir()
	lib, batch := filepath.Join(root, "app", "online", "WEB-INF", "lib"), filepath.Join(root, "app", "batch", "WEB-INF", "lib")
	for _, dir := range []string{lib, batch} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	framework := javaTestMetadata("ssis-framework", "1.6.1", true, `<properties><spring.version>5.1.6.RELEASE</spring.version></properties><dependencies>
		<dependency><groupId>org.example</groupId><artifactId>ssis-core</artifactId><version>1.2.5</version></dependency>
		<dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>${spring.version}</version></dependency>
	</dependencies>`)
	// Spring 5 JARs carry no Maven metadata; the declared version must match the file.
	gradle := map[string][]byte{"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0\r\nImplementation-Title: spring-core\r\n" +
		"Automatic-Module-Name: spring.core\r\nImplementation-Version: 5.1.6.RELEASE\r\n\r\n")}
	batchJob := javaTestMetadata("batch-job", "1.0.0", true, `<dependencies>
		<dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>5.1.6.RELEASE</version></dependency>
	</dependencies>`)
	for name, data := range map[string][]byte{
		filepath.Join(lib, "ssis-framework-1.6.1.jar"):      javaTestArchive(t, framework),
		filepath.Join(lib, "ssis-core-1.2.5.jar"):           javaTestArchive(t, javaTestMetadata("ssis-core", "1.2.5", true, "")),
		filepath.Join(lib, "spring-core-5.1.6.RELEASE.jar"): javaTestArchive(t, gradle),
		filepath.Join(batch, "batch-job-1.0.0.jar"):         javaTestArchive(t, batchJob),
	} {
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	plan, err := localfs.Build(ctx, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	bom, err := Scan(ctx, plan, "test")
	if err != nil {
		t.Fatal(err)
	}
	Scrub(bom)
	out := t.TempDir()
	if err := WriteSBOMs(out, "both", bom); err != nil {
		t.Fatal(err)
	}
	var cdx struct {
		Components []struct {
			Ref  string `json:"bom-ref"`
			PURL string
		}
		Dependencies []struct {
			Ref       string
			DependsOn []string
		}
		Metadata struct {
			Component struct {
				Ref string `json:"bom-ref"`
			}
		}
	}
	readJavaTestSBOM(t, out, "sbom.cdx.json", &cdx)
	purls := map[string]string{}
	for _, c := range cdx.Components {
		purls[c.Ref] = c.PURL
	}
	edges := map[[2]string]bool{}
	for _, d := range cdx.Dependencies {
		if d.Ref == cdx.Metadata.Component.Ref {
			continue // the scanned target lists its top-level components
		}
		for _, to := range d.DependsOn {
			edges[[2]string{purls[d.Ref], purls[to]}] = true
		}
	}
	const owner = "pkg:maven/org.example/ssis-framework@1.6.1"
	want := map[[2]string]bool{
		{owner, "pkg:maven/org.example/ssis-core@1.2.5"}:                   true,
		{owner, "pkg:maven/org.springframework/spring-core@5.1.6.RELEASE"}: true,
	}
	if len(edges) != len(want) {
		t.Errorf("want only the framework's two dependencies, got %v", edges)
	}
	for edge := range want {
		if !edges[edge] {
			t.Errorf("missing %v in %v", edge, edges)
		}
	}
}
