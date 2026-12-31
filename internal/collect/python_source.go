package collect

import (
	"context"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"koda.local/security-sbom-linux/internal/localfs"
)

const pythonWheelCollector = "koda-python-wheel-archive"
const pythonSourceCollector = "koda-python-source-declaration"

var staticPythonVersion = regexp.MustCompile(`(?m)^__version__[ \t]*=[ \t]*["']([A-Za-z0-9][A-Za-z0-9.!+_-]{0,99})["'][ \t]*(?:#[^\r\n]*)?\r?$`)

// Static declarations are evidence of copied code, not installation or a
// verified package-index identity. Never execute Python or infer a PyPI PURL.
func collectPythonSources(ctx context.Context, inventory *sbom.SBOM, plan localfs.Plan) error {
	root, err := plan.OpenRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	installed := map[string]bool{}
	for _, p := range inventory.Artifacts.Packages.Sorted() {
		if p.Type == pkg.PythonPkg && p.FoundBy != pythonWheelCollector {
			installed[strings.ToLower(pythonNameSeparators.ReplaceAllString(p.Name, "-"))] = true
		}
	}
	inspected := 0
	remainingBytes := int64(32 << 20)
	for _, name := range plan.Paths {
		if strings.ToLower(path.Ext(name)) != ".py" {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if inspected >= 10000 {
			recordPythonSourceIssue(inventory, name)
			break
		}
		inspected++
		n := strings.TrimSuffix(path.Base(name), path.Ext(name))
		if n == "__init__" {
			n = path.Base(path.Dir(name))
		}
		if !pythonDistributionName.MatchString(n) || installed[strings.ToLower(pythonNameSeparators.ReplaceAllString(n, "-"))] {
			continue
		}
		f, st, err := plan.OpenIndexedRegular(root, name)
		if err != nil {
			recordPythonSourceIssue(inventory, name)
			continue
		}
		if st.Size() > 1<<20 || st.Size() > remainingBytes {
			f.Close()
			recordPythonSourceIssue(inventory, name)
			continue
		}
		remainingBytes -= st.Size()
		data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		f.Close()
		if err != nil || len(data) > 1<<20 {
			recordPythonSourceIssue(inventory, name)
			continue
		}
		matches := staticPythonVersion.FindAllSubmatch(data, -1)
		if len(matches) != 1 {
			continue
		}
		// Ambiguous multiline literals can contain text that looks like assignments.
		if strings.Contains(string(data), `"""`) || strings.Contains(string(data), "'''") {
			continue
		}
		entry := pkg.Package{Name: n, Version: string(matches[0][1]), Type: pkg.PythonPkg, FoundBy: pythonSourceCollector, Locations: file.NewLocationSet(file.NewLocation(name))}
		entry.SetID()
		inventory.Artifacts.Packages.Add(entry)
	}
	return nil
}

func recordPythonSourceIssue(inventory *sbom.SBOM, name string) {
	if inventory.Artifacts.Unknowns == nil {
		inventory.Artifacts.Unknowns = map[file.Coordinates][]string{}
	}
	coordinate := file.NewCoordinates(name, "")
	inventory.Artifacts.Unknowns[coordinate] = append(inventory.Artifacts.Unknowns[coordinate], pythonSourceCollector+": source declaration could not be inspected within limits")
}
