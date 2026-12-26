package main

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/anchore/syft/syft/sbom"
	"github.com/bmatcuk/doublestar/v4"

	"koda.local/security-sbom-linux/internal/certs"
	"koda.local/security-sbom-linux/internal/collect"
	"koda.local/security-sbom-linux/internal/containers"
	"koda.local/security-sbom-linux/internal/domainbom"
	"koda.local/security-sbom-linux/internal/filehash"
	"koda.local/security-sbom-linux/internal/hostcontext"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
	"koda.local/security-sbom-linux/internal/products"
	"koda.local/security-sbom-linux/internal/staticjs"
)

const containerPropertyPrefix = "koda:container:"

// containerSummary is the entry for one container in the host collection.json.
// Full issues are in the container's own collection.json.
type containerSummary struct {
	containers.Container
	Status              string `json:"status"`
	Output              string `json:"output,omitempty"`
	PackageCount        int    `json:"packageCount"`
	FilesystemFileCount int64  `json:"filesystemFileCount"`
	IssueCount          int    `json:"issueCount"`
	Reason              string `json:"reason,omitempty"`
}

type containerCollection struct {
	Schema              string                   `json:"schema"`
	Status              string                   `json:"status"`
	Container           containers.Container     `json:"container"`
	Host                *model.HostIdentity      `json:"host,omitempty"`
	Tool                toolInfo                 `json:"tool"`
	StartedAt           string                   `json:"startedAt"`
	FinishedAt          string                   `json:"finishedAt"`
	PackageCount        int                      `json:"packageCount"`
	FilesystemFileCount int64                    `json:"filesystemFileCount"`
	ListeningSockets    []executableSockets      `json:"listeningSockets,omitempty"`
	ProcessLinks        []model.ProcessLink      `json:"processLinks,omitempty"`
	RuntimeObservation  string                   `json:"runtimeObservation,omitempty"`
	Integrity           *collect.IntegrityResult `json:"integrity,omitempty"`
	Completeness        *collectionCompleteness  `json:"completeness,omitempty"`
	PackageOrigin       *collect.OriginResult    `json:"packageOrigin,omitempty"`
	Issues              []model.Issue            `json:"issues"`
	Limitations         []string                 `json:"limitations"`
}

// executableSockets lists the sockets one container executable holds; the
// path is inside the container's root filesystem.
type executableSockets struct {
	Executable string         `json:"executable"`
	Sockets    []model.Socket `json:"sockets"`
}

type containerOptions struct {
	dir, format string
	cyclonedx17 bool
	maxFiles    int64
	host        model.HostIdentity
	tool        toolInfo
	// stored adds stopped containers and images no container uses.
	stored           bool
	modelDiscoveries *[]domainbom.ModelDiscovery
	modelHasher      *filehash.Session
}

// Copy limit for one stopped container or image root filesystem; the copy is
// removed after its scan, so disk use does not accumulate.
const maxStoredRootBytes = int64(16) << 30

// scanContainers writes containers/<name>/ for each running container and,
// with options.stored, each stopped container, plus images/<name>/ for each
// local image no container uses. One that cannot be collected is reported,
// never fatal to the host scan.
func scanContainers(ctx context.Context, options containerOptions) ([]containerSummary, []containerSummary, []model.Issue) {
	found, issues := containers.Discover(ctx, "/", os.Getpid())
	summaries := []containerSummary{}
	for _, c := range found {
		s := containerSummary{Container: c, Status: "not_collected"}
		switch {
		case ctx.Err() != nil:
			s.Reason = "collection time limit reached before this container"
		case c.RootFS == "":
			s.Reason = "container root filesystem is not visible from the collector's mount namespace"
		default:
			scanContainer(ctx, &s, "containers", options)
		}
		summaries = append(summaries, s)
	}
	if !options.stored {
		return summaries, nil, issues
	}
	active := found
	if self := containers.SelfID("/", os.Getpid()); self != "" {
		active = append(append([]containers.Container{}, found...), containers.Container{ID: self}) // the collector's own container is running
	}
	images, stopped, storageIssues := containers.Storage(ctx, "/", active)
	issues = append(issues, storageIssues...)
	digest := func(id string) string {
		if id != "" && !strings.Contains(id, ":") {
			return "sha256:" + id // match the form Docker records for running containers
		}
		return id
	}
	for _, st := range stopped {
		st.ImageID = digest(st.ImageID)
		c := containers.Container{ID: st.ID, Name: containers.ShortID(st.ID), Runtime: st.Runtime, Image: st.Image, ImageID: st.ImageID, State: "stopped"}
		if len(st.Names) > 0 {
			c.Name = st.Names[0]
		}
		s := containerSummary{Container: c}
		scanLayers(ctx, &s, st.Layers, "containers", options)
		summaries = append(summaries, s)
	}
	imageSummaries := []containerSummary{}
	for _, st := range images {
		st.ImageID = digest(st.ImageID)
		c := containers.Container{ID: st.ID, Name: containers.ShortID(st.ID), Runtime: st.Runtime, ImageID: st.ImageID, State: "image"}
		if len(st.Names) > 0 {
			c.Name, c.Image = st.Names[0], st.Names[0]
		}
		s := containerSummary{Container: c}
		scanLayers(ctx, &s, st.Layers, "images", options)
		imageSummaries = append(imageSummaries, s)
	}
	return summaries, imageSummaries, issues
}

// reserveContainerOutput gives the current scan exclusive ownership of its
// result directory before it writes or cleans up any output files.
func reserveContainerOutput(ctx context.Context, dir, group string, c containers.Container) (string, error) {
	if err := os.MkdirAll(filepath.Join(dir, group), 0700); err != nil {
		return "", err
	}
	base := c.FileName()
	withID := base + "-" + c.FileID()
	name := base
	for n := 1; ; n++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		rel := path.Join(group, name)
		if err := os.Mkdir(filepath.Join(dir, filepath.FromSlash(rel)), 0700); !errors.Is(err, fs.ErrExist) {
			return rel, err
		}
		name = withID
		if n > 1 {
			name += "-" + strconv.Itoa(n)
		}
	}
}

// scanLayers merges stored layers into a scratch copy, scans it like a
// running container's root filesystem and removes the copy.
func scanLayers(ctx context.Context, s *containerSummary, layers []string, group string, options containerOptions) {
	s.Status = "not_collected"
	if ctx.Err() != nil {
		s.Reason = "collection time limit reached before this " + s.State
		return
	}
	files := options.maxFiles
	if files <= 0 {
		files = 10_000_000
	}
	budget := containers.Budget{Bytes: maxStoredRootBytes, Files: files}
	size, err := containers.LayerSize(ctx, layers, budget)
	if err != nil {
		s.Reason = "stored layers could not be inspected: " + flattenReason(err)
		return
	}
	rootfs, err := os.MkdirTemp("", "koda-rootfs-") // TMPDIR is the result scratch directory
	if err != nil {
		s.Reason = "scratch directory could not be created"
		return
	}
	defer os.RemoveAll(rootfs)
	if free, ok := containers.FreeBytes(rootfs); ok && free < size+1<<30 {
		s.Reason = "not enough free space in the output directory to assemble the root filesystem"
		return
	}
	if err := containers.Flatten(ctx, layers, rootfs, &budget); err != nil {
		s.Reason = "stored layers could not be merged: " + flattenReason(err)
		return
	}
	s.RootFS = rootfs
	scanContainer(ctx, s, group, options)
	s.RootFS = ""
}

func flattenReason(err error) string {
	switch {
	case errors.Is(err, containers.ErrFlattenBudget):
		return err.Error() + " limit reached (layers may also have changed while the container was being removed)"
	case errors.Is(err, containers.ErrInvalidWhiteout):
		return err.Error()
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "collection time limit reached"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	}
	return "layer directory unreadable"
}

func containerProperties(c containers.Container) [][2]string {
	var pairs [][2]string
	for _, p := range [][2]string{
		{"name", c.Name}, {"id", c.ID}, {"runtime", c.Runtime}, {"image", c.Image}, {"image-id", c.ImageID},
		{"pod", c.Pod}, {"pod-namespace", c.PodNamespace}, {"state", c.State},
	} {
		if p[1] != "" {
			pairs = append(pairs, [2]string{containerPropertyPrefix + p[0], p[1]})
		}
	}
	return pairs
}

func scanContainer(ctx context.Context, s *containerSummary, group string, options containerOptions) {
	rel, err := reserveContainerOutput(ctx, options.dir, group, s.Container)
	if err != nil {
		s.Status, s.Reason = "failed", "container result directory could not be created"
		if ctx.Err() != nil {
			s.Status, s.Reason = "not_collected", "collection time limit reached before this "+s.State
		}
		return
	}
	s.Output = rel
	out := filepath.Join(options.dir, filepath.FromSlash(rel))
	tool := options.tool
	if tool.Version == "" {
		tool = baseToolInfo()
	}
	report := containerCollection{
		Schema: "koda-sbom-container-collection-v1", Status: "failed", Container: s.Container,
		Tool: tool, StartedAt: time.Now().UTC().Format(time.RFC3339),
		Issues: []model.Issue{},
		Limitations: []string{
			"Only the container root filesystem is collected; volumes and bind mounts are not included",
			"Listening sockets are linked to a package only when the executable maps to exactly one component",
		},
	}
	if s.State != "running" {
		report.Limitations = append(report.Limitations,
			"Assembled from stored image layers"+map[bool]string{true: " and the container's writable layer", false: ""}[s.State == "stopped"]+"; not running, so no listening sockets were observed",
			"Device nodes and set-ID bits are not reproduced in the assembled copy")
	}
	if options.host != (model.HostIdentity{}) {
		report.Host = &options.host
	}
	finish := func(failure error) {
		if failure != nil {
			report.Status = "failed"
			report.Issues = append(report.Issues, failureIssue("container", failure, ctx.Err()))
		}
		report.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		s.Status, s.PackageCount, s.FilesystemFileCount, s.IssueCount = report.Status, report.PackageCount, report.FilesystemFileCount, len(report.Issues)
		if collect.WriteJSON(out, "collection.json", report) != nil || collect.Checksums(out) != nil {
			s.Status, s.Reason = "failed", "container results could not be written"
		}
	}
	plan, err := localfs.BuildWithOptions(ctx, s.RootFS, nil, localfs.Options{MaxFiles: options.maxFiles, RootFilesystem: true})
	report.FilesystemFileCount = plan.AdmittedFileCount()
	report.Issues = append(report.Issues, plan.Issues...)
	if err != nil {
		finish(err)
		return
	}
	report.Completeness = &collectionCompleteness{}
	if options.modelDiscoveries != nil {
		found, err := domainbom.DiscoverModelsWithHashes(ctx, plan, rel, options.modelHasher)
		if err != nil {
			finish(err)
			return
		}
		report.Issues = append(report.Issues, found.Issues...)
		*options.modelDiscoveries = append(*options.modelDiscoveries, found)
		report.Completeness.ModelArtifacts = modelArtifactCompleteness([]domainbom.ModelDiscovery{found}, 0)
	}
	productList, productIssues := products.Collect(ctx, plan)
	javascript, javascriptIssues := staticjs.Collect(ctx, plan)
	certificates, certificateIssues := certs.Collect(ctx, plan)
	report.Issues = append(append(append(report.Issues, productIssues...), javascriptIssues...), certificateIssues...)
	inventory, auditIssue, err := catalogScanTarget(ctx, plan)
	if err != nil {
		finish(err)
		return
	}
	if auditIssue != nil {
		report.Issues = append(report.Issues, *auditIssue)
	}
	// ponytail: fixed per-container budget; share one budget across containers if fleets get large.
	integrity := collect.VerifyPackageFiles(ctx, inventory, plan, collect.DefaultIntegrityBudget/8)
	origins := collect.PackageOrigins(ctx, inventory, plan)
	report.Issues = append(report.Issues, collect.DeployedCollectionIssues(inventory, plan.Root)...)
	collect.AddProducts(inventory, productList)
	collect.AddStaticJavaScript(inventory, javascript)
	collect.Scrub(inventory)
	if issue := integrity.Issue(); issue != nil {
		report.Issues = append(report.Issues, *issue)
	}
	if len(integrity.Packages) > 0 {
		integrity.ResolvePURLs(inventory)
		report.Integrity = &integrity
	}
	if origins.Status == "completed" {
		origins.ResolvePURLs(inventory)
		report.PackageOrigin = &origins
	}
	report.PackageCount = inventory.Artifacts.Packages.PackageCount()
	report.Completeness.PackageLicenses = packageLicenseCompleteness(inventory)
	report.RuntimeObservation = "not_running"
	byExecutable := map[string][]model.Socket{}
	if s.State == "running" {
		report.RuntimeObservation = "observed"
		var runtimeIssues []model.Issue
		report.ProcessLinks, runtimeIssues = hostcontext.ContainerProcesses(ctx, s.PIDs, s.RootFS, s.ID)
		if len(report.ProcessLinks) == 0 && len(runtimeIssues) == 0 {
			runtimeIssues = append(runtimeIssues, model.Issue{Collector: "host-context", Status: "incomplete", Message: "no container processes remained observable"})
		}
		report.Issues = append(report.Issues, runtimeIssues...)
		if len(runtimeIssues) > 0 || len(report.ProcessLinks) == 0 {
			report.RuntimeObservation = "partial"
		}
		collect.LinkRuntimePackageOwners(report.ProcessLinks, inventory, s.RootFS)
		report.Completeness.ProcessOwners = processOwnerCompleteness(report.ProcessLinks)
		linkContainerRuntime(report.ProcessLinks, inventory, s.RootFS)
		for _, process := range report.ProcessLinks {
			if process.ExecutableDeleted {
				continue
			}
			for _, socket := range process.ListeningSockets {
				if !slices.Contains(byExecutable[process.Executable], socket) {
					byExecutable[process.Executable] = append(byExecutable[process.Executable], socket)
				}
			}
		}
	}
	for _, exe := range slices.Sorted(maps.Keys(byExecutable)) {
		report.ListeningSockets = append(report.ListeningSockets, executableSockets{Executable: exe, Sockets: byExecutable[exe]})
	}
	exposure := collect.ExposureByExecutable(inventory, s.RootFS, byExecutable)
	report.Status = collectionStatus(report.Issues)
	coverage := collect.NewCollectionCoverage(report.Status, "container-filesystem", report.PackageCount, 0, 0, report.Issues)
	phase := collect.PhaseOperations // a container on the host, running or stopped
	if s.State != "running" && s.State != "stopped" {
		phase = collect.PhasePostBuild // an image no container uses
	}
	err = collect.WriteSBOMsWithAssets(ctx, out, options.format, inventory, report.Status == "partial", &coverage, certificates, options.cyclonedx17, phase)
	if err == nil {
		err = collect.AnnotateSBOMs(out, append(collect.HostProperties(options.host), containerProperties(s.Container)...), collect.MergeProperties(exposure.Properties(), origins.Properties()), integrity)
	}
	if err != nil {
		for _, name := range []string{"inventory.syft.json", "sbom.cdx.json", "sbom.spdx.json", collect.CycloneDX17Filename} {
			os.Remove(filepath.Join(out, name)) // never leave a partial SBOM that looks complete
		}
	}
	finish(err)
}

// linkContainerRuntime associates mapped files with the package installed in
// this container. The installed version is evidence about disk ownership only.
func linkContainerRuntime(processes []model.ProcessLink, inventory *sbom.SBOM, root string) {
	paths := []string{}
	for _, process := range processes {
		if !process.FilesystemComparable {
			continue
		}
		for _, file := range process.RuntimeFiles {
			paths = append(paths, file.Path)
		}
	}
	purls := collect.ExecutablePURLs(inventory, root, paths)
	type identity struct{ name, version string }
	identities := map[string]identity{}
	for _, p := range inventory.Artifacts.Packages.Sorted() {
		if p.PURL != "" {
			identities[p.PURL] = identity{p.Name, p.Version}
		}
	}
	for i := range processes {
		if !processes[i].FilesystemComparable {
			continue
		}
		for j := range processes[i].RuntimeFiles {
			file := &processes[i].RuntimeFiles[j]
			if purl := purls[file.Path]; purl != "" {
				file.PURL = purl
				file.Package = identities[purl].name
				file.InstalledVersion = identities[purl].version
			}
		}
	}
}

// scanVolumeModels finds models in named volumes, which neither the host scan
// (it excludes runtime storage) nor container root filesystems include. The
// scope is the volume's root-relative host path. User --exclude patterns under
// a volume, and root-independent "**" patterns, apply inside it.
func scanVolumeModels(ctx context.Context, maxFiles int64, excludes []string, domain domainFlags) ([]domainbom.ModelDiscovery, []model.Issue) {
	var found []domainbom.ModelDiscovery
	var issues []model.Issue
	for _, dir := range containers.Volumes("/") {
		if ctx.Err() != nil {
			issues = append(issues, model.Issue{Collector: "ai-models", Status: "incomplete", Code: "time_limit", Message: "collection time limit reached before all named volumes were inspected for models"})
			break
		}
		// A symlinked data root resolves outside the excludes; the host scan already reads it.
		canonical, err := localfs.ResolveLocal(dir)
		if err != nil || !slices.ContainsFunc(localfs.DefaultExcludes, func(ex string) bool { return localfs.Within(ex, canonical) }) {
			continue
		}
		scope := strings.TrimPrefix(filepath.ToSlash(canonical), "/")
		var patterns []string
		skip := false
		for _, p := range excludes {
			p = "/" + strings.TrimPrefix(p, "/")
			for _, whole := range []string{"/" + scope, path.Dir("/" + scope)} {
				if ok, _ := doublestar.Match(p, whole); ok {
					skip = true // the whole volume is excluded
				}
			}
			if rest, ok := strings.CutPrefix(p, "/"+scope+"/"); ok {
				patterns = append(patterns, "/"+rest)
			} else if strings.HasPrefix(p, "**") {
				patterns = append(patterns, p)
			}
		}
		if skip {
			continue
		}
		patterns, err = domain.hash.excludeInputs(patterns, canonical)
		if err != nil {
			continue // volume lies in the operator's hash cache
		}
		issue := model.Issue{Collector: "ai-models", Target: scope, Status: "incomplete", Code: "volume_unreadable", Message: "named volume could not be inspected for models"}
		plan, err := localfs.BuildWithOptions(ctx, canonical, patterns, localfs.Options{MaxFiles: maxFiles})
		var d domainbom.ModelDiscovery
		if err == nil {
			d, err = domainbom.DiscoverModelsWithHashes(ctx, plan, scope, domain.discoveryHasher())
		}
		var limit *localfs.FileLimitError
		switch {
		case ctx.Err() != nil:
			issue.Code, issue.Message = "time_limit", "collection time limit reached while named volumes were inspected for models"
		case errors.As(err, &limit):
			issue.Code, issue.Message = "file_limit", "named volume has more files than --max-files allows ("+strconv.FormatInt(limit.Limit, 10)+"); models in it were not inspected"
		}
		if err != nil {
			issues = append(issues, issue)
		}
		d.HostPath = true
		issues = append(issues, d.Issues...)
		if len(d.Components) > 0 {
			found = append(found, d)
		}
		if err != nil && ctx.Err() != nil {
			break // the time_limit issue is already recorded
		}
	}
	return found, issues
}
