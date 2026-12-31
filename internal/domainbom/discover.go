package domainbom

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	packageurl "github.com/anchore/packageurl-go"
	"koda.local/security-sbom-linux/internal/filehash"
	"koda.local/security-sbom-linux/internal/localfs"
	"koda.local/security-sbom-linux/internal/model"
)

// ModelDiscovery contains metadata observed only inside one admitted scan plan.
type ModelDiscovery struct {
	Scope        string // "" for the scanned root itself
	HostPath     bool   // Scope is a root-relative host path (a named volume)
	Components   []map[string]any
	Dependencies []map[string]any
	Issues       []model.Issue
	Diagnostics  ModelDiagnostics
	Artifacts    ModelArtifactObservations
}

// ModelArtifactObservations counts distinct candidate paths inside one
// discovery scope. Metadata reads do not hash the artifact's contents.
type ModelArtifactObservations struct {
	CandidatePaths          int `json:"candidatePaths"`
	MetadataObservedPaths   int `json:"metadataObservedPaths"`
	FullHashPaths           int `json:"fullHashPaths,omitempty"`
	AuthenticatedCachePaths int `json:"authenticatedCachePaths,omitempty"`
}

// ModelDiagnostics separates opportunistic config inspection from model evidence.
// Counts contain no configuration values or absolute filesystem paths.
type ModelDiagnostics struct {
	ConfigReads            int      `json:"configReads"`
	ModelReads             int      `json:"modelReads"`
	CandidateConfigs       int      `json:"candidateConfigs"`
	ModelsObserved         int      `json:"modelsObserved"`
	ConfigsWithoutEvidence int      `json:"configsWithoutEvidence"`
	ConfigsUnreadable      int      `json:"configsUnreadable"`
	ConfigsSkipped         int      `json:"configsSkipped"`
	MetadataFailures       int      `json:"metadataFailures"`
	ConfigReadLimitReached bool     `json:"configReadLimitReached"`
	ModelReadLimitReached  bool     `json:"modelReadLimitReached"`
	RemainingArtifacts     int      `json:"remainingArtifacts,omitempty"`
	RemainingPaths         []string `json:"remainingPaths,omitempty"`
	NextCursor             string   `json:"nextCursor,omitempty"`
}

type modelScanner struct {
	ctx          context.Context
	plan         localfs.Plan
	root         *os.Root
	scope        string
	admitted     map[string]bool
	claimed      map[string]bool
	artifacts    map[string]bool // candidate path -> metadata observed
	result       ModelDiscovery
	remaining    map[string]bool
	readLimit    int
	reads        int
	configReads  int
	evidenceDirs map[string]bool
	modelDirs    map[string]bool
	hasher       *filehash.Session
	weightHashes map[string]string
	refs         map[string][]string // Hugging Face cache repository dir -> ref files
}

const maxModelReads = 32768
const maxConfigReads = 16384
const maxConfigEvidenceBytes = 1 << 20

var errModelConfigInvalid = errors.New("model-looking configuration is invalid")

// DiscoverModels reads configuration and bounded weight headers.
func DiscoverModels(ctx context.Context, plan localfs.Plan, scope string) (ModelDiscovery, error) {
	return DiscoverModelsWithHashes(ctx, plan, scope, nil)
}

// DiscoverModelsWithHashes adds full-file digests to the existing admitted
// model artifacts only when a controlled hashing session is supplied.
func DiscoverModelsWithHashes(ctx context.Context, plan localfs.Plan, scope string, hasher *filehash.Session) (ModelDiscovery, error) {
	return DiscoverModelsWithOptions(ctx, plan, scope, hasher, ModelDiscoveryOptions{})
}

// ModelDiscoveryOptions bounds a page and resumes standalone artifacts in the
// same admitted root. Configuration-backed models are revalidated on each page.
type ModelDiscoveryOptions struct {
	MaxModelReads int
	StartAfter    string
}

func DiscoverModelsWithOptions(ctx context.Context, plan localfs.Plan, scope string, hasher *filehash.Session, options ModelDiscoveryOptions) (ModelDiscovery, error) {
	if options.MaxModelReads < 0 || options.MaxModelReads > 262144 || options.StartAfter != "" && (path.IsAbs(options.StartAfter) || path.Clean(options.StartAfter) != options.StartAfter || strings.HasPrefix(options.StartAfter, "../") || strings.ContainsAny(options.StartAfter, "\\\x00\r\n")) {
		return ModelDiscovery{}, fmt.Errorf("invalid model discovery page")
	}
	if options.MaxModelReads == 0 {
		options.MaxModelReads = maxModelReads
	}
	root, err := plan.OpenRoot()
	if err != nil {
		return ModelDiscovery{}, err
	}
	defer root.Close()
	s := modelScanner{ctx: ctx, plan: plan, root: root, scope: scope, readLimit: options.MaxModelReads, admitted: map[string]bool{}, claimed: map[string]bool{}, artifacts: map[string]bool{}, evidenceDirs: map[string]bool{}, modelDirs: map[string]bool{}, result: ModelDiscovery{Scope: scope}, hasher: hasher}
	if hasher != nil {
		s.weightHashes = map[string]string{}
	}
	candidates := append(append([]string{}, plan.Paths...), plan.IndexedLinks()...)
	candidates = append(candidates, plan.ModelHeaderPaths...)
	sort.Strings(candidates)
	candidates = slices.Compact(candidates)
	largeHeaders := map[string]bool{}
	for _, p := range plan.ModelHeaderPaths {
		largeHeaders[p] = true
	}
	for _, p := range candidates {
		if (!plan.ExcludesPath(p) || largeHeaders[p]) && !strings.HasPrefix(path.Base(p), "._") {
			s.admitted[p] = true
		}
	}
	for p := range s.admitted {
		if modelEvidencePath(p) {
			s.evidenceDirs[path.Dir(p)] = true
		}
	}
	for _, issue := range plan.Issues {
		if issue.Status != "permission_denied" {
			continue
		}
		p := issue.Path
		if modelConfigPath(p) && (s.evidenceDirs[path.Dir(p)] || modelStorePath(p)) {
			s.result.Diagnostics.ConfigsUnreadable++
			s.issue(p, "model_permission_denied")
		} else if modelEvidencePath(p) {
			s.issue(p, "model_permission_denied")
		}
	}
	// Build bounded-purpose queues in linear time rather than sorting all paths
	// again. Proven model directories take precedence over model-store hints.
	var priority, hinted, ordinary, manifests []string
	for _, p := range candidates {
		if !s.admitted[p] {
			continue
		}
		if modelConfigPath(p) {
			s.result.Diagnostics.CandidateConfigs++
			switch {
			case s.evidenceDirs[path.Dir(p)]:
				priority = append(priority, p)
			case modelStorePath(p):
				hinted = append(hinted, p)
			default:
				ordinary = append(ordinary, p)
			}
		}
		if strings.Contains("/"+p, "/models/manifests/") || strings.HasPrefix(p, "manifests/") {
			manifests = append(manifests, p)
		}
	}
	for _, group := range [][]string{priority, hinted, ordinary} {
		for _, p := range group {
			if err := ctx.Err(); err != nil {
				return s.discovery(), err
			}
			s.huggingFace(p)
		}
	}
	for _, p := range manifests {
		if err := ctx.Err(); err != nil {
			return s.discovery(), err
		}
		s.ollama(p)
	}
	for _, p := range candidates {
		if err := ctx.Err(); err != nil {
			return s.discovery(), err
		}
		if !s.admitted[p] || s.claimed[p] || (!strings.HasSuffix(strings.ToLower(p), ".gguf") && !strings.HasSuffix(strings.ToLower(p), ".safetensors") && !pickleModelFile(p)) {
			continue
		}
		if options.StartAfter != "" && p <= options.StartAfter {
			continue
		}
		if s.reads >= s.modelReadLimit() {
			s.result.Diagnostics.ModelReadLimitReached = true
			s.recordRemaining(p)
			continue
		}
		s.result.Diagnostics.NextCursor = p
		c, err := s.weight(p, true)
		if err != nil {
			s.issue(p, "model_header_unavailable")
			continue
		}
		s.result.Components = append(s.result.Components, c)
	}
	if s.result.Diagnostics.ModelReadLimitReached {
		s.issue("", "model_metadata_limit")
	}
	if s.result.Diagnostics.ConfigReadLimitReached {
		s.issue("", "model_config_scan_limit")
	}
	if s.result.Diagnostics.RemainingArtifacts == 0 {
		s.result.Diagnostics.NextCursor = ""
	}
	return s.discovery(), ctx.Err()
}
func (s *modelScanner) discovery() ModelDiscovery {
	s.result.Artifacts = ModelArtifactObservations{}
	s.result.Diagnostics.ConfigReads = s.configReads
	s.result.Diagnostics.ModelReads = s.reads
	s.result.Diagnostics.ModelsObserved = 0
	for _, c := range s.result.Components {
		if c["type"] == "machine-learning-model" {
			for _, p := range c["properties"].([]property) {
				if p.Name == "koda:domain:observation" && p.Value == "local-model-metadata" {
					s.result.Diagnostics.ModelsObserved++
					break
				}
			}
		}
	}
	s.result.Artifacts.CandidatePaths = len(s.artifacts)
	s.result.Artifacts.FullHashPaths = len(s.weightHashes)
	for _, origin := range s.weightHashes {
		if origin == filehash.SourceCache {
			s.result.Artifacts.AuthenticatedCachePaths++
		}
	}
	for _, observed := range s.artifacts {
		if observed {
			s.result.Artifacts.MetadataObservedPaths++
		}
	}
	return s.result
}

func (s *modelScanner) issue(p, code string) {
	if code != "model_config_scan_limit" && code != "model_metadata_limit" {
		s.result.Diagnostics.MetadataFailures++
	}
	if s.result.Diagnostics.ModelReadLimitReached && (code == "model_header_unavailable" || code == "model_weight_header_unavailable" || code == "model_artifact_unavailable" || code == "model_card_unavailable" || code == "model_index_unavailable") {
		code = "model_metadata_budget_exhausted"
	}
	if len(s.result.Issues) >= 100 {
		return
	}
	message := "model metadata could not be inspected completely"
	switch code {
	case "model_config_unavailable":
		message = "model configuration could not be read or parsed"
	case "model_config_insufficient_evidence":
		message = "configuration lacks supported model identity fields; sibling model evidence was observed"
	case "model_config_scan_limit":
		message = "ordinary configuration scan budget exhausted; model-specific budget is separate"
	case "model_metadata_limit", "model_metadata_budget_exhausted":
		message = "model-specific metadata read budget exhausted"
	case "model_weight_outside_admitted_files":
		message = "referenced model weight is absent or excluded from the scan plan"
	}

	if code == "model_weight_hash_unavailable" {
		message = "model artifact SHA-256 could not be verified"
	}
	s.result.Issues = append(s.result.Issues, model.Issue{Collector: "ai-models", Target: s.scope, Status: "incomplete", Code: code, Path: p, Message: message})
}
func (s *modelScanner) location(p string) string {
	if s.scope != "" {
		return s.scope + "/" + p
	}
	return p
}
func (s *modelScanner) properties(p string) []property {
	return []property{prop("observation", "local-model-metadata"), prop("path", s.location(p)), prop("runtime-state", "not-observed"), prop("weight-digest", "not-collected"), prop("training-data", "not-observed")}
}
func (s *modelScanner) recordRemaining(p string) {
	if s.remaining == nil {
		s.remaining = map[string]bool{}
	}
	if s.remaining[p] {
		return
	}
	s.remaining[p] = true
	s.result.Diagnostics.RemainingArtifacts++
	if len(s.result.Diagnostics.RemainingPaths) < 100 {
		s.result.Diagnostics.RemainingPaths = append(s.result.Diagnostics.RemainingPaths, p)
	}
}
func (s *modelScanner) modelReadLimit() int {
	if s.readLimit > 0 {
		return s.readLimit
	}
	return maxModelReads
}
func (s *modelScanner) open(p string) (*os.File, os.FileInfo, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, nil, err
	}
	if !s.admitted[p] {
		return nil, nil, fmt.Errorf("model path outside admitted files")
	}
	if modelConfigPath(p) && !s.evidenceDirs[path.Dir(p)] {
		if s.configReads >= maxConfigReads {
			s.result.Diagnostics.ConfigReadLimitReached = true
			s.result.Diagnostics.ConfigsSkipped++
			return nil, nil, fmt.Errorf("ordinary config budget exhausted")
		}
		s.configReads++
	} else {
		if s.reads >= s.modelReadLimit() {
			s.recordRemaining(p)
			s.result.Diagnostics.ModelReadLimitReached = true
			return nil, nil, fmt.Errorf("model metadata budget exhausted")
		}
		s.reads++
	}
	return s.plan.OpenModelHeader(s.root, p)
}
func (s *modelScanner) json(p string) (map[string]json.RawMessage, string, error) {
	f, st, err := s.open(p)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	limit := int64(maxEvidenceBytes)
	if modelConfigPath(p) {
		limit = maxConfigEvidenceBytes
	}
	if st.Size() > limit {
		return nil, "", fmt.Errorf("model metadata exceeds limit")
	}
	b, err := io.ReadAll(io.LimitReader(&contextReader{s.ctx, f}, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, "", fmt.Errorf("model metadata unreadable")
	}
	after, err := f.Stat()
	if err != nil || st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) {
		return nil, "", fmt.Errorf("model metadata changed")
	}
	if err := uniqueJSON(b); err != nil {
		if modelConfigPath(p) && bytes.Contains(b, []byte(`"model_type"`)) && (bytes.Contains(b, []byte(`"architectures"`)) || bytes.Contains(b, []byte(`"hidden_size"`))) {
			return nil, "", errModelConfigInvalid
		}
		return nil, "", err
	}
	var doc map[string]json.RawMessage
	if json.Unmarshal(b, &doc) != nil || doc == nil {
		return nil, "", fmt.Errorf("invalid metadata object")
	}
	hash := sha256.Sum256(b)
	return doc, hex.EncodeToString(hash[:]), nil
}
func rawText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil || !textOK(s, false) {
		return ""
	}
	return s
}
func numeric(raw json.RawMessage) string {
	var n json.Number
	if json.Unmarshal(raw, &n) != nil {
		return ""
	}
	value, err := n.Float64()
	if err != nil || value < 0 {
		return ""
	}
	return n.String()
}
func (s *modelScanner) huggingFace(p string) {
	if s.modelDirs[path.Dir(p)] {
		return
	}
	doc, digest, err := s.json(p)
	if err != nil {
		if !s.evidenceDirs[path.Dir(p)] && s.result.Diagnostics.ConfigReadLimitReached {
			return
		}
		s.result.Diagnostics.ConfigsUnreadable++
		if s.evidenceDirs[path.Dir(p)] || errors.Is(err, errModelConfigInvalid) {
			code := "model_config_unavailable"
			if s.result.Diagnostics.ModelReadLimitReached {
				code = "model_metadata_budget_exhausted"
			}
			s.issue(p, code)
		}
		return
	}
	fields := modelConfigFields(doc, 0)
	typ := rawText(doc["model_type"])
	if typ == "" {
		typ = rawText(fields["model_type"])
	}
	var arch []string
	_ = json.Unmarshal(doc["architectures"], &arch)
	if len(arch) == 0 {
		_ = json.Unmarshal(fields["architectures"], &arch)
	}
	validArch := false
	for _, a := range arch {
		if textOK(a, true) {
			validArch = true
		}
	}
	dimension := numeric(fields["hidden_size"]) != "" || numeric(fields["d_model"]) != "" || numeric(fields["n_embd"]) != ""
	// Settings files require both an architecture and a dimension because they
	// commonly contain non-model application configuration.
	if path.Base(p) == "settings.json" && !(typ != "" && validArch && dimension) {
		s.result.Diagnostics.ConfigsWithoutEvidence++
		return
	}
	// A directory label or arbitrary name field is not evidence of a model.
	if !(typ != "" && (validArch || dimension)) && !(validArch && (dimension || s.evidenceDirs[path.Dir(p)])) {
		s.result.Diagnostics.ConfigsWithoutEvidence++
		if s.evidenceDirs[path.Dir(p)] {
			s.issue(p, "model_config_insufficient_evidence")
		}
		return
	}
	s.modelDirs[path.Dir(p)] = true
	props := s.properties(p)
	props = append(props, prop("format", "huggingface"), prop("metadata-sha256", digest))
	if typ != "" {
		props = append(props, prop("config:model_type", typ))
	}
	for _, k := range []string{"hidden_size", "d_model", "n_embd", "intermediate_size", "num_hidden_layers", "num_attention_heads", "num_key_value_heads", "head_dim", "max_position_embeddings", "vocab_size", "rope_theta", "num_experts", "num_experts_per_tok"} {
		if value := numeric(fields[k]); value != "" {
			props = append(props, prop("config:"+k, value))
		}
	}
	for _, k := range []string{"torch_dtype", "dtype", "transformers_version"} {
		if value := rawText(fields[k]); value != "" {
			props = append(props, prop("config:"+k, value))
		}
	}
	for _, a := range arch {
		if textOK(a, true) {
			props = append(props, prop("config:architecture", a))
		}
	}
	rawQuantization := fields["quantization_config"]
	if len(rawQuantization) == 0 {
		rawQuantization = fields["quantization"]
	}
	if raw := rawQuantization; len(raw) > 0 {
		var quant map[string]json.RawMessage
		if json.Unmarshal(raw, &quant) == nil {
			for _, k := range []string{"quant_method", "bits", "group_size", "mode"} {
				v := rawText(quant[k])
				if v == "" {
					v = numeric(quant[k])
				}
				if v != "" {
					props = append(props, prop("config:quantization:"+k, v))
				}
			}
		}
	}
	name := path.Base(path.Dir(p))
	if name == "." {
		name = path.Base(s.plan.Root)
		if name == "." || name == "/" {
			name = typ
		}
	}
	// Explicit portable model identifiers may name otherwise generic version
	// directories. Absolute paths and URLs are never copied from configuration.
	for _, key := range []string{"_name_or_path", "model_name"} {
		if value := rawText(fields[key]); huggingFaceRepo.MatchString(value) || safeModelName.MatchString(value) {
			name = value
			props = append(props, prop("config:identity-source", key))
			break
		}
	}
	// Repository names are recorded only when explicitly encoded in the cache path.
	parts, offset := strings.Split(p, "/"), 0
	// The documented layout passes the models--owner--name directory itself as the root.
	if base := path.Base(s.plan.Root); strings.HasPrefix(base, "models--") {
		parts, offset = append([]string{base}, parts...), 1
	}
	repoDir, revision, repoFound := "", "", false
	for i, part := range parts {
		if strings.HasPrefix(part, "models--") {
			repo := strings.ReplaceAll(strings.TrimPrefix(part, "models--"), "--", "/")
			if textOK(repo, true) {
				props = append(props, prop("cache-repository", repo))
				name = repo
				repoDir, repoFound = strings.Join(parts[offset:i+1], "/"), true
			}
		}
		if part == "snapshots" && i+1 < len(parts)-1 && len(parts[i+1]) == 40 {
			if _, err := hex.DecodeString(parts[i+1]); err == nil {
				props = append(props, prop("cache-revision", parts[i+1]))
				revision = parts[i+1]
			}
		}
	}
	if repoFound && revision != "" {
		for _, refName := range s.cacheRefs(repoDir, revision) {
			props = append(props, prop("cache-ref", refName))
		}
	}
	id := ref("discovered-model", s.scope, s.plan.Root, p)
	c := object{"type": "machine-learning-model", "bom-ref": id, "name": name, "properties": props, "modelCard": object{"properties": []property{prop("coverage", "local configuration; publisher, model lineage, training and evaluation data require evidence")}}}
	// Only a snapshots/<revision> path is Hugging Face cache layout evidence.
	if repoFound && revision != "" {
		if purl := huggingFacePURL(name, revision); purl != "" {
			c["purl"] = purl
		}
	}
	var cardTargets []string
	for _, cardName := range []string{"README.md", "model_card.md", "MODEL_CARD.md"} {
		readme := path.Join(path.Dir(p), cardName)
		if !s.admitted[readme] {
			continue
		}
		card, err := s.readModelCard(readme)
		switch {
		case err != nil:
			s.issue(readme, "model_card_unavailable")
		case card != nil:
			props, cardTargets = card.apply(s, c, id, readme, props)
		}
		if card != nil {
			break
		}
	}
	shards := map[string]bool{}
	prefix := path.Dir(p)
	index := path.Join(prefix, "model.safetensors.index.json")
	if s.admitted[index] {
		idx, indexDigest, err := s.json(index)
		if err != nil {
			s.issue(index, "model_index_unavailable")
		} else {
			var weights map[string]string
			if json.Unmarshal(idx["weight_map"], &weights) != nil || len(weights) > 200000 {
				s.issue(index, "model_index_invalid")
			} else {
				props = append(props, prop("index-sha256", indexDigest), prop("index:tensor-count", strconv.Itoa(len(weights))))
				for _, file := range weights {
					if file != "" && path.Base(file) == file && strings.HasSuffix(file, ".safetensors") {
						shards[path.Join(prefix, file)] = true
					} else {
						s.issue(index, "model_index_invalid")
					}
				}
			}
		}
	} else {
		for candidate := range s.admitted {
			if path.Dir(candidate) == prefix && strings.HasSuffix(candidate, ".safetensors") {
				shards[candidate] = true
			}
		}
	}
	list := make([]string, 0, len(shards))
	for file := range shards {
		list = append(list, file)
	}
	sort.Strings(list)
	targets := []string{}
	var observedBytes int64
	unavailable := 0
	for _, file := range list {
		if !s.admitted[file] {
			s.artifacts[file] = false
			unavailable++
			s.issue(file, "model_weight_outside_admitted_files")
			continue
		}
		weight, err := s.weight(file, false)
		if err != nil {
			unavailable++
			s.issue(file, "model_weight_header_unavailable")
			continue
		}
		s.result.Components = append(s.result.Components, weight)
		for _, item := range weight["properties"].([]property) {
			if item.Name == "koda:domain:artifact-size" {
				n, _ := strconv.ParseInt(item.Value, 10, 64)
				observedBytes += n
			}
		}
		s.claimed[file] = true
		targets = append(targets, weight["bom-ref"].(string))
	}
	props = append(props, prop("weight-bytes-observed", strconv.FormatInt(observedBytes, 10)), prop("weight-files-observed", strconv.Itoa(len(targets))), prop("weight-files-unavailable", strconv.Itoa(unavailable)), prop("weight-files-referenced", strconv.Itoa(len(shards))))
	// PyTorch weights, training state (training_args.bin, optimizer.pt) and ONNX
	// exports next to the configuration belong to this model, not to models of
	// their own. The model reports the least safe pickle among them.
	var artifacts []string
	for candidate := range s.admitted {
		if path.Dir(candidate) == prefix && !s.claimed[candidate] && pickleModelFile(candidate) {
			artifacts = append(artifacts, candidate)
		}
	}
	sort.Strings(artifacts)
	worst, failed, partial := "", 0, false
	for _, file := range artifacts {
		s.claimed[file] = true // a failure is reported once here, not again as a standalone model
		artifact, err := s.weight(file, false)
		if err != nil {
			s.issue(file, "model_artifact_unavailable")
			failed++
			// An uninspected checkpoint may import anything when loaded.
			if !strings.EqualFold(path.Ext(file), ".onnx") && pickleSafetyRank[worst] < pickleSafetyRank["unknown-imports"] {
				worst = "unknown-imports"
			}
			continue
		}
		s.result.Components = append(s.result.Components, artifact)
		targets = append(targets, artifact["bom-ref"].(string))
		for _, item := range artifact["properties"].([]property) {
			switch {
			case item.Name == "koda:domain:pickle:safety" && pickleSafetyRank[item.Value] > pickleSafetyRank[worst]:
				worst = item.Value
			case item.Name == "koda:domain:pickle:inspection" && item.Value == "incomplete":
				partial = true
			}
		}
	}
	if len(artifacts) > 0 {
		props = append(props, prop("artifact-files-observed", strconv.Itoa(len(artifacts)-failed)), prop("artifact-files-unavailable", strconv.Itoa(failed)))
	}
	// artifact-inspection names a method on file components; this is a status.
	if failed > 0 || partial {
		props = append(props, prop("artifact-inspection-status", "incomplete"))
	}
	if worst != "" {
		props = append(props, prop("artifact-pickle-safety", worst))
	}
	c["properties"] = props
	s.result.Components = append(s.result.Components, c)
	targets = append(targets, cardTargets...)
	if len(targets) > 0 {
		s.result.Dependencies = append(s.result.Dependencies, object{"ref": id, "dependsOn": targets})
	}
}
func (s *modelScanner) weight(p string, standalone bool) (object, error) {
	if _, seen := s.artifacts[p]; !seen {
		s.artifacts[p] = false
	}
	f, st, err := s.open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	observed, err := artifactHeader(f, st.Size(), p)
	if err != nil || len(observed) == 0 {
		return nil, fmt.Errorf("model header unreadable")
	}
	after, err := f.Stat()
	if err != nil || st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) {
		return nil, fmt.Errorf("model artifact changed")
	}
	props := append(s.properties(p), prop("artifact-size", strconv.FormatInt(st.Size(), 10)))
	props = append(props, observed...)
	kind := "file"
	if standalone {
		kind = "machine-learning-model"
		props = append(props, prop("model-completeness", "individual-file; sibling shards and serving state unverified"))
	}
	s.artifacts[p] = true
	c := object{"type": kind, "bom-ref": ref("discovered-weight", s.scope, s.plan.Root, p), "name": path.Base(p), "properties": props}
	if s.hasher != nil && !strings.EqualFold(path.Base(p), "training_args.bin") {
		result, err := s.hasher.Hash(s.ctx, f, st, func() (os.FileInfo, error) {
			again, info, err := s.plan.OpenModelHeader(s.root, p)
			if err == nil {
				again.Close()
			}
			return info, err
		}, s.location(p))
		if err != nil {
			s.issue(p, "model_weight_hash_unavailable")
			c["properties"] = updateWeightDigest(props, "unverified")
		} else {
			c["hashes"] = hashes(result.SHA256)
			c["properties"] = append(updateWeightDigest(props, "sha256-observed"), prop("weight-digest-source", result.Source))
			if _, counted := s.weightHashes[p]; !counted {
				s.weightHashes[p] = result.Source
			}
		}
	}
	return c, nil
}
func updateWeightDigest(props []property, state string) []property {
	for i := range props {
		if props[i].Name == "koda:domain:weight-digest" {
			props[i].Value = state
			return props
		}
	}
	return append(props, prop("weight-digest", state))
}
func (s *modelScanner) ollama(p string) {
	if strings.Contains(p, "/blobs/") {
		return
	}
	doc, digest, err := s.json(p)
	if err != nil {
		return
	}
	var layers []struct {
		MediaType, Digest string
		Size              int64
	}
	if json.Unmarshal(doc["layers"], &layers) != nil || len(layers) > 128 {
		return
	}
	base := strings.SplitN("/"+p, "/models/manifests/", 2)
	blobRoot := "models/blobs"
	if strings.HasPrefix(p, "manifests/") {
		base = []string{"", strings.TrimPrefix(p, "manifests/")}
		blobRoot = "blobs"
	}
	if len(base) != 2 {
		return
	}
	props := s.properties(p)
	props = append(props, prop("format", "ollama-manifest"), prop("metadata-sha256", digest))
	id := ref("ollama-manifest", s.scope, s.plan.Root, p)
	targets := []string{}
	modelLayers := 0
	for _, layer := range layers {
		if layer.MediaType != "application/vnd.ollama.image.model" {
			continue
		}
		modelLayers++
		sha := strings.TrimPrefix(layer.Digest, "sha256:")
		if !digestOK(sha) {
			s.issue(p, "ollama_digest_invalid")
			continue
		}
		props = append(props, prop("manifest:model-layer-sha256", sha))
		blob := strings.TrimPrefix(path.Join(base[0], blobRoot, "sha256-"+sha), "/")
		if !s.admitted[blob] {
			s.artifacts[blob] = false
			props = append(props, prop("manifest:model-layer-state", "outside-admitted-files"))
			continue
		}
		c, err := s.weight(blob, false)
		if err != nil {
			s.issue(blob, "ollama_header_unavailable")
			continue
		}
		s.result.Components = append(s.result.Components, c)
		s.claimed[blob] = true
		targets = append(targets, c["bom-ref"].(string))
	}
	if modelLayers == 0 {
		return
	}
	s.result.Components = append(s.result.Components, object{"type": "machine-learning-model", "bom-ref": id, "name": base[1], "properties": props})
	if len(targets) > 0 {
		s.result.Dependencies = append(s.result.Dependencies, object{"ref": id, "dependsOn": targets})
	}
}

// AddDiscoveredModels extends existing explicitly supplied model evidence using
// the same IDs and source distinction in both CycloneDX versions.
func AddDiscoveredModels(ctx context.Context, documents map[string][]byte, discoveries []ModelDiscovery, include17 bool) error {
	var components, dependencies []object
	var issues []model.Issue
	var diagnosticProps []property
	coverage := "admitted local model metadata; weight contents and runtime state unverified"
	weightDigest := "not-collected"
	for _, d := range discoveries {
		if !reflect.DeepEqual(d.Diagnostics, ModelDiagnostics{}) {
			raw, _ := json.Marshal(d.Diagnostics)
			diagnosticProps = append(diagnosticProps, prop("discovery-diagnostics", string(raw)))
		}
		if d.Artifacts.FullHashPaths > 0 {
			coverage = "admitted local model metadata and reported full-file hashes; runtime state unverified"
			weightDigest = "reported-per-artifact"
		}
		issues = append(issues, d.Issues...)
		components = append(components, d.Components...)
		dependencies = append(dependencies, d.Dependencies...)
	}
	return mergeDiscovered(ctx, documents, "aibom", coverage,
		append([]property{prop("discovery", "admitted-local-files"), prop("discovery-weight-digest", weightDigest), prop("discovery-runtime-state", "not-observed")}, diagnosticProps...),
		map[string][]object{"components": components, "dependencies": dependencies}, issues, include17)
}

// AddDiscoveredServices adds backends declared by local proxies to the SaaSBOM.
func AddDiscoveredServices(ctx context.Context, documents map[string][]byte, discoveries []ServiceDiscovery, include17 bool) error {
	var services []object
	var issues []model.Issue
	for _, d := range discoveries {
		issues = append(issues, d.Issues...)
		services = append(services, d.Services...)
	}
	return mergeDiscovered(ctx, documents, "saasbom", "backends declared in local proxy configuration; reachability and use unverified",
		[]property{prop("discovery", "admitted-proxy-configuration"), prop("discovery-runtime-state", "not-observed")},
		map[string][]object{"services": services}, issues, include17)
}

// mergeDiscovered appends discovered items to kind's document, creating it when
// absent, and rewrites both CycloneDX versions.
func mergeDiscovered(ctx context.Context, documents map[string][]byte, kind, coverage string, discoveryProps []property, items map[string][]object, issues []model.Issue, include17 bool) error {
	count := 0
	for _, list := range items {
		count += len(list)
	}
	if count == 0 && len(issues) == 0 {
		hasDiagnostics := false
		for _, p := range discoveryProps {
			if p.Name == "koda:domain:discovery-diagnostics" {
				hasDiagnostics = true
			}
		}
		if !hasDiagnostics {
			return ctx.Err()
		}
	}
	if documents == nil {
		return fmt.Errorf("%s document destination is nil", kind)
	}
	doc := object{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": object{"properties": []property{prop("kind", kind), prop("coverage", coverage)}}, "compositions": []object{{"aggregate": "incomplete"}}}
	if raw := documents[kind+".cdx.json"]; len(raw) > 0 {
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if err := decoder.Decode(&doc); err != nil {
			return err
		}
	}
	metadata, _ := doc["metadata"].(map[string]any)
	if metadata == nil {
		metadata = object{}
		doc["metadata"] = metadata
	}
	var properties []property
	encoded, _ := json.Marshal(metadata["properties"])
	_ = json.Unmarshal(encoded, &properties)
	properties = append(properties, discoveryProps...)
	issueCounts := map[string]int{}
	for _, issue := range issues {
		issueCounts[issue.Code]++
		if kind == "aibom" {
			detail, _ := json.Marshal(issue)
			properties = append(properties, prop("discovery-issue-detail", string(detail)))
		}
	}
	status := "metadata-observed"
	if count == 0 && kind == "aibom" {
		status = "no-model-evidence"
	}
	if len(issues) > 0 {
		status = "incomplete"
	}
	properties = append(properties, prop("discovery-status", status), prop("discovery-issue-count", fmt.Sprint(len(issues))))
	codes := make([]string, 0, len(issueCounts))
	for code := range issueCounts {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	for _, code := range codes {
		properties = append(properties, prop("discovery-issue:"+code, fmt.Sprint(issueCounts[code])))
	}
	metadata["properties"] = properties
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		existing := []any{}
		if v, ok := doc[key].([]any); ok {
			existing = v
		}
		seen := map[string]bool{}
		idField := "bom-ref"
		if key == "dependencies" {
			idField = "ref"
		}
		for _, v := range existing {
			if o, ok := v.(map[string]any); ok {
				if id, ok := o[idField].(string); ok {
					seen[id] = true
				}
			}
		}
		for _, v := range items[key] {
			if err := ctx.Err(); err != nil {
				return err
			}
			id := v[idField].(string)
			if seen[id] {
				continue
			}
			seen[id] = true
			existing = append(existing, v)
		}
		if len(existing) > 0 {
			doc[key] = existing
		}
	}
	versions := []string{"1.6"}
	if include17 {
		versions = append(versions, "1.7")
	}
	for _, v := range versions {
		if err := ctx.Err(); err != nil {
			return err
		}
		doc["specVersion"] = v
		b, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return err
		}
		name := kind + ".cdx.json"
		if v == "1.7" {
			name = kind + ".cdx-1.7.json"
		}
		documents[name] = append(b, '\n')
	}
	return nil
}

// MarkServingModels annotates host-path discovered models that a running model
// server was started with: its path equals or contains the server's model
// path, or its cache repository equals the server's repository ID. Named-volume
// models match by repository ID only, because a containerized server names
// paths inside its container. The process reference shows intent at start-up;
// the server may since have loaded another model.
func MarkServingModels(discoveries []ModelDiscovery, links []model.ProcessLink) {
	for _, d := range discoveries {
		if d.Scope != "" && !d.HostPath {
			continue // container and multi-target paths are not host paths
		}
		for _, c := range d.Components {
			props, _ := c["properties"].([]property)
			if c["type"] != "machine-learning-model" || props == nil {
				continue
			}
			location, repo := "", ""
			for _, p := range props {
				switch p.Name {
				case "koda:domain:path":
					location = p.Value
				case "koda:domain:cache-repository":
					repo = p.Value
				}
			}
			matched := false
			for _, l := range links {
				for _, r := range l.ModelReferences {
					if r == repo || location == r || strings.HasPrefix(location, r+"/") {
						props = append(props, prop("serving-process", fmt.Sprintf("pid %d %s", l.PID, l.Executable)))
						matched = true
						break
					}
				}
			}
			if !matched {
				continue
			}
			for i := range props {
				if props[i].Name == "koda:domain:runtime-state" {
					props[i].Value = "referenced-by-running-process"
				}
			}
			c["properties"] = props
		}
	}
}

// Hugging Face owner/name repository IDs; keep in step with hostcontext.repositoryID,
// which MarkServingModels matches against cache-repository.
var huggingFaceRepo = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}/[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)

// huggingFacePURL returns pkg:huggingface/owner/name[@revision], or "" when repo is not an owner/name ID.
func huggingFacePURL(repo, revision string) string {
	if !huggingFaceRepo.MatchString(repo) {
		return ""
	}
	owner, name, _ := strings.Cut(repo, "/")
	return packageurl.NewPackageURL(packageurl.TypeHuggingface, owner, name, strings.ToLower(revision), nil, "").ToString()
}
