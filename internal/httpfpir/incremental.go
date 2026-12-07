package httpfpir

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	fb "scanplatform/internal/fingerprintbundle"
)

const IncrementalSchema = "shen-http-fp-incremental-shadow-v2"

var ErrIncompatibleIncremental = errors.New("incompatible offline incremental contract; reimport saved sources with the reviewed converter")
var ErrAmbiguousPassiveIdentity = errors.New("ambiguous passive source identity")

// CompileStamp freezes every dependency of this offline conversion. Epochs
// invalidate artifacts; they do not select a different implementation/policy.
type CompileStamp struct {
	Schema, Canonicalization, Adapter, Profile, View string
	RegexPolicy, SafetyPolicy                        string
	Toolchain                                        string
	ConverterEpoch, PolicyEpoch, SelectionEpoch      string
	AliasRevision                                    string
}

func CurrentCompileStamp(aliases string) CompileStamp {
	return CompileStamp{Schema: Schema, Canonicalization: Canonicalization, Adapter: AdapterVersion, Profile: Profile, View: ViewVersion, RegexPolicy: "ValidateProgram-RE2-v1", SafetyPolicy: "passive-offline-only-v1", Toolchain: runtime.Version(), AliasRevision: aliases}
}

func compatibleCompileStamp(s CompileStamp) bool {
	return s.Schema == Schema && s.Canonicalization == Canonicalization && s.Adapter == AdapterVersion && s.Profile == Profile && s.View == ViewVersion && s.RegexPolicy == "ValidateProgram-RE2-v1" && s.SafetyPolicy == "passive-offline-only-v1"
}

// LocalOverlay mirrors the existing distinction between content edits, enabled
// overrides and deleted tombstones. Content is a replacement source object,
// never an executable template. A nil overlay map inherits the previous state;
// an explicit map replaces that state (an empty map clears all local edits).
type LocalOverlay struct {
	Content []byte `json:"content"`
	Enabled *bool  `json:"enabled,omitempty"`
	Deleted bool   `json:"deleted,omitempty"`
}

type CompileRequest struct {
	Stamp                                    CompileStamp `json:"stamp"`
	Source, Repository, Path, SourceIdentity string
	RawSHA256, CanonicalSHA256, LoadStatus   string
	OverlaySHA256, DependencyGraph           string
}

// CachedConversion holds portable IR, not Go regexp/automaton memory. Even a
// cache hit is digest/version/limit checked with ValidateProgram on load.
type CachedConversion struct {
	Request CompileRequest `json:"request"`
	Status  string         `json:"status"`
	Reason  string         `json:"reason"`
	Program *Program       `json:"program,omitempty"`
}

type LastGood struct {
	Input    PassiveInput `json:"input"`
	Overlay  LocalOverlay `json:"overlay"`
	Artifact string       `json:"artifact_sha256"`
}

type IncrementalRecord struct {
	LineageID       string       `json:"lineage_id"`
	Slot            int          `json:"slot"`
	Input           PassiveInput `json:"input"`
	UpstreamPresent bool         `json:"upstream_present"`
	Overlay         LocalOverlay `json:"overlay"`
	Change          string       `json:"change"`
	Moved           bool         `json:"moved"`
	AmbiguousEdit   bool         `json:"ambiguous_edit"`
	DuplicateOf     string       `json:"duplicate_of,omitempty"`
	Action          string       `json:"action"`
	Disposition     string       `json:"disposition"`
	Invalidations   []string     `json:"invalidations,omitempty"`
	CacheKey        string       `json:"cache_key"`
	Candidate       string       `json:"candidate_artifact_sha256"`
	LastGood        *LastGood    `json:"last_known_good,omitempty"`
	Enabled         bool         `json:"offline_enabled"`
	Conflict        string       `json:"conflict,omitempty"`
}

type IncrementalStats struct {
	SourceItems, Added, Modified, Unchanged, Removed, Reordered int
	DuplicateOccurrences, Converted, AdapterCalls, Reused       int
	Invalidated, Rebuilt, Rejected, KeptLastGood, Retried       int
	LocalPreserved, Tombstones, FullVerificationCalls           int
}

// IncrementalSnapshot is self-contained so cache loss cannot erase last-good
// provenance. Old materializations retain their own request stamp and source
// revision; a mixed snapshot is explicitly blocked, never a publication.
type IncrementalSnapshot struct {
	Schema     string                      `json:"schema"`
	ID         string                      `json:"snapshot_id"`
	Previous   string                      `json:"previous_snapshot_id,omitempty"`
	Stamp      CompileStamp                `json:"compile_stamp"`
	Records    []IncrementalRecord         `json:"records"`
	Artifacts  map[string]CachedConversion `json:"artifacts"`
	Stats      IncrementalStats            `json:"stats"`
	Blocked    bool                        `json:"blocked_by_rejection"`
	validation *incrementalValidation
}

// Only constructors install this private memo. Exported mutable fields are
// fingerprinted on every call; changing them (even with a recomputed ID) must
// pass full validation again. The mutex also permits concurrent read-only use.
type incrementalValidation struct {
	mu sync.Mutex
	id string
}

func requestFor(in PassiveInput, overlay LocalOverlay, stamp CompileStamp, graph string) CompileRequest {
	raw := in.Item.Raw
	canonicalSHA := in.Item.CanonicalSHA256 // All callers have validated the source input.
	if overlay.Content != nil {
		raw = overlay.Content
		canonical, _ := fb.CanonicalRecord(raw) // Invalid local candidates are staged.
		canonicalSHA = fb.Digest(canonical)
	}
	if in.Item.Container.Source != "wappalyzer" {
		graph = ""
	}
	return CompileRequest{stamp, in.Item.Container.Source, in.Item.Container.Repository, in.Item.Container.Path, lineageBase(in), fb.Digest(raw), canonicalSHA, in.LoadStatus, ID("local-overlay", overlay), graph}
}

// Graph changes conservatively invalidate Wapp's binding/selection artifacts,
// including its retained rules. Ordinary matcher edits do not change the graph.
// ponytail: invalidate the whole Wapp source; use dependency closures only if
// measured update cost warrants a graph compiler. No graph is executed here.
func passiveGraphRevision(rows []IncrementalRecord) string {
	type member struct {
		Name      string                     `json:"name"`
		Relations map[string]json.RawMessage `json:"relations"`
		Enabled   *bool                      `json:"enabled"`
		Deleted   bool                       `json:"deleted"`
		Invalid   string                     `json:"invalid,omitempty"`
	}
	graph := map[string]member{}
	for _, row := range rows {
		if row.Input.Item.Container.Source != "wappalyzer" || !row.UpstreamPresent && row.Overlay.Content == nil {
			continue
		}
		raw := row.Input.Item.Raw
		if row.Overlay.Content != nil {
			raw = row.Overlay.Content
		}
		m := member{Name: row.Input.Item.UpstreamID, Relations: map[string]json.RawMessage{}, Enabled: row.Overlay.Enabled, Deleted: row.Overlay.Deleted}
		var fields map[string]json.RawMessage
		if err := StrictJSON(raw, &fields); err != nil {
			m.Invalid = fb.Digest(raw)
		} else {
			for _, key := range []string{"cats", "implies", "excludes", "requires", "requiresCategory"} {
				if fields[key] != nil {
					m.Relations[key], _ = fb.CanonicalRecord(fields[key])
				}
			}
		}
		graph[row.LineageID] = m
	}
	return ID("passive-wapp-dependency-graph", graph)
}

func compilePassive(in PassiveInput, overlay LocalOverlay, request CompileRequest) (CachedConversion, bool) {
	a := CachedConversion{Request: request}
	if in.LoadStatus != "loaded" {
		a.Status, a.Reason = Rejected, "legacy:"+in.LoadStatus
		return a, false // Local edits/pinned_enabled cannot override admission.
	}
	raw := in.Item.Raw
	if overlay.Content != nil {
		raw = overlay.Content
	}
	a.Program, a.Status, a.Reason = Convert(in.Item.Container.Source, raw)
	return a, true
}

func validateConversion(a CachedConversion) error {
	if !compatibleCompileStamp(a.Request.Stamp) {
		return ErrIncompatibleIncremental
	}
	if a.Reason == "" || (a.Status == Equivalent) != (a.Program != nil) {
		return fmt.Errorf("invalid cached conversion")
	}
	switch a.Status {
	case Equivalent, Retained, CatalogOnly, Rejected:
	default:
		return fmt.Errorf("invalid cached conversion status")
	}
	if a.Program != nil {
		expected := map[string]string{"ehole": "ehole-v2", "goby": "goby-bool-v1", "fingers": "fingers-http-v1", "fingerprinthub": "neutron-http-local-v1", "wappalyzer": "wappalyzer-v0.2.96-header-single"}[a.Request.Source]
		if expected == "" || a.Program.Semantics != expected {
			return fmt.Errorf("cached program changed source semantics")
		}
		return ValidateProgram(*a.Program)
	}
	return nil
}

func conversionBytes(a CachedConversion) []byte { b, _ := json.Marshal(a); return b }

// ReadOfflineFile bounds reads before allocation for both source and cache IO.
func ReadOfflineFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		return nil, fmt.Errorf("offline file exceeds limit")
	}
	return b, err
}

// WriteOfflineFile never exposes a partial cache/snapshot to the next import.
// Callers use separate output files; there is deliberately no default pointer.
func WriteOfflineFile(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".http-ir-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func loadConversion(dir, key string, request CompileRequest) (CachedConversion, string) {
	b, err := ReadOfflineFile(filepath.Join(dir, key+".json"), MaxBytes)
	if os.IsNotExist(err) {
		return CachedConversion{}, "cache_missing"
	}
	var envelope struct {
		SHA256 string           `json:"sha256"`
		Value  CachedConversion `json:"value"`
	}
	if err != nil || StrictJSON(b, &envelope) != nil || envelope.SHA256 != fb.Digest(conversionBytes(envelope.Value)) || envelope.Value.Request != request || validateConversion(envelope.Value) != nil {
		return CachedConversion{}, "cache_corrupt"
	}
	if envelope.Value.Status == Rejected {
		return CachedConversion{}, "retry_rejected"
	}
	return envelope.Value, ""
}

func saveConversion(dir, key string, a CachedConversion) error {
	// Failed candidates must be retried rather than becoming negative cache hits.
	if a.Status == Rejected {
		return nil
	}
	b, err := json.Marshal(struct {
		SHA256 string           `json:"sha256"`
		Value  CachedConversion `json:"value"`
	}{fb.Digest(conversionBytes(a)), a})
	if err != nil {
		return err
	}
	return WriteOfflineFile(filepath.Join(dir, key+".json"), b)
}

// Reuse immutable occurrences and unique content matches before considering
// order. Remaining non-unique pairs cannot establish ownership of local state.
func matchPassive(inputs []PassiveInput, previous *IncrementalSnapshot) []IncrementalRecord {
	groups := map[string][]int{}
	if previous != nil {
		for i, row := range previous.Records {
			groups[lineageBase(row.Input)] = append(groups[lineageBase(row.Input)], i)
		}
	}
	matched := map[int]bool{}
	assign := make([]int, len(inputs))
	for i := range assign {
		assign[i] = -1
	}
	unique := func(key func(PassiveInput) string) {
		oldKeys, newKeys := map[string][]int{}, map[string][]int{}
		if previous != nil {
			for j, row := range previous.Records {
				if !matched[j] {
					k := lineageBase(row.Input) + ":" + key(row.Input)
					oldKeys[k] = append(oldKeys[k], j)
				}
			}
		}
		for i, in := range inputs {
			if assign[i] < 0 {
				k := lineageBase(in) + ":" + key(in)
				newKeys[k] = append(newKeys[k], i)
			}
		}
		for i, in := range inputs {
			if assign[i] >= 0 {
				continue
			}
			k := lineageBase(in) + ":" + key(in)
			if len(oldKeys[k]) == 1 && len(newKeys[k]) == 1 {
				j := oldKeys[k][0]
				assign[i], matched[j] = j, true
			}
		}
	}
	unique(func(in PassiveInput) string {
		return in.Item.Container.SHA256 + ":" + in.Item.Selector + ":" + in.Item.RawSHA256
	})
	unique(func(in PassiveInput) string { return in.Item.RawSHA256 })
	unique(func(in PassiveInput) string { return in.Item.CanonicalSHA256 })
	remaining := map[string][]int{}
	for i, in := range inputs {
		if assign[i] < 0 {
			remaining[lineageBase(in)] = append(remaining[lineageBase(in)], i)
		}
	}
	ambiguousOld, ambiguousNew := map[int]bool{}, map[int]bool{}
	for base, incoming := range remaining {
		var old []int
		for _, j := range groups[base] {
			if !matched[j] {
				old = append(old, j)
			}
		}
		if len(old) > 0 && (len(old) > 1 || len(incoming) > 1) {
			for _, j := range old {
				ambiguousOld[j] = true
			}
			for _, i := range incoming {
				ambiguousNew[i] = true
			}
		}
	}
	for i, in := range inputs {
		if assign[i] >= 0 {
			continue
		}
		for _, j := range groups[lineageBase(in)] {
			if !matched[j] {
				assign[i], matched[j] = j, true
				break
			}
		}
	}
	nextSlot := map[string]int{}
	if previous != nil {
		for _, row := range previous.Records {
			base := lineageBase(row.Input)
			if nextSlot[base] <= row.Slot {
				nextSlot[base] = row.Slot + 1
			}
		}
	}
	var rows []IncrementalRecord
	for i, in := range inputs {
		base := lineageBase(in)
		row := IncrementalRecord{Input: in, UpstreamPresent: true, Change: "added", AmbiguousEdit: ambiguousNew[i]}
		if j := assign[i]; j >= 0 {
			old := previous.Records[j]
			row.LineageID, row.Slot = old.LineageID, old.Slot
			row.AmbiguousEdit = old.AmbiguousEdit || ambiguousOld[j] || row.AmbiguousEdit
			if old.UpstreamPresent {
				row.Change = "unchanged"
				if old.Input.Item.RawSHA256 != in.Item.RawSHA256 || old.Input.LoadStatus != in.LoadStatus || old.Input.Name != in.Name {
					row.Change = "modified"
				}
			}
			row.Moved = old.Input.Item.Selector != in.Item.Selector
		} else {
			row.Slot = nextSlot[base]
			nextSlot[base]++
			row.LineageID = ID("incremental-lineage", struct {
				Base string
				Slot int
			}{base, row.Slot})
		}
		rows = append(rows, row)
	}
	if previous != nil {
		for j, old := range previous.Records {
			if !matched[j] {
				row := old
				row.UpstreamPresent, row.Change, row.Moved = false, "removed", false
				row.AmbiguousEdit = row.AmbiguousEdit || ambiguousOld[j]
				row.Action, row.Invalidations, row.LastGood = "", nil, nil
				rows = append(rows, row)
			}
		}
	}
	return rows
}

func identityConflict(row IncrementalRecord, previous *IncrementalSnapshot) error {
	return fmt.Errorf("%w: source=%s path=%s upstream_id=%q lineage=%s; cannot determine the owner of local state or last-good content; restore a trusted pre-ambiguity snapshot (input snapshot=%s parent=%s), then retain a unique content match or explicitly clear only the affected overlay there; no new snapshot was written", ErrAmbiguousPassiveIdentity, row.Input.Item.Container.Source, row.Input.Item.Container.Path, row.Input.Item.UpstreamID, row.LineageID, previous.ID, previous.Previous)
}

// ImportPassive performs no IO except local cache files. Inputs are the entire
// selected source inventory, not a patch: a missing source means retirement.
// It rebuilds occurrence/binding projections; global runtime indexes are absent.
func ImportPassive(inputs []PassiveInput, previous *IncrementalSnapshot, stamp CompileStamp, overlays map[string]LocalOverlay, cacheDir string, verifyFull bool) (*IncrementalSnapshot, error) {
	if !compatibleCompileStamp(stamp) || stamp.Toolchain != runtime.Version() || len(stamp.AliasRevision) != 64 || cacheDir == "" {
		return nil, fmt.Errorf("unsupported compile stamp/cache directory")
	}
	if previous != nil {
		if err := previous.ValidateIncremental(); err != nil {
			return nil, fmt.Errorf("previous snapshot: %w", err)
		}
	}
	if len(inputs) > fb.MaxRecords {
		return nil, fmt.Errorf("passive input count limit")
	}
	inputs = append([]PassiveInput(nil), inputs...)
	seenUnit := map[string]bool{}
	for i := range inputs {
		if err := validatePassiveInput(&inputs[i]); err != nil {
			return nil, err
		}
		if seenUnit[inputs[i].Unit.UnitKey] {
			return nil, fmt.Errorf("duplicate source occurrence/unit")
		}
		seenUnit[inputs[i].Unit.UnitKey] = true
	}
	s := &IncrementalSnapshot{Schema: IncrementalSchema, Stamp: stamp, Artifacts: map[string]CachedConversion{}, Records: matchPassive(inputs, previous), validation: &incrementalValidation{}}
	if len(s.Records) > fb.MaxRecords {
		return nil, fmt.Errorf("passive input/history count limit")
	}
	old := map[string]IncrementalRecord{}
	if previous != nil {
		s.Previous = previous.ID
		for _, row := range previous.Records {
			old[row.LineageID] = row
		}
	}
	known := map[string]bool{}
	for _, row := range s.Records {
		known[row.LineageID] = true
	}
	if overlays == nil {
		overlays = map[string]LocalOverlay{}
		for id, row := range old {
			overlays[id] = row.Overlay
		}
	}
	for id := range overlays {
		if !known[id] {
			return nil, fmt.Errorf("overlay references unknown lineage %q", id)
		}
	}
	for i := range s.Records {
		row := &s.Records[i]
		row.Overlay = overlays[row.LineageID]
		if row.AmbiguousEdit && (row.Overlay.Content != nil || row.Overlay.Enabled != nil || row.Overlay.Deleted || old[row.LineageID].LastGood != nil) {
			return nil, identityConflict(*row, previous)
		}
	}
	graph := passiveGraphRevision(s.Records)
	memory := map[string]CachedConversion{}
	duplicates := map[string]string{}
	for i := range s.Records {
		row := &s.Records[i]
		prior, existed := old[row.LineageID]
		if row.UpstreamPresent {
			s.Stats.SourceItems++
			switch row.Change {
			case "added":
				s.Stats.Added++
			case "modified":
				s.Stats.Modified++
			default:
				s.Stats.Unchanged++
			}
			if row.Moved {
				s.Stats.Reordered++
			}
			duplicateKey := ID("incremental-duplicate", struct{ Source, Path, Hash string }{row.Input.Item.Container.Source, row.Input.Item.Container.Path, row.Input.Item.CanonicalSHA256})
			row.DuplicateOf = duplicates[duplicateKey]
			if row.DuplicateOf != "" {
				s.Stats.DuplicateOccurrences++
			} else {
				duplicates[duplicateKey] = row.LineageID
			}
		} else {
			if prior.UpstreamPresent {
				s.Stats.Removed++
			}
			row.DuplicateOf = ""
			if row.Overlay.Content == nil {
				row.Candidate, row.CacheKey, row.Action, row.Disposition, row.Enabled = "", "", "retired", "retired", false
				if row.Overlay.Deleted {
					row.Action = "tombstoned"
					row.Disposition = "tombstoned"
					s.Stats.Tombstones++
				}
				if row.Overlay.Enabled != nil && *row.Overlay.Enabled {
					row.Conflict = "pinned_enabled cannot reactivate an upstream retirement"
				}
				continue
			}
			s.Stats.LocalPreserved++
			row.Conflict = "upstream retired; explicit local content retained for offline review"
		}
		request := requestFor(row.Input, row.Overlay, stamp, graph)
		row.CacheKey = ID("incremental-compile-request", request)
		if existed && prior.CacheKey != "" && prior.CacheKey != row.CacheKey {
			before := previous.Artifacts[prior.Candidate].Request
			if before.Stamp != request.Stamp {
				row.Invalidations = append(row.Invalidations, "compile_dependencies")
			}
			if before.RawSHA256 != request.RawSHA256 || before.CanonicalSHA256 != request.CanonicalSHA256 || before.LoadStatus != request.LoadStatus {
				row.Invalidations = append(row.Invalidations, "content_or_admission")
			}
			if before.OverlaySHA256 != request.OverlaySHA256 {
				row.Invalidations = append(row.Invalidations, "local_overlay")
			}
			if before.DependencyGraph != request.DependencyGraph {
				row.Invalidations = append(row.Invalidations, "dependency_graph")
			}
			s.Stats.Invalidated++
		}
		a, hit := memory[row.CacheKey]
		miss := ""
		if !hit {
			a, miss = loadConversion(cacheDir, row.CacheKey, request)
			hit = miss == ""
		}
		// An unchanged key must reproduce the previously verified artifact,
		// even if a damaged cache envelope contains a self-consistent checksum.
		if hit && existed && prior.CacheKey == row.CacheKey && prior.Candidate != fb.Digest(conversionBytes(a)) {
			hit, miss = false, "cache_corrupt"
		}
		if hit {
			row.Action = "reused"
			s.Stats.Reused++
		} else {
			row.Action = "converted"
			s.Stats.Converted++
			if existed && prior.CacheKey == row.CacheKey && previous.Artifacts[prior.Candidate].Status != Rejected && (miss == "cache_missing" || miss == "cache_corrupt") {
				row.Invalidations = append(row.Invalidations, miss)
				s.Stats.Rebuilt++
			}
			var called bool
			a, called = compilePassive(row.Input, row.Overlay, request)
			if called {
				s.Stats.AdapterCalls++
			}
			if err := validateConversion(a); err != nil {
				return nil, err
			}
			if err := saveConversion(cacheDir, row.CacheKey, a); err != nil {
				return nil, err
			}
		}
		if a.Status != Rejected {
			memory[row.CacheKey] = a
		}
		row.Candidate = fb.Digest(conversionBytes(a))
		row.Disposition = "candidate"
		s.Artifacts[row.Candidate] = a
		if verifyFull {
			full, called := compilePassive(row.Input, row.Overlay, request)
			if called {
				s.Stats.FullVerificationCalls++
			}
			if !bytes.Equal(conversionBytes(a), conversionBytes(full)) {
				return nil, fmt.Errorf("full conversion differs for %s", row.LineageID)
			}
		}
		row.Enabled = a.Status == Equivalent || a.Status == Retained
		if row.Overlay.Enabled != nil {
			row.Enabled = row.Enabled && *row.Overlay.Enabled
		}
		if row.Overlay.Deleted {
			row.Enabled = false
			row.Disposition = "tombstoned"
			s.Stats.Tombstones++
		} else if !row.Enabled {
			row.Disposition = "disabled_or_catalog_only"
		}
		if existed && prior.Candidate != "" && previous.Artifacts[prior.Candidate].Status == Rejected {
			s.Stats.Retried++
		}
		if a.Status == Rejected {
			row.Disposition = "rejected"
			s.Blocked = true
			s.Stats.Rejected++
			if existed {
				good := prior.LastGood
				if good == nil && prior.Candidate != "" && previous.Artifacts[prior.Candidate].Status != Rejected {
					good = &LastGood{prior.Input, prior.Overlay, prior.Candidate}
				}
				if good != nil {
					if row.AmbiguousEdit {
						return nil, identityConflict(*row, previous)
					}
					copy := *good
					row.LastGood = &copy
					row.Disposition = "last_known_good_for_review"
					s.Artifacts[good.Artifact] = previous.Artifacts[good.Artifact]
					s.Stats.KeptLastGood++
				}
			}
		}
	}
	s.ID = s.snapshotID()
	return s, s.ValidateIncremental()
}

func (s *IncrementalSnapshot) snapshotID() string {
	copy := *s
	copy.ID = ""
	return ID("incremental-shadow-snapshot", copy)
}

func (s *IncrementalSnapshot) ValidateIncremental() error {
	if s.Schema != IncrementalSchema || !compatibleCompileStamp(s.Stamp) {
		return fmt.Errorf("%w: ledger=%q adapter=%q view=%q profile=%q", ErrIncompatibleIncremental, s.Schema, s.Stamp.Adapter, s.Stamp.View, s.Stamp.Profile)
	}
	if len(s.Records) > fb.MaxRecords {
		return fmt.Errorf("invalid incremental snapshot identity/limits")
	}
	id := s.snapshotID()
	if s.ID != id {
		return fmt.Errorf("invalid incremental snapshot identity/limits")
	}
	if s.validation != nil {
		s.validation.mu.Lock()
		defer s.validation.mu.Unlock()
		if s.validation.id == id {
			return nil
		}
	}
	seen, used := map[string]bool{}, map[string]bool{}
	blocked := false
	graph := passiveGraphRevision(s.Records)
	check := func(in PassiveInput, overlay LocalOverlay, digest string, expectedStamp *CompileStamp) error {
		a, ok := s.Artifacts[digest]
		requestGraph := a.Request.DependencyGraph
		if expectedStamp != nil {
			requestGraph = graph
		}
		if !ok || fb.Digest(conversionBytes(a)) != digest || validateConversion(a) != nil || a.Request != requestFor(in, overlay, a.Request.Stamp, requestGraph) || expectedStamp != nil && a.Request.Stamp != *expectedStamp {
			return fmt.Errorf("invalid/missing incremental artifact")
		}
		used[digest] = true
		return nil
	}
	for _, row := range s.Records {
		if err := validatePassiveInput(&row.Input); err != nil {
			return err
		}
		base := lineageBase(row.Input)
		if row.Slot < 0 || row.LineageID != ID("incremental-lineage", struct {
			Base string
			Slot int
		}{base, row.Slot}) || seen[row.LineageID] {
			return fmt.Errorf("invalid/repeated incremental lineage")
		}
		seen[row.LineageID] = true
		if row.Candidate != "" {
			if err := check(row.Input, row.Overlay, row.Candidate, &s.Stamp); err != nil {
				return err
			}
			if row.CacheKey != ID("incremental-compile-request", s.Artifacts[row.Candidate].Request) {
				return fmt.Errorf("incremental cache key mismatch")
			}
			status := s.Artifacts[row.Candidate].Status
			blocked = blocked || status == Rejected
			enabled := status == Equivalent || status == Retained
			if row.Overlay.Enabled != nil {
				enabled = enabled && *row.Overlay.Enabled
			}
			if row.Enabled != (enabled && !row.Overlay.Deleted) {
				return fmt.Errorf("incremental enabled state bypasses admission/overlay")
			}
		} else if row.UpstreamPresent || row.Overlay.Content != nil || row.Enabled {
			return fmt.Errorf("missing candidate for a materialized row")
		}
		if row.LastGood != nil {
			good := row.LastGood
			goodInput := good.Input
			if err := validatePassiveInput(&goodInput); err != nil {
				return err
			}
			if err := check(goodInput, good.Overlay, good.Artifact, nil); err != nil {
				return err
			}
			if lineageBase(good.Input) != base || s.Artifacts[good.Artifact].Status == Rejected || s.Artifacts[row.Candidate].Status != Rejected {
				return fmt.Errorf("invalid last-known-good provenance")
			}
		}
	}
	if len(used) != len(s.Artifacts) {
		return fmt.Errorf("unreferenced incremental artifacts")
	}
	if s.Blocked != blocked {
		return fmt.Errorf("incremental rejection state mismatch")
	}
	if s.validation != nil {
		s.validation.id = id
	}
	return nil
}

func EncodeIncremental(s *IncrementalSnapshot) ([]byte, error) {
	if err := s.ValidateIncremental(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("incremental snapshot size limit")
	}
	return b, err
}

func DecodeIncremental(b []byte) (*IncrementalSnapshot, error) {
	var s IncrementalSnapshot
	if err := StrictJSON(b, &s); err != nil {
		return nil, err
	}
	s.validation = &incrementalValidation{}
	return &s, s.ValidateIncremental()
}

// CandidateStage makes the existing binding/source-unit projection auditable.
// Like Stage it inventories legacy rejections; it refuses newly failed legacy
// executable candidates and overlays. It is never a publication artifact.
func (s *IncrementalSnapshot) CandidateStage() (*Stage, error) {
	if err := s.ValidateIncremental(); err != nil {
		return nil, err
	}
	stage := NewStage()
	stage.AliasRevision = s.Stamp.AliasRevision
	for _, row := range s.Records {
		if !row.UpstreamPresent && row.Overlay.Content == nil {
			continue
		}
		if row.Overlay.Content != nil || row.Overlay.Enabled != nil || row.Overlay.Deleted {
			return nil, fmt.Errorf("overlays require the explicit shadow materialization ledger")
		}
		a := s.Artifacts[row.Candidate]
		if row.LastGood != nil || a.Status == Rejected && row.Input.Unit.LegacyExecutable {
			return nil, fmt.Errorf("failed candidate; inspect the last-good ledger")
		}
		item, unit := row.Input.Item, row.Input.Unit
		item.Status, item.Reason = a.Status, a.Reason
		unit.BindingIDs = nil
		if a.Status == CatalogOnly {
			unit.LegacyExecutable = false
		}
		stage.Add(item, unit, Binding{UnitKey: unit.UnitKey, ResultID: unit.ResultID, Engine: item.Container.Source, Name: row.Input.Name, Output: item.Raw}, a.Program)
	}
	return stage, stage.Validate()
}
