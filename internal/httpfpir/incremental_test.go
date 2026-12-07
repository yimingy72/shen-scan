package httpfpir

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	fb "scanplatform/internal/fingerprintbundle"
)

func passiveFixture(name, word string, index int) PassiveInput {
	raw, _ := json.Marshal(map[string]any{"cms": name, "method": "keyword", "location": "body", "keyword": []string{word}})
	return PassiveInput{Item: SourceItem{Container: Container{Source: "ehole", Repository: "https://example.invalid/passive", Revision: "fixture-v1", Path: "rules.json", SHA256: fb.Digest(raw), DecodedSHA256: fb.Digest(raw), Notice: "fixture"}, Selector: fmt.Sprintf("/%d", index), UpstreamID: name, Raw: raw, CanonicalSHA256: fb.Digest(raw)}, Unit: SourceUnit{KeyNamespace: "fixture", UnitKey: fmt.Sprintf("unit-%d-%s", index, fb.Digest(raw)), ResultID: fb.StableRecordID("ehole", "rules.json", fb.Digest(raw)), LegacyExecutable: true}, Name: name, LoadStatus: "loaded"}
}

func runPassive(t *testing.T, inputs []PassiveInput, prev *IncrementalSnapshot, stamp CompileStamp, overlays map[string]LocalOverlay, cache string) *IncrementalSnapshot {
	t.Helper()
	s, err := ImportPassive(inputs, prev, stamp, overlays, cache, true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestPassiveIncrementalIdentityAndRebuild(t *testing.T) {
	cache := t.TempDir()
	stamp := CurrentCompileStamp(fb.Digest([]byte("aliases-v1")))
	in := []PassiveInput{passiveFixture("A", "a", 0), passiveFixture("B", "b", 1), passiveFixture("A", "a", 2)}
	first := runPassive(t, in, nil, stamp, nil, cache)
	if first.Stats.AdapterCalls != 2 || first.Stats.Converted != 2 || first.Stats.Reused != 1 || first.Stats.DuplicateOccurrences != 1 || first.Records[0].LineageID == first.Records[2].LineageID {
		t.Fatalf("duplicate occurrences collapsed: %+v", first.Stats)
	}
	second := runPassive(t, in, first, stamp, nil, cache)
	if second.Stats.AdapterCalls != 0 || second.Stats.Reused != 3 || second.Stats.Unchanged != 3 {
		t.Fatalf("unchanged converted: %+v", second.Stats)
	}
	reordered := []PassiveInput{passiveFixture("A", "a", 0), passiveFixture("A", "a", 1), passiveFixture("B", "b", 2)}
	move := runPassive(t, reordered, second, stamp, nil, cache)
	if move.Stats.AdapterCalls != 0 || move.Stats.Reordered != 2 || move.Records[1].LineageID != first.Records[2].LineageID || move.Records[2].LineageID != first.Records[1].LineageID || move.Records[2].Input.Unit.UnitKey == first.Records[1].Input.Unit.UnitKey {
		t.Fatalf("reorder lost occurrence or legacy mapping: %+v", move.Stats)
	}
	changed := []PassiveInput{passiveFixture("A", "edited", 0), passiveFixture("A", "a", 1), passiveFixture("C", "c", 2)}
	edit := runPassive(t, changed, move, stamp, nil, cache)
	// Exact matches are reserved first: the unmodified duplicate keeps its slot.
	if edit.Stats.Added != 1 || edit.Stats.Modified != 1 || edit.Stats.Removed != 1 || edit.Stats.AdapterCalls != 2 || edit.Records[0].AmbiguousEdit || edit.Records[0].LineageID != first.Records[0].LineageID {
		t.Fatalf("edit/delete/add or ambiguity lost: %+v", edit.Stats)
	}
	key := edit.Records[0].CacheKey
	if err := os.WriteFile(filepath.Join(cache, key+".json"), []byte(`{"broken":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(cache, edit.Records[1].CacheKey+".json")); err != nil {
		t.Fatal(err)
	}
	rebuilt := runPassive(t, changed, edit, stamp, nil, cache)
	if rebuilt.Stats.Rebuilt != 2 || rebuilt.Stats.AdapterCalls != 2 || rebuilt.Records[0].Candidate != edit.Records[0].Candidate || rebuilt.Records[1].Candidate != edit.Records[1].Candidate {
		t.Fatalf("cache rebuild changed content: %+v", rebuilt.Stats)
	}
	for _, mutate := range []func(*CompileStamp){func(s *CompileStamp) { s.ConverterEpoch = "v2" }, func(s *CompileStamp) { s.AliasRevision = fb.Digest([]byte("aliases-v2")) }, func(s *CompileStamp) { s.PolicyEpoch = "v2" }, func(s *CompileStamp) { s.SelectionEpoch = "v2" }} {
		version := stamp
		mutate(&version)
		invalid := runPassive(t, changed, rebuilt, version, nil, t.TempDir())
		if invalid.Stats.Invalidated != 3 || invalid.Stats.AdapterCalls != 3 {
			t.Fatalf("dependency change did not invalidate: %+v", invalid.Stats)
		}
	}
}

func TestPassiveIncrementalAmbiguousStateOwnership(t *testing.T) {
	stamp, cache := CurrentCompileStamp(fb.Digest(nil)), t.TempDir()
	inputs := []PassiveInput{passiveFixture("Same", "member-A", 0), passiveFixture("Same", "member-B", 1), passiveFixture("Other", "other", 2)}
	first := runPassive(t, inputs, nil, stamp, nil, cache)
	aid, otherID := first.Records[0].LineageID, first.Records[2].LineageID
	no := false
	for name, state := range map[string]LocalOverlay{
		"content": {Content: passiveFixture("Same", "LOCAL-A", 0).Item.Raw},
		"switch":  {Enabled: &no},
		"deleted": {Deleted: true},
	} {
		t.Run(name, func(t *testing.T) {
			previous := runPassive(t, inputs, first, stamp, map[string]LocalOverlay{aid: state, otherID: {Enabled: &no}}, cache)
			before, _ := EncodeIncremental(previous)
			changed := []PassiveInput{passiveFixture("Same", "member-B-v2", 0), passiveFixture("Same", "member-A-v2", 1), inputs[2]}
			for retry := 0; retry < 2; retry++ {
				if result, err := ImportPassive(changed, previous, stamp, nil, cache, true); result != nil || !errors.Is(err, ErrAmbiguousPassiveIdentity) {
					t.Fatalf("guessed owner accepted: %v", err)
				}
			}
			// Also protect the old member that order pairing would retire.
			if _, err := ImportPassive(changed[:1], previous, stamp, nil, cache, false); !errors.Is(err, ErrAmbiguousPassiveIdentity) {
				t.Fatal("ambiguous removal transferred/discarded protected state", err)
			}
			after, _ := EncodeIncremental(previous)
			if !bytes.Equal(before, after) {
				t.Fatal("conflict modified the trusted snapshot")
			}
			// A unique canonical match reserves B despite a raw formatting edit;
			// A is then the only remaining owner.
			canonical := passiveFixture("Same", "member-B", 0)
			canonical.Item.Raw = []byte(" \n" + string(canonical.Item.Raw) + "\n")
			unique := []PassiveInput{canonical, passiveFixture("Same", "member-A-v2", 1), inputs[2]}
			resolved := runPassive(t, unique, previous, stamp, nil, cache)
			if resolved.Records[1].LineageID != aid || resolved.Records[1].AmbiguousEdit || !reflect.DeepEqual(resolved.Records[1].Overlay, state) || resolved.Records[2].Enabled || resolved.Records[2].LineageID != otherID {
				t.Fatal("unique content match lost owner or unrelated state")
			}
		})
	}
	// With no local state, an unresolved lineage stays visibly unresolved.
	changed := []PassiveInput{passiveFixture("Same", "member-B-v2", 0), passiveFixture("Same", "member-A-v2", 1), inputs[2]}
	ambiguous := runPassive(t, changed, first, stamp, nil, cache)
	repeated := runPassive(t, changed, ambiguous, stamp, nil, cache)
	if !repeated.Records[0].AmbiguousEdit || !repeated.Records[1].AmbiguousEdit {
		t.Fatal("repeat erased unresolved identity")
	}
	if _, err := ImportPassive(changed, ambiguous, stamp, map[string]LocalOverlay{aid: {Enabled: &no}}, cache, false); !errors.Is(err, ErrAmbiguousPassiveIdentity) {
		t.Fatal("old visibly ambiguous v2 lineage acquired protected state", err)
	}
	// Even without an overlay, no valid artifact may become the last-good of
	// an unrelated guessed member when its new conversion fails.
	bad := append([]PassiveInput(nil), changed...)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(bad[0].Item.Raw, &fields)
	fields["unknown"] = json.RawMessage("true")
	bad[0].Item.Raw, _ = json.Marshal(fields)
	canonical, _ := fb.CanonicalRecord(bad[0].Item.Raw)
	bad[0].Item.CanonicalSHA256 = fb.Digest(canonical)
	if _, err := ImportPassive(bad, first, stamp, nil, cache, true); !errors.Is(err, ErrAmbiguousPassiveIdentity) {
		t.Fatal("last-good artifact was assigned to an unknown member", err)
	}
}

func TestPassiveIncrementalOverlaysAndFailureRetry(t *testing.T) {
	cache := t.TempDir()
	stamp := CurrentCompileStamp(fb.Digest(nil))
	in := []PassiveInput{passiveFixture("A", "original", 0), passiveFixture("B", "b", 1)}
	first := runPassive(t, in, nil, stamp, nil, cache)
	id := first.Records[0].LineageID
	no, yes := false, true
	local := passiveFixture("Local A", "local-content", 0).Item.Raw
	overlays := map[string]LocalOverlay{id: {Content: local, Enabled: &no}}
	custom := runPassive(t, in, first, stamp, overlays, cache)
	if custom.Stats.AdapterCalls != 1 || custom.Stats.Invalidated != 1 || custom.Records[0].Enabled || custom.Artifacts[custom.Records[0].Candidate].Request.RawSHA256 != fb.Digest(local) {
		t.Fatalf("local edit not materialized separately: %+v", custom.Stats)
	}
	if runPassive(t, in, custom, stamp, overlays, cache).Stats.AdapterCalls != 0 {
		t.Fatal("unchanged local content recompiled")
	}
	if inherited := runPassive(t, in, custom, stamp, nil, cache); inherited.Stats.AdapterCalls != 0 || inherited.Records[0].Enabled || !bytes.Equal(inherited.Records[0].Overlay.Content, local) {
		t.Fatal("persisted local override lost without a replacement map")
	}
	updated := append([]PassiveInput(nil), in...)
	updated[0] = passiveFixture("A", "upstream-change", 0)
	pinned := runPassive(t, updated, custom, stamp, overlays, cache)
	if pinned.Stats.AdapterCalls != 0 || pinned.Records[0].Candidate != custom.Records[0].Candidate || !bytes.Equal(pinned.Records[0].Input.Item.Raw, updated[0].Item.Raw) {
		t.Fatal("content override lost upstream observation or pinned content")
	}
	// enabled_override preserves the switch, not the old source body.
	switchOnly := map[string]LocalOverlay{id: {Enabled: &no}}
	enabled := runPassive(t, updated, pinned, stamp, switchOnly, cache)
	if enabled.Stats.AdapterCalls != 1 || enabled.Records[0].Enabled || enabled.Artifacts[enabled.Records[0].Candidate].Request.RawSHA256 != fb.Digest(updated[0].Item.Raw) {
		t.Fatal("enabled override pinned upstream body")
	}
	bad := map[string]LocalOverlay{id: {Content: []byte(`{"cms":"A","method":"keyword","location":"body","keyword":["bad"],"unknown":true}`), Enabled: &yes}}
	failed := runPassive(t, updated, enabled, stamp, bad, cache)
	if !failed.Blocked || failed.Stats.KeptLastGood != 1 || failed.Records[0].LastGood == nil || failed.Records[0].Enabled || failed.Records[0].LastGood.Artifact != enabled.Records[0].Candidate || failed.Artifacts[failed.Records[0].Candidate].Reason == "" {
		t.Fatalf("failed candidate lost old artifact or safety: %+v", failed.Stats)
	}
	retry := runPassive(t, updated, failed, stamp, bad, cache)
	if retry.Stats.AdapterCalls != 1 || retry.Stats.Retried != 1 || retry.Stats.KeptLastGood != 1 {
		t.Fatalf("failed result cached or last-good lost on retry: %+v", retry.Stats)
	}
	recovered := runPassive(t, updated, retry, stamp, map[string]LocalOverlay{}, cache)
	if recovered.Blocked || recovered.Records[0].LastGood != nil || recovered.Artifacts[recovered.Records[0].Candidate].Status != Equivalent {
		t.Fatal("failed candidate could not recover")
	}
	removed := runPassive(t, in[1:], custom, stamp, overlays, cache)
	if removed.Stats.LocalPreserved != 1 || removed.Stats.Removed != 1 || removed.Records[1].Candidate != custom.Records[0].Candidate || removed.Records[1].UpstreamPresent {
		t.Fatal("local custom vanished with upstream retirement")
	}
	tombstone := runPassive(t, in, first, stamp, map[string]LocalOverlay{id: {Deleted: true, Enabled: &yes}}, cache)
	if tombstone.Records[0].Enabled || tombstone.Stats.Tombstones != 1 {
		t.Fatal("pinned enabled overrode local tombstone")
	}
	retired := runPassive(t, in[1:], first, stamp, map[string]LocalOverlay{id: {Enabled: &yes}}, cache)
	if retired.Records[1].Enabled || retired.Records[1].Candidate != "" || retired.Records[1].Conflict == "" {
		t.Fatal("pinned enabled reactivated retirement")
	}
	// Admission cannot be bypassed by editing content or enabling a source.
	denied := []PassiveInput{in[0]}
	denied[0].LoadStatus, denied[0].Unit.LegacyExecutable = "rejected:legacy", false
	admission := runPassive(t, denied, first, stamp, map[string]LocalOverlay{id: {Content: local, Enabled: &yes}}, cache)
	if admission.Stats.AdapterCalls != 0 || admission.Records[0].Enabled || admission.Artifacts[admission.Records[0].Candidate].Status != Rejected {
		t.Fatal("local overlay bypassed admission")
	}
}

func TestPassiveIncrementalRejectsIncompleteAndCorruptState(t *testing.T) {
	stamp := CurrentCompileStamp(fb.Digest(nil))
	in := []PassiveInput{passiveFixture("A", "a", 0)}
	first := runPassive(t, in, nil, stamp, nil, t.TempDir())
	encoded, _ := EncodeIncremental(first)
	round, err := DecodeIncremental(encoded)
	if err != nil || !reflect.DeepEqual(first, round) {
		t.Fatalf("incremental round trip: %v", err)
	}
	encoded = bytes.Replace(encoded, []byte(`"change":"added"`), []byte(`"change":"forged"`), 1)
	if _, err := DecodeIncremental(encoded); err == nil {
		t.Fatal("snapshot tampering accepted")
	}
	// The snapshot binds the verified artifact, not just a mutable cache's own
	// checksum. A well-formed, rehashed but changed program must be rebuilt too.
	cache := t.TempDir()
	clean := runPassive(t, in, nil, stamp, nil, cache)
	row := clean.Records[0]
	var altered CachedConversion
	if err := StrictJSON(conversionBytes(clean.Artifacts[row.Candidate]), &altered); err != nil {
		t.Fatal(err)
	}
	altered.Program.Rules[0].Atom.Values[0] = "changed-but-valid-program"
	if err := saveConversion(cache, row.CacheKey, altered); err != nil {
		t.Fatal(err)
	}
	repaired := runPassive(t, in, clean, stamp, nil, cache)
	if repaired.Stats.Rebuilt != 1 || repaired.Stats.AdapterCalls != 1 || repaired.Records[0].Candidate != row.Candidate {
		t.Fatal("self-consistent cache corruption bypassed snapshot integrity")
	}
	if _, err := ImportPassive(in, first, stamp, map[string]LocalOverlay{"unknown": {}}, t.TempDir(), false); err == nil {
		t.Fatal("unknown overlay silently ignored")
	}
	if _, err := ImportPassive(append(in, in...), first, stamp, nil, t.TempDir(), false); err == nil {
		t.Fatal("duplicate legacy occurrence accepted")
	}
	in[0].Item.Container.Source = "nuclei"
	if _, err := ImportPassive(in, first, stamp, nil, t.TempDir(), false); err == nil {
		t.Fatal("active/template source accepted")
	}
}

func TestIncrementalValidationMemoChecksMutableInputs(t *testing.T) {
	stamp := CurrentCompileStamp(fb.Digest(nil))
	base := runPassive(t, []PassiveInput{passiveFixture("mutable", "token", 0)}, nil, stamp, nil, t.TempDir())
	encoded, err := EncodeIncremental(base)
	if err != nil {
		t.Fatal(err)
	}
	entries := map[string]func(*IncrementalSnapshot) error{
		"validate": func(s *IncrementalSnapshot) error { return s.ValidateIncremental() },
		"encode":   func(s *IncrementalSnapshot) error { _, err := EncodeIncremental(s); return err },
		"stage":    func(s *IncrementalSnapshot) error { _, err := s.CandidateStage(); return err },
		"previous": func(s *IncrementalSnapshot) error {
			_, err := ImportPassive([]PassiveInput{passiveFixture("mutable", "token", 0)}, s, stamp, nil, t.TempDir(), false)
			return err
		},
	}
	for name, entry := range entries {
		for _, mutation := range []string{"source", "program", "overlay", "last-good"} {
			t.Run(name+"/"+mutation, func(t *testing.T) {
				s, err := DecodeIncremental(encoded)
				if err != nil {
					t.Fatal(err)
				}
				switch mutation {
				case "source":
					s.Records[0].Input.Item.CanonicalSHA256 = fb.Digest([]byte("wrong"))
				case "program":
					s.Artifacts[s.Records[0].Candidate].Program.ViewVersion = "http-offline-views-v1"
				case "overlay":
					no := false
					s.Records[0].Overlay.Enabled = &no
				case "last-good":
					s.Records[0].LastGood = &LastGood{Input: s.Records[0].Input, Artifact: "missing"}
				}
				// Updating the public ID cannot make a changed mutable object reuse
				// the private memo of its formerly valid contents.
				s.ID = s.snapshotID()
				if err := entry(s); err == nil {
					t.Fatal("mutable input bypassed full validation")
				}
			})
		}
	}
	// Public read-only operations may share the constructor's memo safely.
	errors := make(chan error, 4)
	for i := 0; i < cap(errors); i++ {
		go func() { _, err := EncodeIncremental(base); errors <- err }()
	}
	for i := 0; i < cap(errors); i++ {
		if err := <-errors; err != nil {
			t.Fatal(err)
		}
	}
}

func TestPassiveIncrementalWappGraphAndOrdinaryEdit(t *testing.T) {
	load := func(raw string) []PassiveInput {
		t.Helper()
		b := []byte(raw)
		c := Container{Source: "wappalyzer", Repository: "https://example.invalid/wapp", Revision: "fixture-v1", Path: "fingerprints_data.json", SHA256: fb.Digest(b), DecodedSHA256: fb.Digest(b), Notice: "fixture"}
		in, err := PassiveWappInputs(c, b)
		if err != nil {
			t.Fatal(err)
		}
		return append(in, passiveFixture("other-source", "token", 0))
	}
	cache, stamp := t.TempDir(), CurrentCompileStamp(fb.Digest(nil))
	in := load(`{"apps":{"A/~B":{"headers":{"server":"acme"}},"B":{"headers":{"server":"other"}}}}`)
	first := runPassive(t, in, nil, stamp, nil, cache)
	if first.Records[0].Input.Item.Selector != "/apps/A~1~0B" {
		t.Fatal("lost escaped app identity")
	}
	edit := load(`{"apps":{"A/~B":{"headers":{"server":"new-matcher"}},"B":{"headers":{"server":"other"}}}}`)
	ordinary := runPassive(t, edit, first, stamp, nil, cache)
	if ordinary.Stats.AdapterCalls != 1 || ordinary.Stats.Invalidated != 1 {
		t.Fatalf("ordinary Wapp edit invalidated unrelated entries: %+v", ordinary.Stats)
	}
	graph := load(`{"apps":{"A/~B":{"headers":{"server":"new-matcher"}},"B":{"headers":{"server":"other"},"implies":"A/~B"}}}`)
	changed := runPassive(t, graph, ordinary, stamp, nil, cache)
	if changed.Stats.AdapterCalls != 2 || changed.Stats.Invalidated != 2 || changed.Records[2].Action != "reused" {
		t.Fatalf("dependency edge failed to invalidate Wapp source: %+v", changed.Stats)
	}
	no := false
	local := runPassive(t, graph, changed, stamp, map[string]LocalOverlay{changed.Records[0].LineageID: {Enabled: &no}}, cache)
	if local.Stats.Invalidated != 2 || local.Stats.AdapterCalls != 2 || local.Records[0].Enabled {
		t.Fatal("local switch did not invalidate graph selection")
	}
	// Empty replacement bytes are an invalid candidate, distinct from no edit.
	empty := runPassive(t, in, first, stamp, map[string]LocalOverlay{first.Records[0].LineageID: {Content: []byte{}}}, cache)
	if empty.Stats.KeptLastGood != 1 || !empty.Blocked {
		t.Fatal("empty local edit silently cleared")
	}
}

func TestPassiveIncrementalReviewedContractBoundary(t *testing.T) {
	cache, stamp := t.TempDir(), CurrentCompileStamp(fb.Digest(nil))
	if AdapterVersion != "offline-adapters-v2" || ViewVersion != "http-offline-views-v2" || Profile != "offline-baseline-9338281-v2" {
		t.Fatal("reviewed contract changed; re-audit the cache boundary")
	}
	in := []PassiveInput{passiveFixture("reviewed", "token", 0)}
	current := runPassive(t, in, nil, stamp, nil, cache)
	old := *current
	old.Schema = "shen-http-fp-incremental-shadow-v1"
	old.Stamp.Adapter, old.Stamp.View, old.Stamp.Profile = "offline-adapters-v1", "http-offline-views-v1", "offline-baseline-9338281-v1"
	old.ID = old.snapshotID()
	b, _ := json.Marshal(old)
	if _, err := DecodeIncremental(b); !errors.Is(err, ErrIncompatibleIncremental) {
		t.Fatalf("old ledger not explicitly rejected: %v", err)
	}
	// A well-formed v1 cache object remains invalid even under a v2 filename.
	row := current.Records[0]
	var artifact CachedConversion
	if err := StrictJSON(conversionBytes(current.Artifacts[row.Candidate]), &artifact); err != nil {
		t.Fatal(err)
	}
	artifact.Request.Stamp = old.Stamp
	artifact.Program.ViewVersion = "http-offline-views-v1"
	if err := saveConversion(cache, row.CacheKey, artifact); err != nil {
		t.Fatal(err)
	}
	rebuilt := runPassive(t, in, current, stamp, nil, cache)
	if rebuilt.Stats.AdapterCalls != 1 || rebuilt.Stats.Rebuilt != 1 || rebuilt.Records[0].Candidate != row.Candidate {
		t.Fatal("incompatible cached program reused")
	}
	b, _ = EncodeIncremental(current)
	b = bytes.Replace(b, []byte(`"View":"http-offline-views-v2"`), []byte(`"view":"http-offline-views-v2"`), 1)
	if _, err := DecodeIncremental(b); err == nil || !strings.Contains(err.Error(), "unknown/noncanonical JSON field") {
		t.Fatalf("case-folded stamp bypassed reviewed strict JSON: %v", err)
	}
	p := *rebuilt.Artifacts[row.Candidate].Program
	if result := Evaluate(p, Evidence{Version: ViewVersion, Complete: true, Parts: map[string][]byte{}}); result.State != Unknown || !strings.Contains(result.Diagnostic, "ehole.body") {
		t.Fatalf("cached program lost v2 missing-view behavior: %+v", result)
	}
	if result := Evaluate(p, Evidence{Version: "http-offline-views-v1", Complete: true}); result.State != Unsupported {
		t.Fatalf("old evidence view accepted: %+v", result)
	}
}

// This oracle invokes only the approved full adapters, never Passive*Inputs,
// ImportPassive or the compile cache. Its complete Stage is compared byte for
// byte with both CLI materializations by the external validation wrapper.
func TestPassiveIncrementalSavedFullOracle(t *testing.T) {
	path, dir := os.Getenv("HTTP_IR_INCREMENTAL_BUNDLE"), os.Getenv("HTTP_IR_INCREMENTAL_REPORT_DIR")
	if path == "" || dir == "" {
		t.Skip("set saved bundle and report directory for the independent oracle")
	}
	b, err := ReadOfflineFile(path, fb.MaxPackageBytes)
	if err != nil {
		t.Fatal(err)
	}
	p, err := fb.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	full, err := ConvertBundle(p)
	if err != nil {
		t.Fatal(err)
	}
	if wapp := os.Getenv("HTTP_IR_INCREMENTAL_WAPP"); wapp != "" {
		revision := os.Getenv("HTTP_IR_INCREMENTAL_WAPP_REVISION")
		if revision == "" {
			t.Fatal("Wapp oracle requires an explicit source revision")
		}
		b, err := ReadOfflineFile(wapp, fb.MaxDecodedFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		notice, err := ReadOfflineFile(filepath.Join(filepath.Dir(wapp), "LICENSE.md"), fb.MaxAliasBytes)
		if err != nil {
			t.Fatal(err)
		}
		c := Container{Source: "wappalyzer", Repository: "https://github.com/projectdiscovery/wappalyzergo", Revision: revision, Path: "fingerprints_data.json", SHA256: fb.Digest(b), DecodedSHA256: fb.Digest(b), Notice: "blobs/" + fb.Digest(notice)}
		if err := full.AddWapp(c, b); err != nil {
			t.Fatal(err)
		}
	}
	b, err = Encode(full)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteOfflineFile(filepath.Join(dir, "stage.json"), b); err != nil {
		t.Fatal(err)
	}
	t.Logf("approved full oracle items=%d bindings=%d programs=%d sha256=%s", len(full.Items), len(full.Bindings), len(full.Programs), fb.Digest(b))
}

// Rebuild an actual saved gzip container while retaining every unchanged raw
// item slice. Catalog then regenerates selectors, legacy UnitKeys and duplicate
// annotations from the real file, exactly as on a fresh local import.
func rewriteSavedEHole(t *testing.T, p fb.Package, items []PassiveInput) []PassiveInput {
	t.Helper()
	var decoded bytes.Buffer
	decoded.WriteString(`{"fingerprint":[`)
	for i, item := range items {
		if i > 0 {
			decoded.WriteByte(',')
		}
		decoded.Write(item.Item.Raw)
	}
	decoded.WriteString(`]}`)
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	if _, err := z.Write(decoded.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	clone := p
	clone.Files = make(map[string]fb.File, len(p.Files))
	clone.Validation = make(map[string]fb.Stats, len(p.Validation))
	for key, value := range p.Files {
		clone.Files[key] = value
	}
	for key, value := range p.Validation {
		clone.Validation[key] = value
	}
	raw := compressed.Bytes()
	clone.Source.Revision = fb.Digest(raw)[:40]
	clone.Files["resources/ehole.json.gz"] = fb.File{Raw: raw, RawSHA256: fb.Digest(raw), DecodedSHA256: fb.Digest(decoded.Bytes()), DecodedBytes: decoded.Len(), Effective: decoded.Bytes(), EffectiveSHA256: fb.Digest(decoded.Bytes())}
	clone.Validation["ehole"] = fb.Stats{Total: len(items), Loaded: len(items)}
	all, err := PassiveBundleInputs(clone)
	if err != nil {
		t.Fatal(err)
	}
	var result []PassiveInput
	for _, item := range all {
		if item.Item.Container.Source == "ehole" {
			item.Item.Container.Revision = "local-test-sha256:" + fb.Digest(raw)
			item.Item.Container.Notice += " Local mutation fixture; revision is a content digest, not an upstream Git commit."
			result = append(result, item)
		}
	}
	return result
}

// This optional check uses actual locally saved imports, not generated adapters
// or a scan. The wrapper records the file digest and runs it serially.
func TestPassiveIncrementalSavedCorpus(t *testing.T) {
	path := os.Getenv("HTTP_IR_INCREMENTAL_BUNDLE")
	if path == "" {
		t.Skip("set HTTP_IR_INCREMENTAL_BUNDLE to an existing prepared bundle")
	}
	b, err := ReadOfflineFile(path, fb.MaxPackageBytes)
	if err != nil {
		t.Fatal(err)
	}
	p, err := fb.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	in, err := PassiveBundleInputs(p)
	if err != nil {
		t.Fatal(err)
	}
	stamp, cache := CurrentCompileStamp(p.Files["resources/aliases.yaml"].RawSHA256), t.TempDir()
	report := map[string]IncrementalStats{}
	record := func(name string, snapshot *IncrementalSnapshot) {
		t.Helper()
		report[name] = snapshot.Stats
		if dir := os.Getenv("HTTP_IR_INCREMENTAL_REPORT_DIR"); dir != "" {
			b, err := EncodeIncremental(snapshot)
			if err != nil {
				t.Fatal(err)
			}
			if err := WriteOfflineFile(filepath.Join(dir, "matrix", name+".json"), b); err != nil {
				t.Fatal(err)
			}
		}
	}
	first := runPassive(t, in, nil, stamp, nil, cache)
	t.Logf("saved bundle bootstrap: %+v", first.Stats)
	if len(first.Records) != 19909 {
		t.Fatalf("unexpected saved corpus: %d", len(first.Records))
	}
	// Compare all artifacts AND the real existing full-conversion projection,
	// including exact bytes, duplicate metadata, outputs and legacy identities.
	full, err := ConvertBundle(p)
	if err != nil {
		t.Fatal(err)
	}
	stage, err := first.CandidateStage()
	if err != nil {
		t.Fatal(err)
	}
	stage.LegacyManifest = full.LegacyManifest
	if !reflect.DeepEqual(full, stage) {
		t.Fatal("incremental candidate differs from existing ConvertBundle")
	}
	record("saved_bundle_bootstrap", first)
	second := runPassive(t, in, first, stamp, nil, cache)
	if second.Stats.AdapterCalls != 0 || second.Stats.Rejected != 1 || second.Stats.Reused != len(in)-1 {
		t.Fatalf("saved second import: %+v", second.Stats)
	}
	secondStage, err := second.CandidateStage()
	if err != nil {
		t.Fatal(err)
	}
	secondStage.LegacyManifest = full.LegacyManifest
	if !reflect.DeepEqual(full, secondStage) {
		t.Fatal("second full Stage differs from approved full conversion")
	}
	if dir := os.Getenv("HTTP_IR_INCREMENTAL_REPORT_DIR"); dir != "" {
		b, err := Encode(full)
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteOfflineFile(filepath.Join(dir, "expected-four-source-stage.json"), b); err != nil {
			t.Fatal(err)
		}
	}
	record("saved_bundle_unchanged", second)
	t.Logf("saved bundle unchanged: %+v; complete Stage matches existing converter", second.Stats)
	// The actual EHole source has stable named entries and no rejected legacy
	// records. Use it for the edit matrix so unrelated sources stay out of scope.
	var ehole []PassiveInput
	for _, input := range in {
		if input.Item.Container.Source == "ehole" {
			ehole = append(ehole, input)
		}
	}
	base := runPassive(t, ehole, nil, stamp, nil, cache)
	if len(ehole) != 958 {
		t.Fatal("saved EHole corpus changed")
	}
	change := append([]PassiveInput(nil), ehole...)
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(change[0].Item.Raw, &fields)
	fields["keyword"] = json.RawMessage(`["incremental-offline-revision"]`)
	change[0].Item.Raw, _ = json.Marshal(fields)
	change = rewriteSavedEHole(t, p, change)
	edited := runPassive(t, change, base, stamp, nil, cache)
	if edited.Stats.AdapterCalls != 1 || edited.Stats.Modified != 1 || edited.Stats.Invalidated != 1 {
		t.Fatalf("saved single edit: %+v", edited.Stats)
	}
	record("saved_single_edit", edited)
	deleted := runPassive(t, rewriteSavedEHole(t, p, change[1:]), edited, stamp, nil, cache)
	if deleted.Stats.Removed != 1 || deleted.Stats.AdapterCalls != 0 {
		t.Fatalf("saved single delete: %+v", deleted.Stats)
	}
	record("saved_single_delete", deleted)
	reverse := append([]PassiveInput(nil), ehole...)
	for i := range reverse {
		reverse[i] = ehole[len(ehole)-1-i]
	}
	reverse = rewriteSavedEHole(t, p, reverse)
	moved := runPassive(t, reverse, base, stamp, nil, cache)
	if moved.Stats.Reordered != len(ehole) || moved.Stats.AdapterCalls != 0 || moved.Stats.Modified != 0 {
		t.Fatalf("saved reorder: %+v", moved.Stats)
	}
	record("saved_reorder", moved)
	dup := append(append([]PassiveInput(nil), ehole...), ehole[0])
	dup = rewriteSavedEHole(t, p, dup)
	duplicated := runPassive(t, dup, base, stamp, nil, cache)
	if duplicated.Stats.AdapterCalls != 0 || duplicated.Stats.DuplicateOccurrences != 1 || duplicated.Stats.Added != 1 {
		t.Fatalf("saved duplicate: %+v", duplicated.Stats)
	}
	record("saved_duplicate", duplicated)
	for name, mutate := range map[string]func(*CompileStamp){"converter": func(s *CompileStamp) { s.ConverterEpoch = "fixture-v2" }, "alias": func(s *CompileStamp) { s.AliasRevision = fb.Digest([]byte("local-alias-revision")) }, "policy": func(s *CompileStamp) { s.PolicyEpoch = "fixture-v2" }, "selection": func(s *CompileStamp) { s.SelectionEpoch = "fixture-v2" }} {
		next := stamp
		mutate(&next)
		s := runPassive(t, ehole, base, next, nil, cache)
		if s.Stats.Invalidated != len(ehole) || s.Stats.AdapterCalls != len(ehole) {
			t.Fatalf("saved %s invalidation: %+v", name, s.Stats)
		}
		record("saved_"+name+"_invalidation", s)
	}
	id := base.Records[0].LineageID
	overlays := map[string]LocalOverlay{id: {Content: change[0].Item.Raw}}
	local := runPassive(t, ehole, base, stamp, overlays, cache)
	if local.Stats.AdapterCalls != 1 || local.Stats.Invalidated != 1 {
		t.Fatal("saved local edit did not invalidate")
	}
	record("saved_local_edit", local)
	record("saved_local_unchanged", runPassive(t, ehole, local, stamp, overlays, cache))
	bad := append([]PassiveInput(nil), ehole...)
	fields["not_a_source_field"] = json.RawMessage(`true`)
	bad[0].Item.Raw, _ = json.Marshal(fields)
	bad = rewriteSavedEHole(t, p, bad)
	fail := runPassive(t, bad, base, stamp, nil, cache)
	if fail.Stats.KeptLastGood != 1 || fail.Stats.Rejected != 1 || fail.Stats.AdapterCalls != 1 {
		t.Fatalf("saved failure: %+v", fail.Stats)
	}
	record("saved_failure", fail)
	retry := runPassive(t, bad, fail, stamp, nil, cache)
	if retry.Stats.Retried != 1 || retry.Stats.KeptLastGood != 1 || retry.Stats.AdapterCalls != 1 {
		t.Fatalf("saved failure retry: %+v", retry.Stats)
	}
	record("saved_failure_retry", retry)
	if err := os.WriteFile(filepath.Join(cache, base.Records[0].CacheKey+".json"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(cache, base.Records[1].CacheKey+".json")); err != nil {
		t.Fatal(err)
	}
	rebuild := runPassive(t, ehole, base, stamp, nil, cache)
	if rebuild.Stats.Rebuilt != 2 || rebuild.Stats.AdapterCalls != 2 {
		t.Fatalf("saved cache repair: %+v", rebuild.Stats)
	}
	record("saved_cache_repair", rebuild)
	t.Logf("saved EHole matrix complete: %d scenarios", len(report))
	if dir := os.Getenv("HTTP_IR_INCREMENTAL_REPORT_DIR"); dir != "" {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err = WriteOfflineFile(filepath.Join(dir, "corpus-scenarios.json"), append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("actual saved bundle sha256=%s records=%d; full conversion equal; scenarios=%d", fb.Digest(b), len(in), len(report))
}
