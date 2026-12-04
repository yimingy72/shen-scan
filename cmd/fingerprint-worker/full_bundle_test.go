package main

import (
	"fmt"
	"github.com/chainreactors/fingers/fingerprinthub"
	native "github.com/chainreactors/fingers/fingers"
	"os"
	"path/filepath"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
	"testing"
)

func TestFullPublicHTTPBundle(t *testing.T) {
	input := fb.RawInput{SourceRevision: fb.EngineRevision, Files: map[string][]byte{}}
	for _, path := range fb.Paths() {
		data, err := os.ReadFile("third_party/fingers/" + path)
		if err != nil {
			t.Fatal(err)
		}
		input.Files[path] = data
	}
	p, err := prepareBundle(input)
	if err != nil {
		t.Fatal(err)
	}
	for key, s := range p.Validation {
		if key != "goby" && (s.Total != s.Loaded || len(s.Rejections) != 0) {
			t.Fatalf("%s excludes source records: %+v", key, s)
		}
		t.Logf("%s imported=%d loaded=%d exact_duplicates=%d similar=%d rejected=%d", key, s.Total, s.Loaded, s.ExactDuplicates, s.SimilarRecords, len(s.Rejections))
	}
	if p.Validation["fingers"].Total != 8727 || p.Validation["goby"].Total != 7085 {
		t.Fatal("public source records changed")
	}

	if s := p.Validation["goby"]; s.Total != 7085 || s.Loaded != 7084 || len(s.Rejections) != 1 || s.Rejections[0].Index != 7084 {
		t.Fatalf("Goby malformed source record not reported: %+v", s)
	}
	catalog, err := p.Catalog()
	if err != nil {
		t.Fatal(err)
	}
	if len(catalog) != 19948 {
		t.Fatalf("catalog omitted source records: %d", len(catalog))
	}
	keys := map[string]bool{}
	for _, r := range catalog {
		if keys[r.UnitKey] {
			t.Fatalf("catalog key collapsed source record: %+v", r)
		}
		keys[r.UnitKey] = true
		if r.LoadStatus != "loaded" && r.LoadStatus != "rejected:unsupported" || r.ContentHash == "" || r.OriginalReference == "" {
			t.Fatalf("incomplete metadata: %+v", r)
		}
	}
	fs, err := native.LoadFingers(p.Files["resources/fingers_http.json.gz"].Effective)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range fs {
		if !keys[fb.UnitKey("fingers", fmt.Sprintf("resources/fingers_http.json.gz#/%d", i), f.Name, f.SourceHash)] {
			t.Fatalf("native execution unit is not frozen in catalog: %s", f.Name)
		}
	}
	hub, err := fingerprinthub.NewFingerPrintHubEngine(p.Files["resources/fingerprinthub_web.json.gz"].Effective, []byte("[]"))
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range hub.HTTPTemplates() {
		if !keys[u.ID] {
			t.Fatalf("template execution unit is not frozen in catalog: %s", u.ID)
		}
	}
	if manifest, err := p.ManifestHash(); err != nil || manifest != webevidence.EmbeddedManifestHash {
		t.Fatalf("manifest: %s %v", manifest, err)
	}
	if manifest, err := p.IndexedManifestHash(); err != nil || manifest != webevidence.IndexedEmbeddedManifestHash {
		t.Fatalf("expanded index projection: %s %v", manifest, err)
	}
	if manifest, indexed, err := snapshotManifestHashes(p); err != nil || manifest != webevidence.EmbeddedManifestHash || indexed != webevidence.IndexedEmbeddedManifestHash {
		t.Fatalf("runtime projections changed: manifest=%s indexed=%s err=%v", manifest, indexed, err)
	}
	// Old v2 snapshots can omit new informational counters, but execution
	// bytes remain immutable and are still revalidated from the raw sources.
	for key, stats := range p.Validation {
		stats.ExactDuplicates = 0
		stats.SimilarRecords = 0
		p.Validation[key] = stats
	}
	data, err := fb.Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "old-counters.json")
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = readBundle(path); err != nil {
		t.Fatal(err)
	}
}
