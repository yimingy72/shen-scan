package control

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
	"scanplatform/internal/webevidence"
)

func sourceIREvidence(t *testing.T, name string, value any) {
	t.Helper()
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s %s", name, b)
	if dir := os.Getenv("SOURCE_IR_TEST_EVIDENCE"); dir != "" {
		if err = os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name+".json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}

// Exercise the real LatestRevision/FetchRevision clients against a fixed TLS
// upstream; every connection stays on this loopback listener, never GitHub.
func sourceIRUpstream(t *testing.T) func(string, map[string][]byte) {
	t.Helper()
	var mu sync.Mutex
	var current string
	archives := map[string][]byte{}
	resources := map[string]map[string][]byte{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/commits/HEAD") {
			_ = json.NewEncoder(w).Encode(map[string]string{"sha": current})
			return
		}
		if strings.Contains(r.URL.Path, "/contents/") {
			p := strings.SplitN(r.URL.Path, "/contents/", 2)[1]
			data, ok := resources[r.URL.Query().Get("ref")][p]
			if !ok {
				http.NotFound(w, r)
				return
			}
			h := sha1.New()
			fmt.Fprintf(h, "blob %d\x00", len(data))
			h.Write(data)
			_ = json.NewEncoder(w).Encode(map[string]any{"type": "file", "path": p, "encoding": "base64", "size": len(data), "sha": hex.EncodeToString(h.Sum(nil)), "content": base64.StdEncoding.EncodeToString(data)})
			return
		}
		for rev, raw := range archives {
			if strings.HasSuffix(r.URL.Path, "/"+rev) {
				_, _ = w.Write(raw)
				return
			}
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(upstream.Close)
	old := http.DefaultTransport
	transport := old.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialTLSContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", upstream.Listener.Addr().String())
		if err != nil {
			return nil, err
		}
		config := upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		config.ServerName, _, _ = net.SplitHostPort(upstream.Listener.Addr().String())
		secured := tls.Client(connection, config)
		if err = secured.HandshakeContext(ctx); err != nil {
			connection.Close()
			return nil, err
		}
		return secured, nil
	}
	http.DefaultTransport = transport
	t.Cleanup(func() { http.DefaultTransport = old; transport.CloseIdleConnections() })
	return func(revision string, files map[string][]byte) {
		var buffer bytes.Buffer
		zip := gzip.NewWriter(&buffer)
		archive := tar.NewWriter(zip)
		for _, p := range ir.SortedKeys(files) {
			data := files[p]
			if err := archive.WriteHeader(&tar.Header{Name: "source/" + p, Mode: 0600, Size: int64(len(data))}); err != nil {
				t.Fatal(err)
			}
			if _, err := archive.Write(data); err != nil {
				t.Fatal(err)
			}
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zip.Close(); err != nil {
			t.Fatal(err)
		}
		mu.Lock()
		defer mu.Unlock()
		current = revision
		archives[revision] = buffer.Bytes()
		resources[revision] = files
	}
}

func sourceIRUpdateAPI(t *testing.T, s *Server, h http.Handler, id string) ruleSourceStatus {
	t.Helper()
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	callAdminAPI(t, h, http.MethodPost, "/api/library/sources/"+id+"/update", adminCookie, nil, 202, nil)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		status, err := s.loadRuleSource(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		if status.Status != "updating" {
			s.sourceMu.Lock()
			running := s.sourceRunning[id]
			s.sourceMu.Unlock()
			if !running {
				return status
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("normal source update did not finish")
	return ruleSourceStatus{}
}

func sourceIRReadSnapshot(t *testing.T, s *Server, h http.Handler, id, ref string) *ir.IncrementalSnapshot {
	t.Helper()
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	response := recordAdminAPI(h, http.MethodGet, "/api/library/sources/"+id+"/incremental/"+ref, adminCookie, nil)
	if response.Code != 200 {
		t.Fatalf("snapshot read: %d %s", response.Code, response.Body.String())
	}
	if dir := os.Getenv("SOURCE_IR_TEST_EVIDENCE"); dir != "" {
		if err := os.WriteFile(filepath.Join(dir, ref+".json.gz"), response.Body.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := gzip.NewReader(bytes.NewReader(response.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(r)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := ir.DecodeIncremental(b)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func TestSourceIRNormalAPIAndPublication(t *testing.T) {
	binary := os.Getenv("TEST_SOURCE_IR_BINARY")
	if binary == "" {
		t.Skip("TEST_SOURCE_IR_BINARY is required")
	}
	t.Setenv("SOURCE_IR_COMPILER_BINARY", binary)
	s, h := newPolicyTestServer(t, "source_ir_api")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	set := sourceIRUpstream(t)
	document := func(e string, bad bool) []byte {
		apps := map[string]any{"A": map[string]any{"headers": map[string]string{"server": "^A1"}}, "B": map[string]any{"headers": map[string]string{"server": "^B1"}}, "C": map[string]any{"headers": map[string]string{"server": "^C1"}}}
		if e == "" {
			apps["D"] = map[string]any{"headers": map[string]string{"server": "^D1"}}
		} else {
			for _, name := range []string{"A", "B", "C"} {
				apps[name] = map[string]any{"headers": map[string]string{"server": "^" + name + "2"}}
			}
			apps["E"] = map[string]any{"headers": map[string]string{"server": e}}
		}
		if bad {
			apps["E"].(map[string]any)["future_unknown_field"] = true
		}
		b, _ := json.Marshal(map[string]any{"apps": apps})
		return b
	}
	files := func(data []byte) map[string][]byte {
		return map[string][]byte{"LICENSE.md": []byte(rulesource.WappalyzerLicenseText), "fingerprints_data.json": data}
	}
	set(strings.Repeat("a", 40), files(document("", false)))
	first := sourceIRUpdateAPI(t, s, h, "wappalyzer")
	sourceIREvidence(t, "first", first)
	if first.Status != "ready" || !first.IRCurrent || first.Incremental == nil || first.Incremental.Result.Stats.AdapterCalls != 4 {
		t.Fatalf("first=%+v", first)
	}
	var oldRun Run
	callAdminAPI(t, h, http.MethodPost, "/api/runs", adminCookie, map[string]any{"name": "old source snapshot", "targets": []string{"source-ir.example"}, "modes": []string{"http"}}, 201, &oldRun)
	var oldRunJSON []byte
	if err := s.db.QueryRow(context.Background(), `SELECT rules_snapshot FROM runs WHERE id=$1`, oldRun.ID).Scan(&oldRunJSON); err != nil {
		t.Fatal(err)
	}
	var frozen ruleSnapshot
	if err := json.Unmarshal(oldRunJSON, &frozen); err != nil || frozen.SourceIR["wappalyzer"] != first.IRSnapshot {
		t.Fatalf("old source IR not frozen: %+v %v", frozen.SourceIR, err)
	}
	second := sourceIRUpdateAPI(t, s, h, "wappalyzer")
	sourceIREvidence(t, "unchanged", second)
	if second.Status != "ready" || second.Incremental.Result.Stats.AdapterCalls != 0 || second.Incremental.Result.Stats.Reused != 4 {
		t.Fatalf("unchanged=%+v", second)
	}
	old := sourceIRReadSnapshot(t, s, h, "wappalyzer", first.IRSnapshot)
	ids := map[string]string{}
	for _, row := range old.Records {
		for _, rule := range frozen.HTTP {
			if rule.Name == row.Input.Name {
				ids[rule.Name] = rule.ID
			}
		}
	}
	var a, b rulelib.Rule
	callAdminAPI(t, h, http.MethodGet, "/api/library/"+ids["A"], adminCookie, nil, 200, &a)
	a.Fingerprint = json.RawMessage(`{"headers":{"server":"^LOCAL-A"}}`)
	callAdminAPI(t, h, http.MethodPut, "/api/library/"+a.ID, adminCookie, struct {
		rulelib.Rule
		ExpectedRevision int `json:"expected_revision"`
	}{a, a.Revision}, 200, &a)
	callAdminAPI(t, h, http.MethodPatch, "/api/library/"+ids["B"], adminCookie, map[string]any{"enabled": false, "expected_revision": 1}, 200, &b)
	callAdminAPI(t, h, http.MethodDelete, "/api/library/"+ids["C"]+"?expected_revision=1", adminCookie, nil, 200, nil)
	status, _ := s.loadRuleSource(context.Background(), "wappalyzer")
	if status.IRCurrent {
		t.Fatal("local edits left IR marked current")
	}
	set(strings.Repeat("b", 40), files(document("^E1", false)))
	modified := sourceIRUpdateAPI(t, s, h, "wappalyzer")
	sourceIREvidence(t, "local-and-delete", modified)
	if modified.Status != "ready" || !modified.IRCurrent || modified.Incremental.Result.Stats.Added != 1 || modified.Incremental.Result.Stats.Removed != 1 || modified.Stats.Preserved != 2 {
		t.Fatalf("modified=%+v", modified)
	}
	current := sourceIRReadSnapshot(t, s, h, "wappalyzer", modified.IRSnapshot)
	for _, row := range current.Records {
		program, _ := json.Marshal(current.Artifacts[row.Candidate].Program)
		switch row.Input.Name {
		case "A":
			if !bytes.Contains(row.Overlay.Content, []byte("LOCAL-A")) || !bytes.Contains(program, []byte("LOCAL-A")) || !row.Enabled {
				t.Fatal("content owner/state lost")
			}
		case "B":
			if row.Enabled || row.Overlay.Enabled == nil || *row.Overlay.Enabled || !bytes.Contains(program, []byte("^B2")) {
				t.Fatal("enabled override lost")
			}
		case "C":
			if !row.Overlay.Deleted || row.Enabled {
				t.Fatal("tombstone lost")
			}
		case "D":
			if row.UpstreamPresent || row.Enabled {
				t.Fatal("upstream deletion lost")
			}
		}
	}
	set(strings.Repeat("c", 40), files(document("^E1", true)))
	failed := sourceIRUpdateAPI(t, s, h, "wappalyzer")
	sourceIREvidence(t, "rejected", failed)
	if failed.Status != "failed" || failed.IRSnapshot != modified.IRSnapshot || failed.IRCandidate == failed.IRSnapshot || failed.Incremental.Result.Stats.KeptLastGood != 1 {
		t.Fatalf("failure did not preserve valid version: %+v", failed)
	}
	candidate := sourceIRReadSnapshot(t, s, h, "wappalyzer", failed.IRCandidate)
	for _, row := range candidate.Records {
		if row.Input.Name == "E" && (row.LastGood == nil || !strings.Contains(candidate.Artifacts[row.Candidate].Reason, "future_unknown_field")) {
			t.Fatal("failure reason/last-good missing")
		}
		if row.Input.Name == "E" {
			good, _ := json.Marshal(candidate.Artifacts[row.LastGood.Artifact].Program)
			if !bytes.Contains(good, []byte("^E1")) || row.LastGood.Input.Item.Container.Revision != modified.Revision {
				t.Fatal("last-good content/revision changed")
			}
		}
	}
	retry := sourceIRUpdateAPI(t, s, h, "wappalyzer")
	sourceIREvidence(t, "rejected-retry", retry)
	if retry.IRSnapshot != modified.IRSnapshot || retry.Incremental.Result.Stats.Retried != 1 || retry.Incremental.Result.Stats.AdapterCalls != 1 {
		t.Fatalf("failed candidate not retried: %+v", retry)
	}
	set(strings.Repeat("d", 40), files(document("^E2", false)))
	recovered := sourceIRUpdateAPI(t, s, h, "wappalyzer")
	sourceIREvidence(t, "recovered", recovered)
	if recovered.Status != "ready" || !recovered.IRCurrent || recovered.Incremental.Result.Stats.AdapterCalls != 1 {
		t.Fatalf("recovery=%+v", recovered)
	}
	var after []byte
	if err := s.db.QueryRow(context.Background(), `SELECT rules_snapshot FROM runs WHERE id=$1`, oldRun.ID).Scan(&after); err != nil || !bytes.Equal(after, oldRunJSON) {
		t.Fatal("historical run changed")
	}
	if got := sourceIRReadSnapshot(t, s, h, "wappalyzer", first.IRSnapshot); got.ID != old.ID {
		t.Fatal("old immutable IR unreadable")
	}
	if _, err := s.db.Exec(context.Background(), `UPDATE rule_source_ir_snapshots SET ledger='bad' WHERE id=$1`, first.IRSnapshot); err == nil {
		t.Fatal("immutable source IR updated")
	}
	var history struct {
		Items []sourceIRUpdate `json:"items"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/sources/wappalyzer/incremental", adminCookie, nil, 200, &history)
	if len(history.Items) != 6 {
		t.Fatalf("history=%+v", history)
	}
	sourceIREvidence(t, "history", history)
	// Two complete candidates from one base: only the first may publish.
	cat, err := rulesource.ConvertWappalyzer(document("^E3", false))
	if err != nil {
		t.Fatal(err)
	}
	cat.Revision = strings.Repeat("e", 40)
	for i := range cat.Rules {
		cat.Rules[i].Upstream.Revision = cat.Revision
	}
	cat.Files = append(cat.Files, rulesource.SourceFile{Path: "LICENSE.md", Data: []byte(cat.LicenseText), SHA256: fb.Digest([]byte(cat.LicenseText))})
	stored, err := catalogSourceFiles("wappalyzer", cat)
	if err != nil {
		t.Fatal(err)
	}
	p1, err := s.newSourceIRPublication(context.Background(), "wappalyzer")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := s.newSourceIRPublication(context.Background(), "wappalyzer")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []*sourceIRPublication{p1, p2} {
		if err = s.prepareSourceIR(context.Background(), p, cat.Revision, stored, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.applyRuleSourceCatalogPrepared(context.Background(), "wappalyzer", cat, p1); err != nil {
		t.Fatal(err)
	}
	if err = s.applyRuleSourceCatalogPrepared(context.Background(), "wappalyzer", cat, p2); !errors.Is(err, errSourceGeneration) {
		t.Fatalf("stale publish accepted: %v", err)
	}
	if err = s.failSourceIR(context.Background(), p2, err); !errors.Is(err, errSourceGeneration) {
		t.Fatal(err)
	}
	status, _ = s.loadRuleSource(context.Background(), "wappalyzer")
	if status.IRSnapshot != p1.Result.SnapshotID || status.Status != "ready" || status.Incremental.Outcome != "conflict" {
		t.Fatalf("conflict overwrote winner: %+v", status)
	}
	sourceIREvidence(t, "publication-conflict", status)
	// A local edit after conversion also fences publication, without losing it.
	p3, err := s.newSourceIRPublication(context.Background(), "wappalyzer")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.prepareSourceIR(context.Background(), p3, cat.Revision, stored, nil); err != nil {
		t.Fatal(err)
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/"+ids["B"], adminCookie, nil, 200, &b)
	callAdminAPI(t, h, http.MethodPatch, "/api/library/"+b.ID, adminCookie, map[string]any{"enabled": true, "expected_revision": b.Revision}, 200, &b)
	if err = s.applyRuleSourceCatalogPrepared(context.Background(), "wappalyzer", cat, p3); !errors.Is(err, errSourceGeneration) {
		t.Fatalf("local edit overwritten: %v", err)
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/"+b.ID, adminCookie, nil, 200, &b)
	if !b.Enabled {
		t.Fatal("local enable was lost")
	}
	sourceIREvidence(t, "local-edit-conflict", map[string]any{"error": err.Error(), "rule": b})
}

func TestSourceIRFingersAndNucleiAPI(t *testing.T) {
	binary := os.Getenv("TEST_SOURCE_IR_BINARY")
	checker := os.Getenv("TEST_FINGERPRINT_BINARY")
	if binary == "" || checker == "" {
		t.Skip("TEST_SOURCE_IR_BINARY and TEST_FINGERPRINT_BINARY are required")
	}
	t.Setenv("SOURCE_IR_COMPILER_BINARY", binary)
	t.Setenv("FINGERPRINT_CHECKER_BINARY", checker)
	s, h := newPolicyTestServer(t, "source_ir_other_api")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	set := sourceIRUpstream(t)
	input, _ := fingerprintStorageFixture(t, strings.Repeat("a", 40))
	set(input.SourceRevision, input.Files)
	first := sourceIRUpdateAPI(t, s, h, "fingers")
	sourceIREvidence(t, "fingers-first", first)
	if first.Status != "ready" || first.Incremental.Result.Stats.AdapterCalls != 1 {
		t.Fatalf("fingers first=%+v", first)
	}
	second := sourceIRUpdateAPI(t, s, h, "fingers")
	sourceIREvidence(t, "fingers-unchanged", second)
	if second.Status != "ready" || second.Incremental.Result.Stats.AdapterCalls != 0 || second.Incremental.Result.Stats.Reused != 1 {
		t.Fatalf("fingers second=%+v", second)
	}
	_, data := fingerprintStorageFixture(t, input.SourceRevision)
	callAdminAPI(t, h, http.MethodPost, "/api/library/fingerprint-bundles/import", adminCookie, json.RawMessage(data), 200, nil)
	imported, err := s.loadRuleSource(context.Background(), "fingers")
	if err != nil {
		t.Fatal(err)
	}
	sourceIREvidence(t, "fingers-manual-import", imported)
	if !imported.IRCurrent || imported.Incremental.Result.Stats.AdapterCalls != 0 || imported.Incremental.Result.Stats.Reused != 1 {
		t.Fatalf("manual import did not share incremental publisher: %+v", imported)
	}
	// Alias-only invalidation reaches the real converter and keeps old bundles.
	input.Files["resources/aliases.yaml"] = []byte(`[{"name":"renamed","alias":{"fingers":["fixture-native"]}}]`)
	set(strings.Repeat("b", 40), input.Files)
	alias := sourceIRUpdateAPI(t, s, h, "fingers")
	sourceIREvidence(t, "fingers-alias", alias)
	if alias.Status != "ready" || alias.Incremental.Result.Stats.Invalidated != 1 || alias.Incremental.Result.Stats.AdapterCalls != 1 {
		t.Fatalf("alias=%+v", alias)
	}
	oldBundle := recordAdminAPI(h, http.MethodGet, "/api/library/fingerprint-bundles/"+first.Stats.Bundle, adminCookie, nil)
	if oldBundle.Code != 200 || fb.Digest(oldBundle.Body.Bytes()) != first.Stats.Bundle {
		t.Fatal("old bundle unavailable")
	}
	if fixture := os.Getenv("SOURCE_IR_GOBY_EXCEPTION_FIXTURE"); fixture != "" {
		raw, err := os.ReadFile(fixture)
		if err != nil {
			t.Fatal(err)
		}
		goby := func(record []byte) []byte {
			var buf bytes.Buffer
			w := gzip.NewWriter(&buf)
			_, _ = w.Write(append(append([]byte{'['}, record...), ']'))
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			return buf.Bytes()
		}
		input.Files["resources/goby.json.gz"] = goby(raw)
		set(strings.Repeat("e", 40), input.Files)
		accepted := sourceIRUpdateAPI(t, s, h, "fingers")
		sourceIREvidence(t, "fingers-frozen-rejection", accepted)
		if accepted.Status != "ready" || accepted.Incremental.Result.AcceptedLegacyRejections != 1 || accepted.Incremental.Result.Stats.AdapterCalls != 0 {
			t.Fatalf("frozen rejection=%+v", accepted)
		}
		var changed map[string]any
		if err = json.Unmarshal(raw, &changed); err != nil {
			t.Fatal(err)
		}
		changed["name"] = "new unsupported Goby candidate"
		raw, _ = json.Marshal(changed)
		input.Files["resources/goby.json.gz"] = goby(raw)
		set(strings.Repeat("f", 40), input.Files)
		rejected := sourceIRUpdateAPI(t, s, h, "fingers")
		sourceIREvidence(t, "fingers-new-rejection", rejected)
		if rejected.Status != "failed" || rejected.IRSnapshot != accepted.IRSnapshot || rejected.Stats.Bundle != accepted.Stats.Bundle || rejected.Incremental.Result.AcceptedLegacyRejections != 0 {
			t.Fatalf("new rejection replaced valid bundle: %+v", rejected)
		}
	} else {
		t.Log("frozen Goby exception fixture not provided; its explicit exception scenario was not run")
	}
	files := map[string][]byte{"LICENSE.md": []byte(rulesource.WappalyzerLicenseText), "http/technologies/a.yaml": []byte("id: source-ir-fixture\ninfo:\n  name: Fixture\n  author: fixture\n  severity: info\nhttp:\n  - method: GET\n    path: ['{{BaseURL}}/']\n    matchers:\n      - type: word\n        words: ['fixture']\n")}
	set(strings.Repeat("c", 40), files)
	nuclei := sourceIRUpdateAPI(t, s, h, "nuclei-templates")
	sourceIREvidence(t, "nuclei-first", nuclei)
	if nuclei.Status != "ready" || nuclei.Incremental.Result.Files.Files != 1 {
		t.Fatalf("nuclei=%+v", nuclei)
	}
	nucleiAgain := sourceIRUpdateAPI(t, s, h, "nuclei-templates")
	sourceIREvidence(t, "nuclei-unchanged", nucleiAgain)
	if nucleiAgain.Status != "ready" || nucleiAgain.Incremental.Result.Files.RecordsReused != 1 {
		t.Fatalf("nuclei repeat=%+v", nucleiAgain)
	}
	var httpCount, pocCount int
	if err := s.db.QueryRow(context.Background(), `SELECT
		COUNT(*) FILTER (WHERE rule->>'kind'='http' AND (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule->>'kind'='poc')
		FROM rule_library WHERE source_id='nuclei-templates' AND deleted_at IS NULL`).Scan(&httpCount, &pocCount); err != nil || httpCount != 1 || pocCount != 0 {
		t.Fatalf("unexpected nuclei-templates rule_library sync: http_enabled=%d poc=%d err=%v", httpCount, pocCount, err)
	}
}

func TestSourceIRPassiveProfileFreezingAndClaim(t *testing.T) {
	s, h := newPolicyTestServer(t, "source_ir_profile")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}
	for _, options := range []webevidence.WebScanOptions{{Passive: true, PassiveMatcherProfile: "unknown"}, {PassiveMatcherProfile: webevidence.PassiveIRProfile}} {
		callAdminAPI(t, h, http.MethodPost, "/api/runs", adminCookie, map[string]any{"name": "invalid profile", "targets": []string{"profile.example"}, "modes": []string{"http"}, "web_scan_options": options}, 400, nil)
	}
	var fresh, legacy Run
	for name, destination := range map[string]*Run{"new-profile": &fresh, "historical-fixture": &legacy} {
		callAdminAPI(t, h, http.MethodPost, "/api/runs", adminCookie, map[string]any{"name": name, "targets": []string{name + ".example"}, "modes": []string{"http"}}, 201, destination)
		if destination.WebScanOptions == nil || destination.WebScanOptions.PassiveMatcherProfile != webevidence.PassiveIRProfile {
			t.Fatal("new passive run did not freeze profile")
		}
	}
	// Simulate the unchanged pre-upgrade wire shape, before any attempt starts.
	if _, err := s.db.Exec(ctx, `UPDATE runs SET rules_snapshot=jsonb_set(rules_snapshot,'{web_scan_options}',(rules_snapshot->'web_scan_options')-'passive_matcher_profile') WHERE id=$1`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `UPDATE tasks SET payload=jsonb_set(payload,'{web_scan_options}',(payload->'web_scan_options')-'passive_matcher_profile') WHERE run_id=$1`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	register := func(instance string) (string, string) {
		var worker struct {
			ID    string `json:"worker_id"`
			Token string `json:"worker_token"`
		}
		callAPI(t, h, http.MethodPost, "/api/workers/register", "join-policy", map[string]any{"instance_id": instance, "hostname": "fixture", "session_id": instance}, 200, &worker)
		return worker.ID, worker.Token
	}
	request := func(worker, session, id, profile string) map[string]any {
		return map[string]any{
			"worker_id": worker, "session_id": session, "request_id": id, "types": []string{"http"}, "supports_confirmed_stop": true, "supports_http_request_budget": true, "supports_web_scan_options": true, "use_rule_sets": true, "supports_httpx_cff": true,
			"web_evidence_profile": webevidence.Profile, "web_enrichment_profile": webevidence.EnrichmentProfile, "web_execution_profile": webevidence.FullProfile, "fingerprint_bundle": webevidence.FingerprintBundle, "passive_matcher_profile": profile,
		}
	}
	oldID, oldToken := register("legacy-profile-worker")
	var claim struct {
		Task *Task `json:"task"`
	}
	callAPI(t, h, http.MethodPost, "/api/tasks/claim", oldToken, request(oldID, "legacy-profile-worker", "old-empty-profile", ""), 200, &claim)
	if claim.Task == nil || claim.Task.RunID != legacy.ID {
		t.Fatal("legacy empty-profile task became unavailable")
	}
	// A hostname can expand into several HTTP seeds. Exclude the remaining
	// legacy seeds so the next claim isolates the new-profile admission check.
	if _, err := s.db.Exec(ctx, `UPDATE runs SET status='paused' WHERE id=$1`, legacy.ID); err != nil {
		t.Fatal(err)
	}
	claim.Task = nil
	callAPI(t, h, http.MethodPost, "/api/tasks/claim", oldToken, request(oldID, "legacy-profile-worker", "old-cannot-ignore-new-profile", ""), 200, &claim)
	if claim.Task != nil {
		t.Fatalf("legacy worker claimed new profile: run=%s expected blocked=%s payload=%s", claim.Task.RunID, fresh.ID, claim.Task.Payload)
	}
	newID, newToken := register("ir-profile-worker")
	callAPI(t, h, http.MethodPost, "/api/tasks/claim", newToken, request(newID, "ir-profile-worker", "unknown-profile", "unknown"), 400, nil)
	callAPI(t, h, http.MethodPost, "/api/tasks/claim", newToken, request(newID, "ir-profile-worker", "correct-profile", webevidence.PassiveIRProfile), 200, &claim)
	if claim.Task == nil || claim.Task.RunID != fresh.ID {
		t.Fatal("profile-capable worker did not receive new task")
	}
	var payload struct {
		WebScanOptions *webevidence.WebScanOptions `json:"web_scan_options"`
	}
	if err := json.Unmarshal(claim.Task.Payload, &payload); err != nil || payload.WebScanOptions == nil || payload.WebScanOptions.PassiveMatcherProfile != webevidence.PassiveIRProfile {
		t.Fatalf("profile not in frozen task payload: %s", claim.Task.Payload)
	}
	sourceIREvidence(t, "passive-profile-claim", map[string]any{"new_run": fresh.ID, "historical_fixture_run": legacy.ID, "profile": payload.WebScanOptions.PassiveMatcherProfile, "legacy_worker_new_task": false, "capable_worker_new_task": true})
	claim.Task = nil
	callAPI(t, h, http.MethodPost, "/api/tasks/claim", newToken, request(newID, "ir-profile-worker", "correct-profile", ""), 200, &claim)
	if claim.Task != nil {
		t.Fatal("idempotent claim replay ignored removed profile capability")
	}
}

func TestSourceIRBootstrapExistingLocalRules(t *testing.T) {
	binary := os.Getenv("TEST_SOURCE_IR_BINARY")
	if binary == "" {
		t.Skip("TEST_SOURCE_IR_BINARY is required")
	}
	t.Setenv("SOURCE_IR_COMPILER_BINARY", binary)
	s, h := newPolicyTestServer(t, "source_ir_bootstrap")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	set := sourceIRUpstream(t)
	data := []byte(`{"apps":{"A":{"headers":{"server":"^A"}},"B":{"headers":{"server":"^B"}},"C":{"headers":{"server":"^C"}}}}`)
	catalog, err := rulesource.ConvertWappalyzer(data)
	if err != nil {
		t.Fatal(err)
	}
	catalog.Revision = strings.Repeat("a", 40)
	for i := range catalog.Rules {
		catalog.Rules[i].Upstream.Revision = catalog.Revision
	}
	if err = s.applyRuleSourceCatalog(context.Background(), "wappalyzer", catalog); err != nil {
		t.Fatal(err)
	}
	byName := map[string]rulelib.Rule{}
	for _, rule := range catalog.Rules {
		byName[rule.Name] = rule
	}
	a := byName["A"]
	a.Fingerprint = json.RawMessage(`{"headers":{"server":"^BOOTSTRAP-LOCAL"}}`)
	callAdminAPI(t, h, http.MethodPut, "/api/library/"+a.ID, adminCookie, struct {
		rulelib.Rule
		ExpectedRevision int `json:"expected_revision"`
	}{a, 1}, 200, &a)
	callAdminAPI(t, h, http.MethodPatch, "/api/library/"+byName["B"].ID, adminCookie, map[string]any{"enabled": false, "expected_revision": 1}, 200, nil)
	callAdminAPI(t, h, http.MethodDelete, "/api/library/"+byName["C"].ID+"?expected_revision=1", adminCookie, nil, 200, nil)
	set(strings.Repeat("b", 40), map[string][]byte{"fingerprints_data.json": data, "LICENSE.md": []byte(catalog.LicenseText)})
	status := sourceIRUpdateAPI(t, s, h, "wappalyzer")
	sourceIREvidence(t, "existing-source-bootstrap", status)
	if status.Status != "ready" || status.Incremental.Result.BootstrapAdapterCalls != 3 || status.Incremental.Result.Bootstrap == nil {
		t.Fatalf("bootstrap=%+v", status)
	}
	current := sourceIRReadSnapshot(t, s, h, "wappalyzer", status.IRSnapshot)
	parent := sourceIRReadSnapshot(t, s, h, "wappalyzer", current.Previous)
	if parent.ID != status.Incremental.Result.Bootstrap.SnapshotID || parent.Previous != "" {
		t.Fatal("first complete trusted snapshot is not retrievable")
	}
	for _, row := range current.Records {
		switch row.Input.Name {
		case "A":
			if !bytes.Contains(row.Overlay.Content, []byte("BOOTSTRAP-LOCAL")) {
				t.Fatal("old content override lost")
			}
		case "B":
			if row.Enabled {
				t.Fatal("old enabled override lost")
			}
		case "C":
			if !row.Overlay.Deleted {
				t.Fatal("old tombstone lost")
			}
		}
	}
}
