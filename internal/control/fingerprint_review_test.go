package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
	"strings"
	"testing"
)

func TestFingerprintExportFrozenNuclei(t *testing.T) {
	if os.Getenv("HTTP_FROZEN_RULES_OUTPUT") == "" {
		t.Skip("set HTTP_FROZEN_RULES_OUTPUT for the cross-helper fixture")
	}
	s, h := newPolicyTestServer(t, "review_http_snapshot")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	r, e := rulelib.ParseNucleiFingerprint(fingerprintNucleiFixture)
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(r)
	callAdminAPI(t, h, http.MethodPost, "/api/library/import", adminCookie, map[string]any{"format": "json", "content": string(raw)}, 201, nil)
	callAdminAPI(t, h, http.MethodPatch, "/api/library/"+r.ID, adminCookie, map[string]any{"enabled": true, "expected_revision": 1}, 200, nil)
	tx, e := s.db.Begin(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(context.Background())
	snap, e := loadRuleSnapshot(context.Background(), tx, false, nil)
	if e != nil {
		t.Fatal(e)
	}
	var selected []rulelib.Rule
	for _, rule := range snap.HTTP {
		if rule.ID == r.ID {
			selected = append(selected, rule)
		}
	}
	if len(selected) != 1 {
		t.Fatal("enabled source not frozen")
	}
	data, e := json.Marshal(executionRules(selected))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("HTTP_FROZEN_RULES_OUTPUT"), data, 0600); e != nil {
		t.Fatal(e)
	}
	t.Logf("frozen enabled rule %s exact YAML bytes=%d", r.ID, len(r.Template))
}
func TestFingerprintEditorTemplateChange(t *testing.T) {
	s, h := newPolicyTestServer(t, "review_fingerprint_editor")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	r, e := rulelib.ParseNucleiFingerprint(fingerprintNucleiFixture)
	if e != nil {
		t.Fatal(e)
	}
	r.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Path: "http/technologies/acme.yaml", Revision: strings.Repeat("a", 40), SHA256: r.Nuclei.ContentSHA256}
	sourceHash := r.Upstream.SHA256
	callAdminAPI(t, h, http.MethodPost, "/api/library", adminCookie, r, 201, &r)
	r.Template += "# harmless user edit\n"
	data, _ := json.Marshal(r)
	var body map[string]any
	json.Unmarshal(data, &body)
	body["expected_revision"] = r.Revision
	var edited rulelib.Rule
	callAdminAPI(t, h, http.MethodPut, "/api/library/"+r.ID, adminCookie, body, 200, &edited)
	if edited.Template != r.Template || edited.Revision != 2 || edited.Nuclei.ContentSHA256 != webevidence.SHA256([]byte(r.Template)) || edited.Upstream.SHA256 != sourceHash {
		t.Fatalf("edit lost original bytes, new digest, revision or provenance: %+v", edited)
	}
	if err := rulelib.Validate(edited); err != nil {
		t.Fatal(err)
	}
	callAdminAPI(t, h, http.MethodPut, "/api/library/"+r.ID, adminCookie, body, 409, nil)
	body["expected_revision"] = 2
	body["template"] = strings.Replace(r.Template, "method: GET", "method: GET\n    unsupported-option: true", 1)
	callAdminAPI(t, h, http.MethodPut, "/api/library/"+r.ID, adminCookie, body, 400, nil)
	tampered := edited
	meta := *edited.Nuclei
	tampered.Nuclei = &meta
	tampered.Nuclei.ContentSHA256 = sourceHash
	if rulelib.Validate(tampered) == nil {
		t.Fatal("SHA validation was relaxed")
	}
	t.Logf("comment edit saved revision=%d current_sha=%s unchanged_source_sha=%s; stale edit and unsupported YAML rejected", edited.Revision, edited.Nuclei.ContentSHA256, edited.Upstream.SHA256)
}
func TestFingerprintReimportBaselineManifest(t *testing.T) {
	if os.Getenv("TEST_FINGERPRINT_BINARY") == "" {
		t.Skip("set TEST_FINGERPRINT_BINARY to built helper")
	}
	s, h := newPolicyTestServer(t, "review_old_reimport")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	t.Setenv("FINGERPRINT_CHECKER_BINARY", os.Getenv("TEST_FINGERPRINT_BINARY"))
	data, e := os.ReadFile("../fingerprintbundle/testdata/baseline-v2.json")
	if e != nil {
		t.Fatal(e)
	}
	pkg, e := fb.Decode(data)
	if e != nil {
		t.Fatal(e)
	}
	identityData, e := os.ReadFile("../fingerprintbundle/testdata/baseline-v2-identity.json")
	if e != nil {
		t.Fatal(e)
	}
	var identity map[string]string
	json.Unmarshal(identityData, &identity)
	_, e = s.db.Exec(context.Background(), `INSERT INTO fingerprint_bundles(digest,source_revision,engine_revision,package,stats,source_notice,manifest_hash) VALUES($1,$2,$3,$4,'{}','baseline-generated valid v2',$5)`, identity["digest"], pkg.Source.Revision, pkg.EngineRevision, data, identity["manifest"])
	if e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/library/fingerprint-bundles/import", bytes.NewReader(data))
	req.AddCookie(adminCookie)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != 200 {
		t.Fatalf("reimport failed: %d %s", response.Code, response.Body.String())
	}
	var receipt map[string]any
	json.Unmarshal(response.Body.Bytes(), &receipt)
	var stored string
	e = s.db.QueryRow(context.Background(), `SELECT manifest_hash FROM fingerprint_bundles WHERE digest=$1`, receipt["bundle"]).Scan(&stored)
	if e != nil {
		t.Fatal(e)
	}
	now, _ := pkg.ManifestHash()
	t.Logf("reimport digest unchanged=%v stored manifest=%s current helper manifest=%s", receipt["bundle"] == identity["digest"], stored, now)
	if stored != now {
		t.Error("successful reimport still freezes an incompatible manifest for new tasks")
	}
	// Reimport is not enough: initialize a genuinely new task from the persisted
	// default and send its frozen identity to the real helper.
	assertNewFingerprintTaskExecutes(t, s, data, identity["digest"], "old-token", identity["manifest"])

}

func assertNewFingerprintTaskExecutes(t *testing.T, s *Server, data []byte, digest, body, expectedManifest string) {
	t.Helper()
	ctx := context.Background()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	selected, err := defaultFingerprintBundle(ctx, tx)
	if err != nil || selected != digest {
		t.Fatalf("default=%s err=%v", selected, err)
	}
	payload, _ := json.Marshal(fullHTTPPayload{RulesRef: "upgrade-run:http", Bundle: digest, Profile: webevidence.FullProfile, Endpoints: []taskEndpoint{{IP: "127.0.0.1", URL: "http://127.0.0.1/", WorkKey: "upgrade-entry"}}})
	if _, err = tx.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status) VALUES('upgrade-run','upgrade','["127.0.0.1"]','{http}','running')`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key,first_started_at) VALUES('upgrade-task','upgrade-run','http',$1,'upgrade-entry','127.0.0.1',now())`, payload); err != nil {
		t.Fatal(err)
	}
	frozen, err := initializeHTTPProgress(ctx, tx, "upgrade-task", payload)
	if err != nil {
		t.Fatal(err)
	}
	var task fullHTTPPayload
	if err = json.Unmarshal(frozen, &task); err != nil {
		t.Fatal(err)
	}
	if task.Progress == nil || task.Progress.ManifestHash != expectedManifest {
		t.Fatalf("wrong frozen task: %s", frozen)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "reimported.json")
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	input := webevidence.MatchRequest{ID: "new-task", Protocol: webevidence.Protocol, ExecutionProfile: webevidence.FullProfile, ExpectedBundle: digest, Identity: webevidence.ExecutionIdentity{EntryURL: task.Progress.EntryURL, ManifestHash: task.Progress.ManifestHash}, WebScanOptions: &webevidence.WebScanOptions{Passive: true}, Response: webevidence.Response{URL: "http://127.0.0.1/", Proto: "HTTP/1.1", StatusCode: 200, Completeness: "full", Body: []byte(body)}}
	wire, _ := json.Marshal(input)
	cmd := exec.Command(os.Getenv("TEST_FINGERPRINT_BINARY"), "--bundle-file", file)
	cmd.Stdin = bytes.NewReader(append(wire, '\n'))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	answer, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper: %v %s", err, stderr.String())
	}
	var result webevidence.MatchResult
	if err = json.Unmarshal(answer, &result); err != nil {
		t.Fatal(err)
	}
	if result.Error != "" || len(result.Matches) == 0 {
		t.Fatalf("new frozen task not executable: %s", answer)
	}
	t.Logf("reimport -> new task -> real helper: digest=%s frozen_manifest=%s matches=%d", digest, task.Progress.ManifestHash, len(result.Matches))
	// Resuming keeps the exact identity/deadline/budget; never rewrite a frozen hash.
	tx, err = s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	resumed, err := initializeHTTPProgress(ctx, tx, "upgrade-task", frozen)
	if err != nil {
		t.Fatal(err)
	}
	var resume fullHTTPPayload
	json.Unmarshal(resumed, &resume)
	if resume.Progress.ManifestHash != task.Progress.ManifestHash || !resume.Progress.Deadline.Equal(task.Progress.Deadline) || resume.Progress.MaxRequests != task.Progress.MaxRequests {
		t.Fatal("resume rewrote frozen identity or budget")
	}
}

func TestFingerprintReimportChangedPublicSemantics(t *testing.T) {
	path := os.Getenv("BASELINE_PUBLIC_BUNDLE")
	if path == "" || os.Getenv("TEST_FINGERPRINT_BINARY") == "" {
		t.Skip("set BASELINE_PUBLIC_BUNDLE and TEST_FINGERPRINT_BINARY")
	}
	s, h := newPolicyTestServer(t, "fingerprint_public_upgrade")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()
	t.Setenv("FINGERPRINT_CHECKER_BINARY", os.Getenv("TEST_FINGERPRINT_BINARY"))
	old, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := fb.Decode(old)
	if err != nil {
		t.Fatal(err)
	}
	// The old embedded manifest is recorded by baseline protocol.go. The
	// public package uses those same pinned resources and source revision.
	oldManifest := "cf8c2a02feaf3c9fc9fc24def2798f119967325484b1817e5f2c9fea32bfd1c8"
	oldDigest := fb.Digest(old)
	if _, err = s.db.Exec(ctx, `INSERT INTO fingerprint_bundles(digest,source_revision,engine_revision,package,stats,source_notice,manifest_hash) VALUES($1,$2,$3,$4,'{}','baseline public package',$5)`, oldDigest, pkg.Source.Revision, pkg.EngineRevision, old, oldManifest); err != nil {
		t.Fatal(err)
	}
	frozen, _ := json.Marshal(fullHTTPPayload{Bundle: oldDigest, Profile: webevidence.FullProfile, Progress: &webevidence.EntryProgress{ManifestHash: oldManifest}})
	if _, err = s.db.Exec(ctx, `INSERT INTO runs(id,name,targets,modes,status) VALUES('old-run','old','["127.0.0.1"]','{http}','running')`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(ctx, `INSERT INTO tasks(id,run_id,type,payload,derived_key,target_key) VALUES('old-task','old-run','http',$1,'old-entry','127.0.0.1')`, frozen); err != nil {
		t.Fatal(err)
	}
	// Existing cancellation is the operational exit for incompatible frozen work.
	callAdminAPI(t, h, http.MethodPost, "/api/runs/old-run/cancel", adminCookie, nil, 200, nil)
	var state, retainedManifest string
	if err = s.db.QueryRow(ctx, `SELECT state,payload->'http_progress'->>'manifest_hash' FROM tasks WHERE id='old-task'`).Scan(&state, &retainedManifest); err != nil {
		t.Fatal(err)
	}
	if state != "cancelled" || retainedManifest != oldManifest {
		t.Fatal("cancellation altered old frozen progress")
	}
	req := httptest.NewRequest(http.MethodPost, "/api/library/fingerprint-bundles/import", bytes.NewReader(old))
	req.AddCookie(adminCookie)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	if response.Code != 200 {
		t.Fatalf("public reimport: %d %s", response.Code, response.Body.String())
	}
	var receipt struct {
		Bundle     string              `json:"bundle"`
		Validation map[string]fb.Stats `json:"validation"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Bundle == oldDigest || receipt.Validation["goby"].Loaded != 7084 || len(receipt.Validation["goby"].Rejections) != 1 {
		t.Fatalf("effective semantics not published under a new digest: %+v", receipt)
	}
	var data, retained []byte
	var manifest string
	if err = s.db.QueryRow(ctx, `SELECT package,manifest_hash FROM fingerprint_bundles WHERE digest=$1`, receipt.Bundle).Scan(&data, &manifest); err != nil {
		t.Fatal(err)
	}
	if err = s.db.QueryRow(ctx, `SELECT package,manifest_hash FROM fingerprint_bundles WHERE digest=$1`, oldDigest).Scan(&retained, &retainedManifest); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(retained, old) || retainedManifest != oldManifest {
		t.Fatal("immutable old publication was rewritten")
	}
	t.Logf("cancelled old digest=%s manifest=%s; new digest=%s manifest=%s Goby rejected=%d", oldDigest, oldManifest, receipt.Bundle, manifest, len(receipt.Validation["goby"].Rejections))
	assertNewFingerprintTaskExecutes(t, s, data, receipt.Bundle, `<html><meta name="generator" content="WordPress 6.4"><script src="/wp-includes/test.js"></script></html>`, manifest)
}

func TestFingerprintNewTaskDoesNotTrustStaleDerivedManifest(t *testing.T) {
	if os.Getenv("TEST_FINGERPRINT_BINARY") == "" {
		t.Skip("set TEST_FINGERPRINT_BINARY")
	}
	s, _ := newPolicyTestServer(t, "fingerprint_old_projection")
	ctx := context.Background()
	input, data := fingerprintStorageFixture(t, strings.Repeat("a", 40))
	pkg, err := fb.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	canonical, err := pkg.ManifestHash()
	if err != nil {
		t.Fatal(err)
	}
	indexed, err := pkg.IndexedManifestHash()
	if err != nil || indexed == canonical {
		t.Fatalf("invalid projection fixture: %v", err)
	}
	digest := fb.Digest(data)
	if _, err = s.db.Exec(ctx, `INSERT INTO fingerprint_bundles(digest,source_revision,engine_revision,package,stats,source_notice,manifest_hash) VALUES($1,$2,$3,$4,'{}','prior expanded catalog projection',$5)`, digest, pkg.Source.Revision, pkg.EngineRevision, data, indexed); err != nil {
		t.Fatal(err)
	}
	// Reproduce an installation whose existing default predates the derived
	// projection column. Schema upgrade keeps that row; republishing must use
	// ON CONFLICT to refresh it, while the immutable bundle row stays untouched.
	if _, err = s.db.Exec(ctx, `ALTER TABLE fingerprint_bundle_default DROP COLUMN manifest_hash`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.db.Exec(ctx, `INSERT INTO fingerprint_bundle_default(singleton,digest) VALUES(true,$1)`, digest); err != nil {
		t.Fatal(err)
	}
	if err = initializeFingerprintBundles(ctx, s.db); err != nil {
		t.Fatal(err)
	}
	if err = s.applyFingerprintBundle(ctx, input, data); err != nil {
		t.Fatal(err)
	}
	assertNewFingerprintTaskExecutes(t, s, data, digest, "snapshot-token", canonical)
	var stored string
	if err = s.db.QueryRow(ctx, `SELECT manifest_hash FROM fingerprint_bundles WHERE digest=$1`, digest).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != indexed {
		t.Fatal("immutable publication metadata was overwritten")
	}
	t.Logf("stored derived hash=%s preserved; new task freezes verified projection=%s", stored, canonical)
}
