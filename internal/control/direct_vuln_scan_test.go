package control

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	scanagent "scanplatform/internal/agent"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
	"scanplatform/internal/webevidence"
)

func TestNucleiAutoSyncedHTTPRuleFilter(t *testing.T) {
	httpFP := rulelib.Rule{
		ID:       "nt-http-fp",
		Kind:     "http",
		Purpose:  "discovery",
		Name:     "Acme HTTP Fingerprint",
		Engine:   "nuclei",
		Severity: "info",
		Revision: 1,
		Template: fingerprintNucleiFixture,
		Nuclei: &rulelib.NucleiMetadata{
			TemplateID:       "acme-detect",
			ExecutionProfile: rulelib.NucleiExecutionProfileFingerprint,
			ContentSHA256:    strings.Repeat("a", 64),
			PurposeClass:     pocpolicy.ClassFingerprint,
		},
	}
	if !nucleiAutoSyncedHTTPRule(httpFP) {
		t.Fatal("expected fingerprint-http-v1 rule to be eligible for auto sync")
	}

	catalogOnly := httpFP
	catalogOnly.Nuclei = &rulelib.NucleiMetadata{CatalogOnly: true, RuntimeReason: "requires unsupported extractor"}
	if nucleiAutoSyncedHTTPRule(catalogOnly) {
		t.Fatal("catalog-only HTTP rule must not auto-sync into rule_library")
	}

	pocRule := httpFP
	pocRule.Kind = "poc"
	pocRule.Purpose = "check"
	pocRule.Nuclei = &rulelib.NucleiMetadata{TemplateID: "cve-test", CatalogOnly: true, RuntimeReason: "catalog"}
	if nucleiAutoSyncedHTTPRule(pocRule) {
		t.Fatal("PoC rule must never auto-sync into rule_library")
	}
}

func TestPromoteCatalogRuleForDirectScan(t *testing.T) {
	unboundPoC := `id: nt-direct-unbound
info:
  name: Unbound Direct Check
  author: shen-test
  severity: high
  tags: cve
http:
  - method: GET
    path: ["{{BaseURL}}/vuln-check"]
    matchers:
      - type: status
        status: [200]
`
	catalogRule := rulelib.Rule{
		ID:       "nt-direct-unbound",
		Kind:     "poc",
		Purpose:  "check",
		Name:     "Unbound Direct Check",
		Engine:   "nuclei",
		Severity: "high",
		Enabled:  false,
		Revision: 1,
		Template: unboundPoC,
		Nuclei: &rulelib.NucleiMetadata{
			TemplateID:        "nt-direct-unbound",
			CatalogOnly:       true,
			RuntimeReason:     "catalog-only upstream template",
			CompatibleProfile: rulelib.NucleiExecutionProfileHTTPBasic,
		},
	}
	promoted, err := promoteCatalogRuleForDirectScan(catalogRule)
	if err != nil {
		t.Fatalf("expected unbound compatible http-basic-v1 catalog rule to promote cleanly: %v", err)
	}
	if !promoted.Enabled || promoted.Kind != "poc" || len(promoted.AppliesTo) == 0 {
		t.Fatalf("unexpected promoted rule: %+v", promoted)
	}
	if assess := pocpolicy.Assess(promoted); assess.Blocked {
		t.Fatalf("promoted rule blocked by pocpolicy.Assess: %+v", assess)
	}

	incompatibleCatalog := catalogRule
	incompatibleCatalog.ID = "nt-direct-incompat"
	incompatibleCatalog.Template = "id: dns-only\ninfo:\n  name: DNS Check\n  author: shen-test\n  severity: info\ndns:\n  - name: '{{FQDN}}'\n    type: A\n"
	if _, err := promoteCatalogRuleForDirectScan(incompatibleCatalog); err == nil {
		t.Fatal("expected incompatible non-http-basic-v1 catalog template to fail promotion")
	}

	httpCatalog := catalogRule
	httpCatalog.Kind = "http"
	if _, err := promoteCatalogRuleForDirectScan(httpCatalog); err == nil {
		t.Fatal("expected http fingerprint catalog rule to fail PoC promotion")
	}
}

func TestSyncAllDefaultScopeIsAll(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{
		ctx:           ctx,
		sourceRunning: map[string]bool{},
	}
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	h := s.Handler()

	var resp struct {
		Job struct {
			Scope     string   `json:"scope"`
			SourceIDs []string `json:"source_ids"`
		} `json:"job"`
	}
	callAdminAPI(t, h, http.MethodPost, "/api/library/sources/sync-all", adminCookie, map[string]any{}, http.StatusAccepted, &resp)
	if resp.Job.Scope != "all" {
		t.Fatalf("default sync-all scope=%q, want all", resp.Job.Scope)
	}
	gotTargets := strings.Join(resp.Job.SourceIDs, ",")
	wantTargets := strings.Join([]string{rulesource.FingersID, rulesource.WappalyzerID, rulesource.NucleiID}, ",")
	if gotTargets != wantTargets {
		t.Fatalf("default sync-all source_ids=%q, want %q", gotTargets, wantTargets)
	}
}

func TestNucleiHTTPFingerprintAutoSyncAndLocalOverride(t *testing.T) {
	s, h := newPolicyTestServer(t, "nuclei_http_autosync")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()

	compatPoCYAML := `id: cve-2026-9901
info:
  name: Benign Compat CVE
  author: shen-test
  severity: high
  tags: cve
http:
  - method: GET
    path: ["{{BaseURL}}/cve-check"]
    matchers:
      - type: status
        status: [200]
`
	catalog, err := rulesource.ConvertNuclei(map[string][]byte{
		"LICENSE.md":                     []byte("MIT License"),
		"http/technologies/acme.yaml":    []byte(fingerprintNucleiFixture),
		"http/cves/2026/CVE-2026-9901.yaml": []byte(compatPoCYAML),
	})
	if err != nil || len(catalog.Rules) != 2 {
		t.Fatalf("convert nuclei: rules=%d err=%v", len(catalog.Rules), err)
	}
	rev1 := strings.Repeat("1", 40)
	catalog.Revision = rev1
	for i := range catalog.Rules {
		catalog.Rules[i].Upstream.Revision = rev1
	}
	if err := s.applyRuleSourceCatalog(ctx, rulesource.NucleiID, catalog); err != nil {
		t.Fatalf("applyRuleSourceCatalog rev1: %v", err)
	}

	var fpRuleID, pocRuleID string
	for _, r := range catalog.Rules {
		if r.Kind == "http" {
			fpRuleID = r.ID
		} else {
			pocRuleID = r.ID
		}
	}
	if fpRuleID == "" || pocRuleID == "" {
		t.Fatalf("missing converted rules: fp=%q poc=%q", fpRuleID, pocRuleID)
	}

	var storedFP rulelib.Rule
	callAdminAPI(t, h, http.MethodGet, "/api/library/"+fpRuleID, adminCookie, nil, http.StatusOK, &storedFP)
	if !storedFP.Enabled || storedFP.Upstream == nil || storedFP.Upstream.SourceID != rulesource.NucleiID {
		t.Fatalf("expected auto-synced enabled HTTP fingerprint, got %+v", storedFP)
	}
	// PoC must remain catalog-only (not inserted into rule_library).
	callAdminAPI(t, h, http.MethodGet, "/api/library/"+pocRuleID, adminCookie, nil, http.StatusNotFound, nil)

	// User explicitly disables the auto-synced HTTP fingerprint and promotes a PoC;
	// next upstream sync must preserve both.
	callAdminAPI(t, h, http.MethodPatch, "/api/library/"+fpRuleID, adminCookie, map[string]any{"enabled": false, "expected_revision": storedFP.Revision}, http.StatusOK, nil)
	var overview struct {
		Funnel struct {
			MergedHTTPCatalog int64 `json:"merged_http_catalog"`
			ActiveHTTPEnabled int64 `json:"active_http_enabled"`
		} `json:"funnel"`
		POCTemplates struct {
			UpstreamCompatibleCount int64 `json:"upstream_compatible_count"`
		} `json:"poc_templates"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/overview", adminCookie, nil, http.StatusOK, &overview)
	if overview.Funnel.MergedHTTPCatalog == 0 || overview.POCTemplates.UpstreamCompatibleCount != 1 {
		t.Fatalf("unexpected overview counts: %+v", overview)
	}

	rev2 := strings.Repeat("2", 40)
	modifiedFP := strings.ReplaceAll(fingerprintNucleiFixture, "Acme Portal", "Acme Portal v2")
	nextCatalog, err := rulesource.ConvertNuclei(map[string][]byte{
		"LICENSE.md":                     []byte("MIT License"),
		"http/technologies/acme.yaml":    []byte(modifiedFP),
		"http/cves/2026/CVE-2026-9901.yaml": []byte(compatPoCYAML),
	})
	if err != nil {
		t.Fatal(err)
	}
	nextCatalog.Revision = rev2
	for i := range nextCatalog.Rules {
		nextCatalog.Rules[i].Upstream.Revision = rev2
	}
	if err := s.applyRuleSourceCatalog(ctx, rulesource.NucleiID, nextCatalog); err != nil {
		t.Fatalf("applyRuleSourceCatalog rev2: %v", err)
	}
	var afterSync rulelib.Rule
	callAdminAPI(t, h, http.MethodGet, "/api/library/"+fpRuleID, adminCookie, nil, http.StatusOK, &afterSync)
	if afterSync.Enabled {
		t.Fatal("user disabled override was overwritten on upstream sync")
	}
}

func TestDirectVulnScanAPIValidationAndClosedLoop(t *testing.T) {
	s, h := newPolicyTestServer(t, "direct_vuln_scan")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()

	var mu sync.Mutex
	hits := map[string]int{}
	proxyHeaders := map[string]string{}
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		if hVal := r.Header.Get("X-Proxy-Verified"); hVal != "" {
			proxyHeaders[r.URL.Path] = hVal
		}
		mu.Unlock()
		if r.URL.Path == "/direct-check" {
			w.Header().Set("X-Direct-Vuln", "hit")
			_, _ = io.WriteString(w, "direct-vuln-matched")
			return
		}
		_, _ = io.WriteString(w, "plain-home-without-product-fingerprint")
	}))
	defer fixture.Close()

	// 1. Seed Nuclei catalog with one http-basic-v1 compatible PoC (no product binding!),
	//    one incompatible PoC, and one HTTP fingerprint.
	compatCatalogYAML := `id: nt-direct-catalog
info:
  name: Direct Catalog PoC
  author: shen-test
  severity: high
  tags: cve
http:
  - method: GET
    path: ["{{BaseURL}}/direct-check"]
    matchers:
      - type: word
        part: body
        words: ["direct-vuln-matched"]
`
	incompatCatalogYAML := `id: nt-direct-incompat
info:
  name: Incompatible DNS Check
  author: shen-test
  severity: info
dns:
  - name: "{{FQDN}}"
    type: A
`
	catalog, err := rulesource.ConvertNuclei(map[string][]byte{
		"LICENSE.md":                     []byte("MIT License"),
		"http/technologies/acme.yaml":    []byte(fingerprintNucleiFixture),
		"http/cves/2026/direct.yaml":     []byte(compatCatalogYAML),
		"dns/incompat.yaml":              []byte(incompatCatalogYAML),
	})
	if err != nil {
		t.Fatalf("convert catalog: %v", err)
	}
	catalog.Revision = strings.Repeat("d", 40)
	for i := range catalog.Rules {
		catalog.Rules[i].Upstream.Revision = catalog.Revision
	}
	if err := s.applyRuleSourceCatalog(ctx, rulesource.NucleiID, catalog); err != nil {
		t.Fatal(err)
	}

	var catalogCompatID, catalogIncompatID, fpRuleID string
	for _, r := range catalog.Rules {
		switch {
		case r.Kind == "http":
			fpRuleID = r.ID
		case r.Nuclei != nil && r.Nuclei.TemplateID == "nt-direct-catalog":
			catalogCompatID = r.ID
		case r.Nuclei != nil && r.Nuclei.TemplateID == "nt-direct-incompat":
			catalogIncompatID = r.ID
		}
	}
	if catalogCompatID == "" || catalogIncompatID == "" || fpRuleID == "" {
		t.Fatalf("missing catalog rules: compat=%q incompat=%q fp=%q", catalogCompatID, catalogIncompatID, fpRuleID)
	}

	// 2. Also import one PoC rule into rule_library and keep it globally DISABLED.
	libYAML := `id: nv-direct-disabled
info:
  name: Disabled Library PoC
  author: shen-test
  severity: medium
  tags: cve
  metadata:
    product: unrelated-vendor
http:
  - method: GET
    path: ["{{BaseURL}}/lib-check"]
    matchers:
      - type: status
        status: [200]
`
	var importedLib rulelib.Rule
	callAdminAPI(t, h, http.MethodPost, "/api/library/import", adminCookie, map[string]any{
		"format": "nuclei", "content": libYAML, "execution_profile": rulelib.NucleiExecutionProfileHTTPBasic,
	}, http.StatusCreated, &importedLib)
	if importedLib.Enabled {
		t.Fatal("newly imported PoC should default to disabled")
	}

	// 3. Validation error checks for direct mode.
	badBase := []string{"http://declared.example.test/"}
	badCases := []map[string]any{
		{"name": "missing rules", "targets": badBase, "modes": []string{"http"}, "poc_enabled": true, "poc_dispatch_mode": "direct"},
		{"name": "poc disabled", "targets": badBase, "modes": []string{"http"}, "poc_enabled": false, "poc_dispatch_mode": "direct", "poc_rule_ids": []string{importedLib.ID}},
		{"name": "no http mode", "targets": []string{"192.0.2.1"}, "modes": []string{"port"}, "poc_enabled": true, "poc_dispatch_mode": "direct", "poc_rule_ids": []string{importedLib.ID}},
		{"name": "incompatible catalog rule", "targets": badBase, "modes": []string{"http"}, "poc_enabled": true, "poc_dispatch_mode": "direct", "poc_rule_ids": []string{catalogIncompatID}},
		{"name": "fingerprint rule rejected", "targets": badBase, "modes": []string{"http"}, "poc_enabled": true, "poc_dispatch_mode": "direct", "poc_rule_ids": []string{fpRuleID}},
		{"name": "missing rule rejected", "targets": badBase, "modes": []string{"http"}, "poc_enabled": true, "poc_dispatch_mode": "direct", "poc_rule_ids": []string{"does-not-exist"}},
	}
	tooMany := make([]string, 21)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("rule-%d", i)
	}
	badCases = append(badCases, map[string]any{
		"name": "over 20 rules", "targets": badBase, "modes": []string{"http"}, "poc_enabled": true, "poc_dispatch_mode": "direct", "poc_rule_ids": tooMany,
	})
	for _, tc := range badCases {
		callAdminAPI(t, h, http.MethodPost, "/api/runs", adminCookie, tc, http.StatusBadRequest, nil)
	}

	// 4. Create valid direct scan selecting BOTH the catalog rule and disabled library rule.
	var run Run
	callAdminAPI(t, h, http.MethodPost, "/api/runs", adminCookie, map[string]any{
		"name":              "direct single vuln scan",
		"targets":           badBase,
		"modes":             []string{"http"},
		"poc_enabled":       true,
		"poc_dispatch_mode": "direct",
		"poc_rule_ids":      []string{catalogCompatID, importedLib.ID},
		"web_scan_options":  webevidence.WebScanOptions{Passive: true, FingerprintMode: "balanced"},
	}, http.StatusCreated, &run)
	if run.POCDispatchMode != "direct" || !run.POCEnabled || run.POCRulesCount != 2 {
		t.Fatalf("unexpected created direct run: %+v", run)
	}

	// Ensure globally disabled PoC stayed disabled in rule_library!
	var stillDisabled rulelib.Rule
	callAdminAPI(t, h, http.MethodGet, "/api/library/"+importedLib.ID, adminCookie, nil, http.StatusOK, &stillDisabled)
	if stillDisabled.Enabled {
		t.Fatal("direct scan mutated global enabled state of rule_library PoC")
	}

	var policyResp struct {
		POCDispatchMode string `json:"poc_dispatch_mode"`
		SelectedRules   []struct {
			ID string `json:"id"`
		} `json:"selected_rules"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/runs/"+run.ID+"/poc-policy", adminCookie, nil, http.StatusOK, &policyResp)
	if policyResp.POCDispatchMode != "direct" || len(policyResp.SelectedRules) != 2 {
		t.Fatalf("unexpected poc-policy: %+v", policyResp)
	}

	// 5. Redirect only the pre-created HTTP task to the loopback httptest server and execute real agent + mock nuclei via scope_proxy.
	var parentID string
	var payload []byte
	if err := s.db.QueryRow(ctx, `SELECT id,payload FROM tasks WHERE run_id=$1 AND type='http'`, run.ID).Scan(&parentID, &payload); err != nil {
		t.Fatal(err)
	}
	var localPayload map[string]json.RawMessage
	if err := json.Unmarshal(payload, &localPayload); err != nil {
		t.Fatal(err)
	}
	localPayload["endpoints"], _ = json.Marshal([]taskEndpoint{{URL: fixture.URL, IP: "127.0.0.1", WorkKey: "direct-entry"}})
	payload, _ = json.Marshal(localPayload)
	if _, err := s.db.Exec(ctx, `UPDATE tasks SET payload=$2 WHERE id=$1`, parentID, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `UPDATE worker_pool SET enabled=true`); err != nil {
		t.Fatal(err)
	}

	matchedEvent, _ := json.Marshal(map[string]any{
		"template-id":  "nt-direct-catalog",
		"matched-at":   fixture.URL + "/direct-check",
		"host":         fixture.URL,
		"matcher-name": "direct-body",
		"type":         "http",
		"info":         map[string]any{"name": "Direct Catalog PoC", "severity": "high"},
	})
	binary := filepath.Join(t.TempDir(), "mock-nuclei")
	mockScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  -h) printf '%%s\n' '-matcher-status -include-rr -proxy-internal -no-httpx -auth -disable-clustering'; exit 0 ;;
  -version) printf '%%s\n' 'Nuclei Engine Version: v3.11.1'; exit 0 ;;
esac
proxy=""
target=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-proxy" ]; then proxy="$a"; fi
  if [ "$prev" = "-u" ]; then target="$a"; fi
  prev="$a"
done
if [ -n "$proxy" ] && [ -n "$target" ] && command -v curl >/dev/null 2>&1; then
  curl -fsS -x "$proxy" -H "X-Proxy-Verified: yes" "${target}/direct-check" >/dev/null || true
fi
printf '%%s\n' '%s'
`, strings.ReplaceAll(string(matchedEvent), `'`, `'\''`))
	if err := os.WriteFile(binary, []byte(mockScript), 0755); err != nil {
		t.Fatal(err)
	}

	fixtureURL, _ := url.Parse(fixture.URL)
	fixturePort, _ := strconv.Atoi(fixtureURL.Port())
	ownedAdmission := integrationOwnedHTTPAdmission(t, s, fixtureURL.Hostname(), fixturePort, h)
	central := httptest.NewServer(ownedAdmission)
	defer central.Close()

	a, err := scanagent.New(scanagent.Config{
		ControlURL:          central.URL,
		JoinToken:           "join-policy",
		InstanceID:          "direct-vuln-worker",
		Hostname:            "local",
		SessionID:           "direct-vuln-session",
		PortExecutor:        "connect",
		AllowPrivateTargets: true,
		NucleiBinary:        binary,
		MaxTasks:            1,
		EndpointConcurrency: 1,
		MetadataURL:         "off",
	})
	if err != nil {
		t.Fatal(err)
	}
	workerCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- a.Run(workerCtx) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("agent did not stop")
		}
	}()

	deadline := time.Now().Add(45 * time.Second)
	var status string
	for time.Now().Before(deadline) {
		if err := s.db.QueryRow(ctx, `SELECT status FROM runs WHERE id=$1`, run.ID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status == "completed" || status == "failed" || status == "partial" {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if status != "completed" {
		t.Fatalf("direct vuln run finished with status=%q", status)
	}

	// Verify Worker nuclei_ready / nuclei_version reporting.
	var workersResp struct {
		Items []Worker `json:"items"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/workers", adminCookie, nil, http.StatusOK, &workersResp)
	if len(workersResp.Items) == 0 || !workersResp.Items[0].NucleiReady || workersResp.Items[0].NucleiVersion != "3.11.1" {
		t.Fatalf("unexpected worker nuclei capabilities: %+v", workersResp.Items)
	}

	// Verify trigger_reason == "explicit_direct_rule" on dispatched PoC tasks and matched finding recorded!
	var reasons []string
	rows, err := s.db.Query(ctx, `SELECT payload->>'trigger_reason' FROM tasks WHERE run_id=$1 AND type='poc'`, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var reason string
		if err := rows.Scan(&reason); err != nil {
			t.Fatal(err)
		}
		reasons = append(reasons, reason)
	}
	rows.Close()
	if len(reasons) == 0 || !strings.Contains(reasons[0], "explicit_direct_rule") {
		t.Fatalf("expected explicit_direct_rule trigger reason, got %v", reasons)
	}

	var findings struct {
		Items []struct {
			FindingStatus string `json:"finding_status"`
			TriggerReason string `json:"trigger_reason"`
		} `json:"items"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/runs/"+run.ID+"/findings?status=all", adminCookie, nil, http.StatusOK, &findings)
	if len(findings.Items) == 0 {
		t.Fatal("expected findings from direct scan")
	}
}
