package control

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
	"scanplatform/internal/servicecatalog"
)

func TestSyncJobLifecycleAndDoubleSyncGuard(t *testing.T) {
	s := &Server{
		sourceRunning: map[string]bool{},
	}
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	h := s.Handler()

	// Bad scope or unknown source rejected cleanly.
	callAdminAPI(t, h, http.MethodPost, "/api/library/sources/sync-all", adminCookie, map[string]any{"scope": "invalid"}, http.StatusBadRequest, nil)
	callAdminAPI(t, h, http.MethodPost, "/api/library/sources/sync-all", adminCookie, map[string]any{"source_ids": []string{"unknown-src"}}, http.StatusBadRequest, nil)

	// Missing job returns 404.
	callAdminAPI(t, h, http.MethodGet, "/api/library/sync-jobs/missing-job", adminCookie, nil, http.StatusNotFound, nil)

	// Simulate an active sync_all job and verify double-click returns 202 already_running=true.
	job := s.createSyncJob("sync_all", "http", []string{rulesource.FingersID, rulesource.WappalyzerID})
	s.setSyncSourceStage(rulesource.FingersID, "compiling_ir")

	var dupResp struct {
		Job            *SyncJob `json:"job"`
		AlreadyRunning bool     `json:"already_running"`
	}
	callAdminAPI(t, h, http.MethodPost, "/api/library/sources/sync-all", adminCookie, map[string]any{"scope": "http"}, http.StatusAccepted, &dupResp)
	if !dupResp.AlreadyRunning || dupResp.Job == nil || dupResp.Job.ID != job.ID {
		t.Fatalf("expected active job reuse on duplicate sync-all, got %+v", dupResp)
	}
	if dupResp.Job.Sources[rulesource.FingersID].Stage != "compiling_ir" {
		t.Fatalf("expected stage compiling_ir, got %+v", dupResp.Job.Sources[rulesource.FingersID])
	}

	var statusResp struct {
		ActiveJob *SyncJob `json:"active_job"`
		LatestJob *SyncJob `json:"latest_job"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/sync-status", adminCookie, nil, http.StatusOK, &statusResp)
	if statusResp.ActiveJob == nil || statusResp.ActiveJob.ID != job.ID {
		t.Fatalf("sync-status active_job mismatch: %+v", statusResp)
	}

	// Complete fingers ready, wappalyzer failed -> completed_with_errors.
	s.completeSyncJobSource(job.ID, rulesource.FingersID, ruleSourceStatus{
		ID:       rulesource.FingersID,
		Status:   "ready",
		Revision: strings.Repeat("a", 40),
		Incremental: &sourceIRUpdate{
			SnapshotID: strings.Repeat("b", 64),
			Outcome:    "published",
			Result: rulesource.IRSourceResult{
				Stats:   &ir.IncrementalStats{Added: 12, Modified: 3, Removed: 1, Unchanged: 100, LocalPreserved: 2},
				Sources: map[string]map[string]int{"fingers": {"equivalent": 80, "retained": 20}},
			},
		},
	}, "")
	s.completeSyncJobSource(job.ID, rulesource.WappalyzerID, ruleSourceStatus{
		ID:     rulesource.WappalyzerID,
		Status: "failed",
		Error:  "upstream timeout",
	}, "upstream timeout")

	var jobDetail struct {
		Job *SyncJob `json:"job"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/sync-jobs/"+job.ID, adminCookie, nil, http.StatusOK, &jobDetail)
	if jobDetail.Job == nil || jobDetail.Job.Status != "completed_with_errors" || jobDetail.Job.Succeeded != 1 || jobDetail.Job.Failed != 1 {
		t.Fatalf("unexpected completed job state: %+v", jobDetail.Job)
	}
	diff := jobDetail.Job.Sources[rulesource.FingersID].Diff
	if diff == nil || diff.Added != 12 || diff.Updated != 3 || diff.Removed != 1 || diff.PreservedLocalEdits != 2 || diff.IREquivalent != 80 || diff.IRRetained != 20 {
		t.Fatalf("unexpected diff summary: %+v", diff)
	}
	if s.activeSyncJob() != nil {
		t.Fatal("completed job should clear activeSyncJob")
	}
}

func TestConcurrentSingleAndSyncAllActiveGuard(t *testing.T) {
	s := &Server{
		sourceRunning: map[string]bool{},
	}
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	h := s.Handler()

	// Start sync-all job first, then concurrently start and finish a single job.
	syncAllJob := s.createSyncJob("sync_all", "http", []string{rulesource.FingersID, rulesource.WappalyzerID})
	s.setSyncSourceStage(rulesource.FingersID, "compiling_ir")

	singleJob := s.createSyncJob("single", "custom", []string{rulesource.NucleiID})
	s.setSyncSourceStage(rulesource.NucleiID, "fetching")

	// While single is running, sync-all guard must still reuse syncAllJob (not singleJob).
	var guardResp struct {
		Job            *SyncJob `json:"job"`
		AlreadyRunning bool     `json:"already_running"`
	}
	callAdminAPI(t, h, http.MethodPost, "/api/library/sources/sync-all", adminCookie, map[string]any{"scope": "http"}, http.StatusAccepted, &guardResp)
	if !guardResp.AlreadyRunning || guardResp.Job == nil || guardResp.Job.ID != syncAllJob.ID {
		t.Fatalf("sync-all guard bypassed while single job running: %+v", guardResp)
	}

	// Complete the single job; syncAllJob must remain active in overview/sync-status and guard.
	s.completeSyncJobSource(singleJob.ID, rulesource.NucleiID, ruleSourceStatus{ID: rulesource.NucleiID, Status: "ready"}, "")

	var statusResp struct {
		ActiveJob  *SyncJob   `json:"active_job"`
		ActiveJobs []*SyncJob `json:"active_jobs"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/sync-status", adminCookie, nil, http.StatusOK, &statusResp)
	if statusResp.ActiveJob == nil || statusResp.ActiveJob.ID != syncAllJob.ID || len(statusResp.ActiveJobs) != 1 {
		t.Fatalf("single job completion cleared syncAllJob: %+v", statusResp)
	}

	guardResp = struct {
		Job            *SyncJob `json:"job"`
		AlreadyRunning bool     `json:"already_running"`
	}{}
	callAdminAPI(t, h, http.MethodPost, "/api/library/sources/sync-all", adminCookie, map[string]any{"scope": "http"}, http.StatusAccepted, &guardResp)
	if !guardResp.AlreadyRunning || guardResp.Job == nil || guardResp.Job.ID != syncAllJob.ID {
		t.Fatalf("sync-all guard failed after single job finished: %+v", guardResp)
	}

	// Verify setSyncJobSourceRunning transitions queued -> running when waiting on an existing source.
	s.setSyncJobSourceRunning(syncAllJob.ID, rulesource.WappalyzerID, "compiling_ir")
	got := s.getSyncJob(syncAllJob.ID)
	if got.Sources[rulesource.WappalyzerID].Status != "running" || got.Sources[rulesource.WappalyzerID].Stage != "compiling_ir" {
		t.Fatalf("expected wappalyzer running/compiling_ir, got %+v", got.Sources[rulesource.WappalyzerID])
	}
}

func TestRollbackSourceStartClearsRunningOnCancelledContext(t *testing.T) {
	s := &Server{sourceRunning: map[string]bool{rulesource.WappalyzerID: true}}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	s.rollbackSourceStart(cancelled, rulesource.WappalyzerID, "cancelled")
	if s.sourceRunning[rulesource.WappalyzerID] {
		t.Fatal("rollbackSourceStart did not clear sourceRunning")
	}
}

func TestHTTPExecutionModeAndDiffFilterHelpers(t *testing.T) {
	cases := []struct {
		name string
		item httpCatalogItem
		want string
	}{
		{
			name: "passive-ir native",
			item: httpCatalogItem{ruleSummary: ruleSummary{Engine: "ehole", Enabled: true}, Managed: true},
			want: "passive-ir",
		},
		{
			name: "active collection",
			item: httpCatalogItem{ruleSummary: ruleSummary{Engine: "native", Enabled: true, Collection: &rulelib.HTTPCollection{Path: "/ver", Products: []string{"Demo"}}}},
			want: "active",
		},
		{
			name: "wappalyzer",
			item: httpCatalogItem{ruleSummary: ruleSummary{Engine: "httpx-cff", Enabled: true}},
			want: "wappalyzer",
		},
		{
			name: "catalog-only nuclei",
			item: httpCatalogItem{ruleSummary: ruleSummary{Engine: "nuclei", CatalogOnly: true}},
			want: "catalog-only",
		},
	}
	for _, tc := range cases {
		if got := deriveHTTPExecutionMode(&tc.item); got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}

	if !matchesDiffFilter("conflict", "timeout", "id1", "RuleA", "p", "modified", "upstream timeout", false, true) {
		t.Fatal("conflict filter should match")
	}
	if matchesDiffFilter("changed", "", "id1", "RuleA", "p", "unchanged", "", false, false) {
		t.Fatal("changed filter should exclude clean unchanged rows")
	}
	if !matchesDiffFilter("preserved", "", "id1", "RuleA", "p", "unchanged", "", true, false) {
		t.Fatal("preserved filter should include local overrides")
	}
}

func TestLibraryOverviewAndResetPG(t *testing.T) {
	s, h := newPolicyTestServer(t, "library_overview_pg")
	adminCookie := issueTestSessionCookie(t, s, testAdminUsername)
	ctx := context.Background()

	// Seed a wappalyzer source catalog + library rule, then locally edit it and reset it.
	rule := sourceHTTPRule("wa-demo", "DemoApp", "demo-token")
	cat := sourceCatalog(strings.Repeat("a", 40), rule)
	cat.Files = []rulesource.SourceFile{{Path: "fingerprints_data.json", SHA256: testSHA256([]byte("{}")), Data: []byte("{}")}}
	if err := s.applyRuleSourceCatalog(ctx, rulesource.WappalyzerID, cat); err != nil {
		t.Fatal(err)
	}

	// Seed a fingers bundle too.
	input, data := fingerprintStorageFixture(t, strings.Repeat("b", 40))
	if err := s.applyFingerprintBundle(ctx, input, data); err != nil {
		t.Fatal(err)
	}

	// Modify wa-demo locally and disable via patch.
	var stored rulelib.Rule
	callAdminAPI(t, h, http.MethodGet, "/api/library/wa-demo", adminCookie, nil, http.StatusOK, &stored)
	stored.Description = "locally customized"
	callAdminAPI(t, h, http.MethodPut, "/api/library/wa-demo", adminCookie, struct {
		rulelib.Rule
		ExpectedRevision int `json:"expected_revision"`
	}{Rule: stored, ExpectedRevision: stored.Revision}, http.StatusOK, &stored)
	callAdminAPI(t, h, http.MethodPatch, "/api/library/wa-demo", adminCookie, map[string]any{"enabled": false, "expected_revision": stored.Revision}, http.StatusOK, &stored)

	// Overview reflects accurate port probe catalog (not 22) + funnel + local overrides.
	var overview struct {
		Funnel      libraryFunnelOverview `json:"funnel"`
		PortService portServiceOverview   `json:"port_service"`
		Sources     []sourceOverviewCard  `json:"sources"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/overview", adminCookie, nil, http.StatusOK, &overview)
	if overview.PortService.ActiveProbesCount != len(servicecatalog.ActiveProbes()) || overview.PortService.TotalNativeProbes != len(servicecatalog.AllProbes()) {
		t.Fatalf("unexpected port_service counts: %+v", overview.PortService)
	}
	if overview.Funnel.LocalModified != 1 || overview.Funnel.LocalOverrides != 1 {
		t.Fatalf("expected 1 local override in funnel: %+v", overview.Funnel)
	}
	if overview.Funnel.MergedHTTPCatalog < 2 {
		t.Fatalf("expected merged catalog >= 2: %+v", overview.Funnel)
	}

	// Filter HTTP fingerprints by local_state=modified.
	var listed struct {
		Items []httpCatalogItem `json:"items"`
		Total int64             `json:"total"`
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/http-fingerprints?local_state=modified", adminCookie, nil, http.StatusOK, &listed)
	if listed.Total != 1 || len(listed.Items) != 1 || listed.Items[0].ID != "wa-demo" || !listed.Items[0].LocalModified || !listed.Items[0].HasEnabledOverride {
		t.Fatalf("local_state=modified filter failed: %+v", listed)
	}

	// Reset wa-demo back to upstream catalog definition.
	var reset rulelib.Rule
	callAdminAPI(t, h, http.MethodPost, "/api/library/wa-demo/reset", adminCookie, nil, http.StatusOK, &reset)
	if reset.Description != "" || !reset.Enabled {
		t.Fatalf("reset did not restore upstream rule: %+v", reset)
	}
	callAdminAPI(t, h, http.MethodGet, "/api/library/http-fingerprints?local_state=modified", adminCookie, nil, http.StatusOK, &listed)
	if listed.Total != 0 {
		t.Fatalf("expected 0 local_modified after reset, got %+v", listed)
	}

	// Verify snapshot detail endpoint works cleanly on stored IR snapshots if present, or returns 404 when missing.
	req := httptest.NewRequest(http.MethodGet, "/api/library/sources/wappalyzer/incremental/"+strings.Repeat("0", 64)+"/detail", nil)
	req.AddCookie(adminCookie)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown snapshot detail, got %d %s", rec.Code, rec.Body.String())
	}

	// P1-3: rollbackSourceStart with an already-cancelled request context must still restore status='failed' in PG.
	if _, err := s.db.Exec(ctx, `UPDATE rule_sources SET status='updating',update_token='tok-1' WHERE id=$1`, rulesource.WappalyzerID); err != nil {
		t.Fatal(err)
	}
	s.sourceMu.Lock()
	s.sourceRunning[rulesource.WappalyzerID] = true
	s.sourceMu.Unlock()
	cancelledCtx, cancelReq := context.WithCancel(ctx)
	cancelReq()
	s.rollbackSourceStart(cancelledCtx, rulesource.WappalyzerID, "client disconnected")
	st, err := s.loadRuleSource(ctx, rulesource.WappalyzerID)
	if err != nil || st.Status != "failed" || st.Error != "client disconnected" {
		t.Fatalf("rollbackSourceStart left PG stuck in updating: %+v err=%v", st, err)
	}
	_ = bytes.NewBuffer(nil)
	_ = json.Marshal
	_ = fb.Digest(nil)
}
