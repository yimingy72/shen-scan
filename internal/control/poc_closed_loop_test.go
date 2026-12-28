package control

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"scanplatform/internal/productcatalog"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
)

func TestNormalizeNucleiDefinitionPreservesAdminProductsAndCVEs(t *testing.T) {
	const yamlTpl = `id: CVE-2026-0001
info:
  name: Benign Fixture Vulnerability Check
  author: shen-test
  severity: high
  classification:
    cve-id: CVE-2026-0001
  metadata:
    product: acme
http:
  - method: GET
    path:
      - "{{BaseURL}}/health"
    matchers:
      - type: word
        part: header
        words:
          - "X-Shen-Test-Fixture: benign-ok"
`
	rule, err := rulelib.ParseNucleiOriginal(yamlTpl)
	if err != nil {
		t.Fatalf("ParseNucleiOriginal failed: %v", err)
	}
	rule.AppliesTo = []string{"MinIO", "Acme-App"}
	if err := normalizeNucleiDefinition(&rule); err != nil {
		t.Fatalf("normalizeNucleiDefinition failed: %v", err)
	}
	if rule.Kind != "poc" {
		t.Fatalf("kind=%q, want poc", rule.Kind)
	}
	if len(rule.AppliesTo) != 2 || rule.AppliesTo[0] != "MinIO" || rule.AppliesTo[1] != "Acme-App" {
		t.Fatalf("admin AppliesTo overwritten: %#v", rule.AppliesTo)
	}

	summary := summarizeRule(rule, "custom")
	if !summary.HTTPBasicCompatible || summary.CompatibilityReason != "compatible" {
		t.Fatalf("unexpected compatibility summary: compatible=%v reason=%q", summary.HTTPBasicCompatible, summary.CompatibilityReason)
	}
	if len(summary.CVEs) != 1 || summary.CVEs[0] != "CVE-2026-0001" {
		t.Fatalf("expected CVE-2026-0001 extracted, got %#v", summary.CVEs)
	}
}

func TestMultiChannelProductIndexMatchingAndNormalization(t *testing.T) {
	if productcatalog.ID("minio") != productcatalog.ID("MinIO") {
		t.Fatalf("MinIO alias mismatch: %q vs %q", productcatalog.ID("minio"), productcatalog.ID("MinIO"))
	}
	if productcatalog.ID("nacos") != productcatalog.ID("Alibaba Nacos") {
		t.Fatalf("Nacos alias mismatch: %q vs %q", productcatalog.ID("nacos"), productcatalog.ID("Alibaba Nacos"))
	}
	if productcatalog.ID("nginx") != productcatalog.ID("Nginx") {
		t.Fatalf("Nginx alias mismatch: %q vs %q", productcatalog.ID("nginx"), productcatalog.ID("Nginx"))
	}

	deduped := appendUniqueProductName(nil, "MinIO")
	deduped = appendUniqueProductName(deduped, "  minio ")
	deduped = appendUniqueProductName(deduped, "Nacos")
	if len(deduped) != 2 || deduped[0] != "MinIO" || deduped[1] != "Nacos" {
		t.Fatalf("unexpected deduplicated products: %#v", deduped)
	}

	minioPoC, err := rulelib.ParseNucleiOriginalWithProducts(`id: benign-minio-check
info:
  name: Benign MinIO Check
  author: shen-test
  severity: medium
http:
  - method: GET
    path: ["{{BaseURL}}/health"]
    matchers:
      - type: status
        status: [200]
`, []string{"MinIO"})
	if err != nil {
		t.Fatal(err)
	}
	minioPoC.Enabled = true

	nacosPoC, err := rulelib.ParseNucleiOriginalWithProducts(`id: benign-nacos-check
info:
  name: Benign Nacos Check
  author: shen-test
  severity: high
http:
  - method: GET
    path: ["{{BaseURL}}/health"]
    matchers:
      - type: status
        status: [200]
`, []string{"Alibaba Nacos"})
	if err != nil {
		t.Fatal(err)
	}
	nacosPoC.Enabled = true

	index := compileNucleiProductIndex([]rulelib.Rule{minioPoC, nacosPoC})
	if got := index.candidates([]string{"minio"}); len(got) != 1 || got[0].ID != minioPoC.ID {
		t.Fatalf("minio candidates=%+v, want [%s]", got, minioPoC.ID)
	}
	if got := index.candidates([]string{"nacos"}); len(got) != 1 || got[0].ID != nacosPoC.ID {
		t.Fatalf("nacos candidates=%+v, want [%s]", got, nacosPoC.ID)
	}
	if got := index.candidates([]string{"nginx"}); len(got) != 0 {
		t.Fatalf("nginx unmatched product dispatched %d PoCs, want 0", len(got))
	}
}

func TestNucleiPoCClosedLoopPromoteBatchAndDefaults(t *testing.T) {
	server, handler := newPolicyTestServer(t, "poc_closed_loop")
	adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
	const fixtureRev = "1111111111111111111111111111111111111111"

	// Seed compatible and incompatible catalog entries directly into source catalog.
	compatibleTemplate := `id: benign-minio-fixture
info:
  name: Benign MinIO Fixture Check
  author: shen-test
  severity: high
  metadata:
    product: minio
http:
  - method: GET
    path:
      - "{{BaseURL}}/health"
    matchers:
      - type: word
        part: header
        words:
          - "X-Shen-Test-Fixture: benign-ok"
`
	compatibleSum := sha256.Sum256([]byte(compatibleTemplate))
	compatibleSHA := hex.EncodeToString(compatibleSum[:])
	compatibleRule := rulelib.Rule{
		ID:        "src-nuclei-benign-minio",
		Kind:      "poc",
		Name:      "Benign MinIO Fixture Check",
		Engine:    "nuclei",
		Purpose:   "check",
		Severity:  "high",
		AppliesTo: []string{"MinIO"},
		Enabled:   false,
		Template:  compatibleTemplate,
		Upstream: &rulelib.Upstream{
			SourceID: rulesource.NucleiID,
			Revision: fixtureRev,
			Path:     "http/cves/2026/benign-minio-fixture.yaml",
			SHA256:   compatibleSHA,
		},
		Nuclei: &rulelib.NucleiMetadata{
			TemplateID:          "benign-minio-fixture",
			CatalogOnly:         true,
			CompatibleProfile:   rulelib.NucleiExecutionProfileHTTPBasic,
			CompatibilityReason: "compatible",
			PurposeClass:        "vulnerability",
			RuntimeReason:       "catalog_only",
		},
	}
	unsupportedRule := rulelib.Rule{
		ID:       "src-nuclei-benign-dns",
		Kind:     "poc",
		Name:     "Benign DNS Catalog Entry",
		Engine:   "nuclei",
		Purpose:  "check",
		Severity: "low",
		Enabled:  false,
		Nuclei: &rulelib.NucleiMetadata{
			TemplateID:          "benign-dns-entry",
			CatalogOnly:         true,
			CompatibilityReason: "dns protocol not supported",
			PurposeClass:        "unknown",
			RuntimeReason:       "catalog_only",
		},
	}

	ctx := t.Context()
	tx, err := server.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO rule_sources (id, name, repository, revision, converter_version, status)
		VALUES ('nuclei-templates', 'Nuclei Templates', 'https://github.com/projectdiscovery/nuclei-templates', $1, $2, 'ready')
		ON CONFLICT (id) DO UPDATE SET revision = EXCLUDED.revision, converter_version = EXCLUDED.converter_version, status = EXCLUDED.status`,
		fixtureRev, rulesource.ConverterVersion); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO rule_source_files (source_id, revision, path, sha256, data, is_template)
		VALUES ('nuclei-templates', $1, $2, $3, $4, true)
		ON CONFLICT (source_id, revision, path) DO UPDATE SET data = EXCLUDED.data, sha256 = EXCLUDED.sha256`,
		fixtureRev, compatibleRule.Upstream.Path, compatibleSHA, []byte(compatibleTemplate)); err != nil {
		t.Fatal(err)
	}
	if err := persistSourceCatalog(ctx, tx, "nuclei-templates", fixtureRev, rulesource.ConverterVersion, "", "", []rulelib.Rule{compatibleRule, unsupportedRule}, map[string]string{}, &ruleSourceStats{}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// Verify filtered catalog returns only compatible PoC when requested.
	req := httptest.NewRequest(http.MethodGet, "/api/library/sources/nuclei-templates/catalog?compatible=true&exclude_kind=http", nil)
	req.AddCookie(adminCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("catalog filter failed: %d %s", rec.Code, rec.Body.String())
	}
	var catResp struct {
		Items []struct {
			ID                  string `json:"id"`
			HTTPBasicCompatible bool   `json:"http_basic_compatible"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &catResp); err != nil {
		t.Fatal(err)
	}
	if len(catResp.Items) != 1 || catResp.Items[0].ID != compatibleRule.ID || !catResp.Items[0].HTTPBasicCompatible {
		t.Fatalf("unexpected compatible catalog response: %+v", catResp.Items)
	}

	// Explicitly promote and enable compatible PoC.
	promoteBody, _ := json.Marshal(map[string]any{
		"items": []map[string]any{
			{
				"rule_id":    compatibleRule.ID,
				"applies_to": []string{"MinIO", "minio"},
				"enabled":    true,
			},
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/api/library/sources/nuclei-templates/catalog/promote", bytes.NewReader(promoteBody))
	req.AddCookie(adminCookie)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("promote failed: %d %s", rec.Code, rec.Body.String())
	}
	var promoted struct {
		Count int `json:"count"`
		Items []struct {
			ID       string `json:"id"`
			Revision int    `json:"revision"`
			Enabled  bool   `json:"enabled"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &promoted); err != nil {
		t.Fatal(err)
	}
	if promoted.Count != 1 || len(promoted.Items) != 1 || !promoted.Items[0].Enabled {
		t.Fatalf("unexpected promoted response: %+v", promoted)
	}

	// Default new run must keep poc_enabled=false and poc_rules_count=0.
	runDefaultBody := `{"name":"default-no-poc","targets":["poc-closed-loop.example.test"],"modes":["http"]}`
	req = httptest.NewRequest(http.MethodPost, "/api/runs", bytes.NewReader([]byte(runDefaultBody)))
	req.AddCookie(adminCookie)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create default run failed: %d %s", rec.Code, rec.Body.String())
	}
	var defaultRun Run
	if err := json.Unmarshal(rec.Body.Bytes(), &defaultRun); err != nil {
		t.Fatal(err)
	}
	if defaultRun.POCEnabled || defaultRun.POCRulesCount != 0 {
		t.Fatalf("default run violated poc_enabled=false invariant: %+v", defaultRun)
	}

	// Explicit poc_enabled=true freezes the promoted PoC and exposes poc_rules_count >= 1.
	runEnabledBody := `{"name":"poc-enabled-run","targets":["poc-closed-loop.example.test"],"modes":["http"],"poc_enabled":true}`
	req = httptest.NewRequest(http.MethodPost, "/api/runs", bytes.NewReader([]byte(runEnabledBody)))
	req.AddCookie(adminCookie)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create poc-enabled run failed: %d %s", rec.Code, rec.Body.String())
	}
	var enabledRun Run
	if err := json.Unmarshal(rec.Body.Bytes(), &enabledRun); err != nil {
		t.Fatal(err)
	}
	if !enabledRun.POCEnabled || enabledRun.POCRulesCount < 1 {
		t.Fatalf("enabled run missing frozen poc_rules_count: %+v", enabledRun)
	}

	// Batch disable then re-enable promoted PoC via POST /api/library/batch-enable.
	batchDisable, _ := json.Marshal(map[string]any{
		"items":   []map[string]any{{"id": promoted.Items[0].ID, "expected_revision": promoted.Items[0].Revision}},
		"enabled": false,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/library/batch-enable", bytes.NewReader(batchDisable))
	req.AddCookie(adminCookie)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch-enable failed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestConverterVersionAndDeterministicDedupSQL(t *testing.T) {
	if rulesource.ConverterVersion != "9" {
		t.Fatalf("ConverterVersion=%q, want 9 after Nuclei SSL/DNS catalog metadata changes", rulesource.ConverterVersion)
	}
	if strings.Contains(runAssetStatsLateral, "row_number() OVER()") {
		t.Fatalf("runAssetStatsLateral must not use unordered row_number() OVER()")
	}
	if !strings.Contains(runAssetStatsLateral, "observed_at DESC, id DESC") {
		t.Fatalf("runAssetStatsLateral missing deterministic observed_at DESC, id DESC tie-breaker")
	}
	if !strings.Contains(findingResultBase, "observed_at DESC,id DESC") {
		t.Fatalf("findingResultBase missing deterministic observed_at DESC,id DESC tie-breaker")
	}
}

func TestOverviewUpstreamCompatibleCountNotClearedByWappalyzer(t *testing.T) {
	server, handler := newPolicyTestServer(t, "overview_compat_multi_source")
	adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
	ctx := t.Context()
	tx, err := server.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range []struct {
		id, name, repo, rev string
	}{
		{rulesource.FingersID, "Fingers collection", "https://github.com/chainreactors/fingers", "rev-f"},
		{rulesource.NucleiID, "Nuclei templates", "https://github.com/projectdiscovery/nuclei-templates", "rev-n"},
		{rulesource.WappalyzerID, "Wappalyzer fingerprints", "https://github.com/projectdiscovery/wappalyzergo", "rev-w"},
	} {
		if _, err := tx.Exec(ctx, `INSERT INTO rule_sources (id, name, repository, revision, converter_version, status)
			VALUES ($1, $2, $3, $4, $5, 'ready')
			ON CONFLICT (id) DO UPDATE SET revision = EXCLUDED.revision, converter_version = EXCLUDED.converter_version, status = EXCLUDED.status`,
			src.id, src.name, src.repo, src.rev, rulesource.ConverterVersion); err != nil {
			t.Fatal(err)
		}
	}
	compatPoC := rulelib.Rule{
		ID:       "src-nuclei-compat-1",
		Kind:     "poc",
		Name:     "Benign Compatible PoC",
		Engine:   "nuclei",
		Purpose:  "check",
		Severity: "medium",
		Nuclei: &rulelib.NucleiMetadata{
			TemplateID:          "benign-compat-1",
			CatalogOnly:         true,
			CompatibleProfile:   rulelib.NucleiExecutionProfileHTTPBasic,
			CompatibilityReason: "compatible",
		},
	}
	if err := persistSourceCatalog(ctx, tx, rulesource.NucleiID, "rev-n", rulesource.ConverterVersion, "", "", []rulelib.Rule{compatPoC}, map[string]string{}, &ruleSourceStats{}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/library/overview", nil)
	req.AddCookie(adminCookie)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("overview failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		POCTemplates struct {
			UpstreamCompatibleCount int64 `json:"upstream_compatible_count"`
		} `json:"poc_templates"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.POCTemplates.UpstreamCompatibleCount != 1 {
		t.Fatalf("upstream_compatible_count=%d, want 1 (must not be cleared by wappalyzer)", resp.POCTemplates.UpstreamCompatibleCount)
	}
}
