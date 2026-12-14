package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"scanplatform/internal/productcatalog"
	"scanplatform/internal/rulelib"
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

	// Seed compatible and incompatible catalog entries directly into source catalog.
	compatibleRule := rulelib.Rule{
		ID:      "src-nuclei-benign-minio",
		Kind:    "poc",
		Name:    "Benign MinIO Fixture Check",
		Engine:  "nuclei",
		Purpose: "check",
		Severity: "high",
		AppliesTo: []string{"MinIO"},
		Enabled: false,
		Template: `id: benign-minio-fixture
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
`,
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
	if _, err := tx.Exec(ctx, `INSERT INTO rule_sources (id, name, enabled, revision, status) VALUES ('nuclei-templates', 'Nuclei Templates', true, 'rev-1', 'ready') ON CONFLICT (id) DO UPDATE SET revision = 'rev-1'`); err != nil {
		t.Fatal(err)
	}
	if err := persistSourceCatalog(ctx, tx, "nuclei-templates", "rev-1", "test", "", "", []rulelib.Rule{compatibleRule, unsupportedRule}, map[string]string{}, &ruleSourceStats{}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	// Verify filtered catalog returns only compatible PoC when requested.
	req := httptest.NewRequest(http.MethodGet, "/api/library/sources/nuclei-templates/catalog?compatible=true&exclude_kind=http", nil)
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
	runDefaultBody := `{"name":"default-no-poc","targets":"127.0.0.1"}`
	req = httptest.NewRequest(http.MethodPost, "/api/runs", bytes.NewReader([]byte(runDefaultBody)))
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
	runEnabledBody := `{"name":"poc-enabled-run","targets":"127.0.0.1","poc_enabled":true}`
	req = httptest.NewRequest(http.MethodPost, "/api/runs", bytes.NewReader([]byte(runEnabledBody)))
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
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("batch-enable failed: %d %s", rec.Code, rec.Body.String())
	}
}
