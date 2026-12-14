package control

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
)

const fingerprintNucleiFixture = `id: acme-detect
info:
  name: Acme detector
  author: fixture
  tags: tech
  severity: info
  metadata:
    product: acme
http:
  - method: GET
    path: ["{{BaseURL}}/login"]
    matchers:
      - type: word
        words: ["Acme Portal"]
`

func TestNucleiIdentificationSnapshotRetainsOriginalAndSource(t *testing.T) {
	source := fingerprintNucleiFixture
	rule, err := rulelib.ParseNucleiFingerprint(source)
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	rule.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: "9aa34110d3bf2700e6078380540c1712b05c2b24", Path: "http/technologies/acme.yaml", SHA256: rule.Nuclei.ContentSHA256}
	raw, err := json.Marshal(executionRules([]rulelib.Rule{rule}))
	if err != nil {
		t.Fatal(err)
	}
	var decoded []rulelib.Rule
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 1 || decoded[0].Template != source || decoded[0].Source != rule.Source || decoded[0].Upstream.Path != rule.Upstream.Path {
		t.Fatalf("snapshot lost source: %s", raw)
	}
	if err = rulelib.Validate(decoded[0]); err != nil {
		t.Fatal(err)
	}
}

func TestFingerprintNucleiCatalogImportKeepsSource(t *testing.T) {
	server, handler := newPolicyTestServer(t, "fingerprint_catalog_import")
	adminCookie := issueTestSessionCookie(t, server, testAdminUsername)
	ctx := context.Background()
	catalog, err := rulesource.ConvertNuclei(map[string][]byte{"LICENSE.md": []byte("MIT License"), "http/technologies/acme.yaml": []byte(fingerprintNucleiFixture)})
	if err != nil || len(catalog.Rules) != 1 {
		t.Fatalf("%+v %v", catalog, err)
	}
	catalog.Revision = "9aa34110d3bf2700e6078380540c1712b05c2b24"
	catalog.Rules[0].Upstream.Revision = catalog.Revision
	if err = server.applyRuleSourceCatalog(ctx, rulesource.NucleiID, catalog); err != nil {
		t.Fatal(err)
	}
	var original rulelib.Rule
	callAdminAPI(t, handler, http.MethodGet, "/api/library/sources/nuclei-templates/catalog/"+catalog.Rules[0].ID, adminCookie, nil, http.StatusOK, &original)
	if original.Template != fingerprintNucleiFixture || original.Upstream == nil || original.Upstream.Revision != catalog.Revision || original.Nuclei.ExecutionProfile != rulelib.NucleiExecutionProfileFingerprint {
		t.Fatalf("lost catalog provenance: %+v", original)
	}
	raw, _ := json.Marshal(original)
	callAdminAPI(t, handler, http.MethodPost, "/api/library/import", adminCookie, map[string]any{"format": "json", "content": string(raw)}, http.StatusCreated, nil)
	var stored rulelib.Rule
	callAdminAPI(t, handler, http.MethodGet, "/api/library/"+original.ID, adminCookie, nil, http.StatusOK, &stored)
	if stored.Enabled || stored.Template != original.Template || stored.Source != original.Source || *stored.Upstream != *original.Upstream {
		t.Fatalf("import lost source or enabled without selection: %+v", stored)
	}
	callAdminAPI(t, handler, http.MethodPatch, "/api/library/"+original.ID, adminCookie, map[string]any{"enabled": true, "expected_revision": stored.Revision}, http.StatusOK, nil)
	tx, err := server.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	snapshot, err := loadRuleSnapshot(ctx, tx, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range snapshot.HTTP {
		if r.ID == original.ID {
			found = true
			if r.Template != original.Template || *r.Upstream != *original.Upstream {
				t.Fatal("HTTP snapshot lost original")
			}
		}
	}
	if !found {
		t.Fatal("enabled fingerprint absent from HTTP snapshot")
	}
	for _, r := range snapshot.POC {
		if r.ID == original.ID {
			t.Fatal("identification template routed to PoC")
		}
	}
}
