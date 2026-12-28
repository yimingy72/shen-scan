package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
)

const testSafeSSLYAML = `id: ssl-weak-cipher-test
info:
  name: SSL Weak TLS Version Check
  author: test
  severity: medium
  tags: ssl,tls,misconfig,nginx
ssl:
  - address: "{{Hostname}}"
    min_version: tls10
    tls_version_enum: true
    matchers:
      - type: word
        part: tls_version
        words:
          - "tls10"
`

const testSafeDNSYAML = `id: dmarc-missing-test
info:
  name: Missing DMARC TXT Record
  author: test
  severity: info
  tags: dns,dmarc,misconfig
dns:
  - name: "_dmarc.{{FQDN}}"
    type: TXT
    class: inet
    recursion: true
    retries: 2
    matchers:
      - type: word
        words:
          - "v=DMARC1"
        negative: true
`

const testUnsafeSSLYAML = `id: ssl-unsafe-host
info:
  name: Unsafe SSL Literal Port
  author: test
  severity: high
  tags: ssl
ssl:
  - address: "{{Host}}:443"
    matchers:
      - type: word
        words:
          - "TLS"
`

const testUnsafeDNSYAML = `id: dns-unsafe-axfr
info:
  name: Unsafe DNS AXFR
  author: test
  severity: high
  tags: dns
dns:
  - name: "{{FQDN}}"
    type: AXFR
    resolvers:
      - 198.51.100.53
    matchers:
      - type: word
        words:
          - "SOA"
`

func mustParseControlOriginalRule(t *testing.T, id string, rawYAML string, products []string) rulelib.Rule {
	t.Helper()
	rule, err := rulelib.ParseNucleiOriginalWithProducts(rawYAML, products)
	if err != nil {
		t.Fatalf("ParseNucleiOriginalWithProducts(%s): %v", id, err)
	}
	rule.ID = id
	rule.Enabled = true
	rule.Nuclei.CatalogOnly = false
	pocpolicy.Annotate(&rule)
	return rule
}

func TestValidateNucleiYAMLHandlerPositiveAndNegative(t *testing.T) {
	srv := &Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/library/nuclei/validate", srv.validateNucleiYAML)

	t.Run("accepts safe ssl-basic-v1 template and infers applies_to", func(t *testing.T) {
		body, _ := json.Marshal(map[string]any{"template": testSafeSSLYAML})
		req := httptest.NewRequest(http.MethodPost, "/api/library/nuclei/validate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp nucleiValidateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if !resp.Valid {
			t.Fatalf("expected valid=true, got errors=%v reason=%q", resp.Errors, resp.CompatibilityReason)
		}
		if resp.ExecutionProfile != rulelib.NucleiExecutionProfileSSLBasicV1 || resp.CompatibleProfile != rulelib.NucleiExecutionProfileSSLBasicV1 {
			t.Fatalf("unexpected profile response: %+v", resp)
		}
		if resp.TemplateID != "ssl-weak-cipher-test" || len(resp.SuggestedAppliesTo) == 0 {
			t.Fatalf("expected template_id and suggested_applies_to, got %+v", resp)
		}
	})

	t.Run("accepts safe dns-basic-v1 template", func(t *testing.T) {
		body, _ := json.Marshal(map[string]any{"template": testSafeDNSYAML})
		req := httptest.NewRequest(http.MethodPost, "/api/library/nuclei/validate", bytes.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		var resp nucleiValidateResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if !resp.Valid || resp.ExecutionProfile != rulelib.NucleiExecutionProfileDNSBasicV1 {
			t.Fatalf("unexpected dns validate response: %+v", resp)
		}
	})

	t.Run("rejects unsafe ssl literal port and dns axfr/resolvers", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			yaml string
		}{
			{name: "ssl hardcoded port", yaml: testUnsafeSSLYAML},
			{name: "dns axfr + resolvers", yaml: testUnsafeDNSYAML},
		} {
			body, _ := json.Marshal(map[string]any{"template": tc.yaml, "applies_to": []string{"dns"}})
			req := httptest.NewRequest(http.MethodPost, "/api/library/nuclei/validate", bytes.NewReader(body))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s status=%d body=%s", tc.name, rec.Code, rec.Body.String())
			}
			var resp nucleiValidateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Valid || len(resp.Errors) == 0 {
				t.Fatalf("%s expected valid=false with errors, got %+v", tc.name, resp)
			}
		}
	})
}

func TestNormalizeNucleiDefinitionRejectsUnsafeCustomPoC(t *testing.T) {
	rule := rulelib.Rule{
		ID:        "custom-unsafe-poc",
		Kind:      "poc",
		Name:      "Unsafe PoC",
		Enabled:   true,
		Engine:    "nuclei",
		Template:  testUnsafeDNSYAML,
		AppliesTo: []string{"dns"},
	}
	if err := normalizeNucleiDefinition(&rule); err == nil {
		t.Fatalf("expected normalizeNucleiDefinition to reject unsafe custom PoC")
	}

	safeRule := rulelib.Rule{
		ID:        "custom-safe-dns",
		Revision:  1,
		Kind:      "poc",
		Name:      "Safe DNS PoC",
		Enabled:   true,
		Engine:    "nuclei",
		Template:  testSafeDNSYAML,
		AppliesTo: []string{"dns"},
	}
	if err := normalizeNucleiDefinition(&safeRule); err != nil {
		t.Fatalf("expected safe custom DNS PoC to normalize, got err=%v", err)
	}
	if safeRule.Nuclei == nil || safeRule.Nuclei.ExecutionProfile != rulelib.NucleiExecutionProfileDNSBasicV1 {
		t.Fatalf("unexpected nuclei metadata: %+v", safeRule.Nuclei)
	}
}

func TestOriginalNucleiClaimCapabilityGateIncludesAllFourProfiles(t *testing.T) {
	for _, profile := range []string{
		rulelib.NucleiExecutionProfileHTTPBasic,
		rulelib.NucleiExecutionProfileTCPBasicV1,
		rulelib.NucleiExecutionProfileSSLBasicV1,
		rulelib.NucleiExecutionProfileDNSBasicV1,
	} {
		if !strings.Contains(originalNucleiExecutionProfileSQL, "'"+profile+"'") {
			t.Fatalf("expected originalNucleiExecutionProfileSQL %q to include %q", originalNucleiExecutionProfileSQL, profile)
		}
	}
}

func TestSelectAndDispatchSSLDNSAndMixedDirectRuns(t *testing.T) {
	sslRule := mustParseControlOriginalRule(t, "ssl-1", testSafeSSLYAML, []string{"Nginx"})
	dnsRule := mustParseControlOriginalRule(t, "dns-1", testSafeDNSYAML, []string{"dns"})
	httpRule := mustParseControlOriginalRule(t, "http-1", `id: http-basic-test
info:
  name: HTTP Basic Test
  author: test
  severity: low
  tags: nginx
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: status
        status:
          - 200
`, []string{"Nginx"})

	t.Run("endpoint selection excludes SSL and DNS from HTTP endpoint PoCs", func(t *testing.T) {
		rules := []rulelib.Rule{httpRule, sslRule, dnsRule}
		index := compileNucleiProductIndex(rules)
		selected := selectPOCRulesForEndpoint(rules, index, map[string]bool{}, false, false, []string{"Nginx"}, nil, nil, false)
		for _, item := range selected {
			if item.Rule.ID == sslRule.ID || item.Rule.ID == dnsRule.ID {
				t.Fatalf("HTTP endpoint selection must not pick SSL/DNS rule %s", item.Rule.ID)
			}
		}
	})

	t.Run("SSL and DNS selection filters by protocol", func(t *testing.T) {
		sslSelected := selectSSLPOCRules([]rulelib.Rule{httpRule, sslRule, dnsRule}, nil, false, []string{"Nginx"})
		if len(sslSelected) != 1 || sslSelected[0].Rule.ID != sslRule.ID {
			t.Fatalf("unexpected ssl selection: %+v", sslSelected)
		}
		dnsSelected := selectDNSPOCRules([]rulelib.Rule{httpRule, sslRule, dnsRule}, map[string]bool{dnsRule.ID: true}, true, nil)
		if len(dnsSelected) != 1 || dnsSelected[0].Rule.ID != dnsRule.ID {
			t.Fatalf("unexpected dns selection: %+v", dnsSelected)
		}
	})

	t.Run("direct run supports arbitrary 4-protocol combos and rejects bare IP for DNS", func(t *testing.T) {
		allRules := []rulelib.Rule{httpRule, sslRule, dnsRule}
		seeds := []taskSeed{
			{typeName: "http", payload: map[string]any{"endpoints": []map[string]any{{"url": "https://portal.example.com", "host": "portal.example.com", "port": 443}}}},
		}
		if err := validateRunPOCModeCompatibility([]string{"http"}, true, "direct", allRules, seeds); err != nil {
			t.Fatalf("expected https domain seed to pass mixed direct validation: %v", err)
		}
		expanded, err := expandDirectTargetSeeds([]taskSeed{
			{typeName: "dns_direct_target", payload: map[string]any{"host": "portal.example.com"}},
		}, []rulelib.Rule{dnsRule}, "direct")
		if err != nil || len(expanded) != 1 {
			t.Fatalf("expected DNS-only direct target seed to succeed, expanded=%+v err=%v", expanded, err)
		}
		// Reject bare IP when DNS rule is active
		bareIPSeeds := []taskSeed{
			{typeName: "port", payload: map[string]any{"target": "198.51.100.10"}},
		}
		if err := validateRunPOCModeCompatibility([]string{"http", "port"}, true, "direct", []rulelib.Rule{dnsRule}, bareIPSeeds); err == nil {
			t.Fatalf("expected direct DNS run on bare IP to be rejected")
		}
		for _, blocked := range []string{"probe.invalid", "service.onion", "svc.internal", "db.local", "localhost"} {
			if _, ok := isValidPublicDNSDomain(blocked); ok {
				t.Fatalf("expected reserved domain %q to be rejected by isValidPublicDNSDomain", blocked)
			}
		}
	})
}

func TestValidatePOCObservationSSLDNS(t *testing.T) {
	sslRule := mustParseControlOriginalRule(t, "ssl-1", testSafeSSLYAML, []string{"ssl/tls"})
	dnsRule := mustParseControlOriginalRule(t, "dns-1", testSafeDNSYAML, []string{"dns"})

	sslPayloadBytes, _ := json.Marshal(map[string]any{
		"endpoint": taskEndpoint{Host: "portal.example.com", IP: "198.51.100.20", Port: 443, URL: "https://portal.example.com"},
		"rules":    []rulelib.Rule{sslRule},
	})
	dnsPayloadBytes, _ := json.Marshal(map[string]any{
		"endpoint": taskEndpoint{Host: "portal.example.com", URL: "dns://portal.example.com"},
		"rules":    []rulelib.Rule{dnsRule},
	})

	validSSL := Observation{
		Kind:             "poc",
		RuleID:           sslRule.ID,
		RuleName:         sslRule.Name,
		RuleRevision:     sslRule.Revision,
		Severity:         sslRule.Severity,
		Engine:           "nuclei",
		EngineVersion:    "3.11.1",
		TemplateID:       sslRule.Nuclei.TemplateID,
		ExecutionProfile: rulelib.NucleiExecutionProfileSSLBasicV1,
		EvidenceProfile:  "nuclei-3.11.1-ssl-response-v1",
		ContentSHA256:    sslRule.Nuclei.ContentSHA256,
		Protocol:         "ssl",
		Host:             "portal.example.com",
		Port:             443,
		URL:              "ssl://portal.example.com:443",
		MatchedAt:        "portal.example.com:443",
		FindingStatus:    "matched",
		ResponseRaw:      "TLSv1.0 handshake observed",
		CanProveNoMatch:  true,
	}
	if err := validatePOCObservation(sslPayloadBytes, &validSSL); err != nil {
		t.Fatalf("expected valid SSL observation, got %v", err)
	}

	leakedSSL := validSSL
	leakedSSL.MatchedAt = "127.0.0.1:41234"
	if err := validatePOCObservation(sslPayloadBytes, &leakedSSL); err == nil {
		t.Fatalf("expected SSL observation leaking 127.0.0.1 proxy port to be rejected")
	}

	validDNS := Observation{
		Kind:             "poc",
		RuleID:           dnsRule.ID,
		RuleName:         dnsRule.Name,
		RuleRevision:     dnsRule.Revision,
		Severity:         dnsRule.Severity,
		Engine:           "nuclei",
		EngineVersion:    "3.11.1",
		TemplateID:       dnsRule.Nuclei.TemplateID,
		ExecutionProfile: rulelib.NucleiExecutionProfileDNSBasicV1,
		EvidenceProfile:  "nuclei-3.11.1-dns-response-v1",
		ContentSHA256:    dnsRule.Nuclei.ContentSHA256,
		Protocol:         "dns",
		Host:             "portal.example.com",
		URL:              "dns://portal.example.com",
		MatchedAt:        "_dmarc.portal.example.com",
		FindingStatus:    "matched",
		ResponseRaw:      ";; QUESTION SECTION: _dmarc.portal.example.com. IN TXT",
		CanProveNoMatch:  true,
	}
	if err := validatePOCObservation(dnsPayloadBytes, &validDNS); err != nil {
		t.Fatalf("expected valid DNS observation, got %v", err)
	}

	outOfScopeDNS := validDNS
	outOfScopeDNS.MatchedAt = "evil.otherdomain.example"
	if err := validatePOCObservation(dnsPayloadBytes, &outOfScopeDNS); err == nil {
		t.Fatalf("expected out-of-scope DNS observation to be rejected")
	}
}

func TestExportCSVFormulaAndMarkdownReportSecurityAndOrder(t *testing.T) {
	// Strict CSV formula escaping including \t and \r
	for _, tc := range []string{"=CMD()", "+SUM(1,2)", "-1+1", "@SUM(A1)", "\t=1", "\r+2", " \ufeff=HYPERLINK()"} {
		escaped := safeExportCSVCell(tc)
		if !strings.HasPrefix(escaped, "'") {
			t.Fatalf("safeExportCSVCell(%q)=%q, expected leading apostrophe", tc, escaped)
		}
	}

	now := time.Date(2026, 12, 28, 8, 0, 0, 0, time.UTC)
	run := Run{ID: "run-export-test", Name: "Export Security Check", Status: "completed", Modes: []string{"http", "poc"}}
	var buf bytes.Buffer
	w := newRunExportWriter(&buf, "markdown", "findings", run, now)
	if err := w.start(); err != nil {
		t.Fatal(err)
	}
	_ = w.writeItem("target_quality", map[string]any{"target": "portal.example.com"})
	_ = w.startItems()
	// Out-of-order + duplicate ID + proxy/secret evidence to test dedup, sorting, and redaction
	_ = w.writeItem("result", map[string]any{
		"id":             "f-1",
		"observed_at":    "2026-12-28T07:00:00Z",
		"finding_status": "matched",
		"severity":       "medium",
		"protocol":       "ssl",
		"url":            "ssl://portal.example.com:443",
		"rule_id":        "ssl-1",
		"rule_name":      "Old Medium Finding",
		"template_id":    "ssl-weak-cipher-test",
		"matcher_name":   "tls10",
		"evidence":       "proxy=127.0.0.1:45678 Authorization=Bearer secret-tok-123",
	})
	_ = w.writeItem("result", map[string]any{
		"id":             "f-2",
		"observed_at":    "2026-12-28T07:30:00Z",
		"finding_status": "matched",
		"severity":       "critical",
		"protocol":       "dns",
		"url":            "dns://portal.example.com",
		"rule_id":        "dns-1",
		"rule_name":      "New Critical DNS Finding",
		"template_id":    "dmarc-missing-test",
		"evidence":       "https://user:pass@portal.example.com/path?token=abc",
	})
	// Duplicate ID f-2 should be deduplicated
	_ = w.writeItem("result", map[string]any{
		"id":             "f-2",
		"observed_at":    "2026-12-28T07:30:00Z",
		"finding_status": "matched",
		"severity":       "critical",
		"protocol":       "dns",
		"url":            "dns://portal.example.com",
		"rule_id":        "dns-1",
		"rule_name":      "New Critical DNS Finding",
	})
	_ = w.writeItem("result", map[string]any{
		"id":             "f-3",
		"observed_at":    "2026-12-28T07:45:00Z",
		"finding_status": "not_matched",
		"severity":       "high",
		"rule_id":        "http-1",
	})
	if err := w.finish(); err != nil {
		t.Fatal(err)
	}
	md := buf.String()
	if !strings.Contains(md, "| CRITICAL | 1 |") || !strings.Contains(md, "| MEDIUM | 1 |") || !strings.Contains(md, "| HIGH | 0 |") {
		t.Fatalf("unexpected markdown severity table:\n%s", md)
	}
	if strings.Contains(md, "127.0.0.1:45678") || strings.Contains(md, "secret-tok-123") || strings.Contains(md, "user:pass@") {
		t.Fatalf("markdown report leaked proxy loopback or credentials:\n%s", md)
	}
	idxCritical := strings.Index(md, "New Critical DNS Finding")
	idxMedium := strings.Index(md, "Old Medium Finding")
	if idxCritical < 0 || idxMedium < 0 || idxCritical > idxMedium {
		t.Fatalf("expected observed_at DESC ordering (f-2 before f-1):\n%s", md)
	}
}
