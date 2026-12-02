package control

import (
	"encoding/json"
	"strings"
	"testing"

	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
)

func TestNormalizeOriginalNucleiRule(t *testing.T) {
	template := "id: fixture-original\ninfo:\n  name: Fixture original\n  author: shen\n  severity: info\n  metadata:\n    product: FixtureApp\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/health\"]\n    matchers:\n      - type: status\n        status: [200]\n"
	rule := rulelib.Rule{ID: "nuclei-fixture-original", Kind: "poc", Engine: "nuclei", Severity: "info",
		Nuclei: &rulelib.NucleiMetadata{ExecutionProfile: rulelib.NucleiExecutionProfileHTTPBasic}, Template: template}
	if err := normalizeNewRule(&rule); err != nil {
		t.Fatal(err)
	}
	if rule.Purpose != "check" || rule.Nuclei.TemplateID != "fixture-original" || rule.Nuclei.ContentSHA256 == "" ||
		len(rule.AppliesTo) != 1 || rule.AppliesTo[0] != "FixtureApp" || rule.Template != template {
		t.Fatalf("unexpected normalized rule: %#v", rule)
	}
	if len(rule.Definition.Requests) != 0 || len(rule.Definition.Matchers) != 0 {
		t.Fatal("original YAML rule gained a normalized executable definition")
	}

	missingProduct := strings.Replace(template, "  metadata:\n    product: FixtureApp\n", "", 1)
	rule = rulelib.Rule{ID: "nuclei-fixture-original", Kind: "poc", Engine: "nuclei", Severity: "info",
		Nuclei: &rulelib.NucleiMetadata{ExecutionProfile: rulelib.NucleiExecutionProfileHTTPBasic}, Template: missingProduct}
	if err := normalizeNewRule(&rule); err == nil || !strings.Contains(err.Error(), "product") {
		t.Fatalf("expected product binding failure, got %v", err)
	}
}

func TestValidateOriginalPOCObservation(t *testing.T) {
	template := "id: fixture-original\ninfo:\n  name: Fixture original\n  author: shen\n  severity: info\n  metadata:\n    product: FixtureApp\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/health\"]\n    matchers:\n      - type: status\n        status: [200]\n"
	rule, err := rulelib.ParseNucleiOriginal(template)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := taskEndpoint{IP: "127.0.0.1", Port: 8080, URL: "http://127.0.0.1:8080/app"}
	payload, _ := json.Marshal(map[string]any{"endpoint": endpoint, "rules": []rulelib.Rule{rule}})
	item := Observation{Kind: "poc", Target: endpoint.URL, IP: endpoint.IP, Port: endpoint.Port, URL: "http://127.0.0.1:8080/app/health",
		RuleID: rule.ID, RuleName: rule.Name, RuleRevision: rule.Revision, Engine: rule.Engine, Severity: rule.Severity,
		FindingStatus: "matched", TemplateID: rule.Nuclei.TemplateID, ExecutionProfile: rule.Nuclei.ExecutionProfile,
		ContentSHA256: rule.Nuclei.ContentSHA256}
	if err := validatePOCObservation(payload, &item); err != nil {
		t.Fatal(err)
	}
	wrongPath := item
	wrongPath.URL = "http://127.0.0.1:8080/health"
	if err := validatePOCObservation(payload, &wrongPath); err == nil {
		t.Fatal("out-of-scope original request path was accepted")
	}
	wrongTemplate := item
	wrongTemplate.TemplateID = "other-template"
	if err := validatePOCObservation(payload, &wrongTemplate); err == nil {
		t.Fatal("mismatched original template id was accepted")
	}
}

func TestNormalizeOriginalNucleiPurposePolicy(t *testing.T) {
	template := func(name, tags, word string) string {
		return "id: fixture-policy\ninfo:\n  name: " + name + "\n  author: shen\n  severity: info\n  tags: " + tags + "\n  metadata:\n    product: FixtureApp\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/health\"]\n    matchers-condition: and\n    matchers:\n      - type: word\n        part: body\n        words: [\"" + word + "\"]\n      - type: status\n        status: [200]\n"
	}
	build := func(name, tags string) rulelib.Rule {
		return rulelib.Rule{ID: "nuclei-fixture-policy", Kind: "poc", Engine: "nuclei", Severity: "info",
			Nuclei: &rulelib.NucleiMetadata{ExecutionProfile: rulelib.NucleiExecutionProfileHTTPBasic}, Template: template(name, tags, "FixtureApp")}
	}
	buildVulnerability := func(name, tags string) rulelib.Rule {
		return rulelib.Rule{ID: "nuclei-fixture-policy", Kind: "poc", Engine: "nuclei", Severity: "info",
			Nuclei: &rulelib.NucleiMetadata{ExecutionProfile: rulelib.NucleiExecutionProfileHTTPBasic}, Template: template(name, tags, "root:x:0:0")}
	}
	if err := normalizeNewRule(func() *rulelib.Rule { r := build("Fixture detector", "tech"); return &r }()); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("fingerprint template was accepted as a PoC: %v", err)
	}
	unknown := build("Fixture panel", "misconfig")
	if err := normalizeNewRule(&unknown); err != nil {
		t.Fatal(err)
	}
	if unknown.Nuclei.PurposeClass != "unknown" || !strings.Contains(unknown.Nuclei.DefaultDisabledReason, "purpose=unknown") {
		t.Fatalf("unknown policy=%+v", unknown.Nuclei)
	}
	vulnerability := buildVulnerability("Fixture issue", "cve-2026-12345")
	if err := normalizeNewRule(&vulnerability); err != nil {
		t.Fatal(err)
	}
	if vulnerability.Nuclei.PurposeClass != "vulnerability" || vulnerability.Nuclei.DefaultDisabledReason != "" {
		t.Fatalf("vulnerability policy=%+v", vulnerability.Nuclei)
	}
	intrusive := buildVulnerability("Fixture issue", "cve-2026-12345,intrusive")
	if err := normalizeNewRule(&intrusive); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(intrusive.Nuclei.DefaultDisabledReason, "execution risk=intrusive") {
		t.Fatalf("intrusive policy=%+v", intrusive.Nuclei)
	}
}

func TestNormalizeOriginalNucleiRiskTagsCannotBeHidden(t *testing.T) {
	template := "id: review-risk\ninfo:\n  name: Acme issue\n  author: reviewer\n  severity: info\n  tags: cve-2026-12345,intrusive\n  metadata:\n    product: acme\nhttp:\n  - method: GET\n    path: [\"{{BaseURL}}/health\"]\n    matchers-condition: and\n    matchers:\n      - type: word\n        part: body\n        words: [\"root:x:0:0\"]\n      - type: status\n        status: [200]\n"
	rule, err := rulelib.ParseNucleiOriginal(template)
	if err != nil {
		t.Fatal(err)
	}
	rule.Tags = []string{"reviewed"}
	rule.Enabled = true
	if err = normalizeNewRule(&rule); err != nil {
		t.Fatal(err)
	}
	assessment := pocpolicy.Assess(rule)
	if assessment.AutoEligible {
		t.Fatalf("normal library creation accepted risk-hiding tags: %+v", assessment)
	}
	if !strings.Contains(rule.Nuclei.DefaultDisabledReason, "intrusive") {
		t.Fatalf("risk policy note lost original tag: %q", rule.Nuclei.DefaultDisabledReason)
	}
}
