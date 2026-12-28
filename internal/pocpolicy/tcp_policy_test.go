package pocpolicy

import (
	"testing"

	"scanplatform/internal/rulelib"
)

func TestAssessAndSelectTCPBasicV1(t *testing.T) {
	sshTemplate := `id: cve-ssh-test
info:
  name: SSH Test PoC
  author: test
  severity: medium
  tags: cve,ssh
  metadata:
    product: OpenSSH
tcp:
  - host:
      - "{{Hostname}}"
    matchers:
      - type: word
        words: ["SSH-2.0-OpenSSH_7.4"]
`
	rule, err := rulelib.ParseNucleiOriginalWithProducts(sshTemplate, []string{"OpenSSH"})
	if err != nil {
		t.Fatalf("ParseNucleiOriginalWithProducts failed: %v", err)
	}
	rule.Enabled = true
	rule.Nuclei.CatalogOnly = false

	decision := Assess(rule)
	if !decision.AutoEligible || decision.Blocked {
		t.Fatalf("expected AutoEligible tcp-basic-v1 rule, got %+v", decision)
	}

	// Auto selection picks valid tcp-basic-v1 rule.
	autoSel, err := Select([]rulelib.Rule{rule}, nil)
	if err != nil || len(autoSel.Rules) != 1 {
		t.Fatalf("Select(auto) failed: len=%d err=%v", len(autoSel.Rules), err)
	}

	// CatalogOnly=true remains blocked in both auto and explicit modes.
	catalogRule := rule
	catalogMeta := *rule.Nuclei
	catalogMeta.CatalogOnly = true
	catalogRule.Nuclei = &catalogMeta
	if d := Assess(catalogRule); d.AutoEligible || !d.Blocked {
		t.Fatalf("CatalogOnly rule should stay blocked, got %+v", d)
	}
	if _, err := Select([]rulelib.Rule{catalogRule}, []string{catalogRule.ID}); err == nil {
		t.Fatal("expected CatalogOnly rule to fail explicit Select")
	}

	// Explicit selection allows reviewed enabled tcp-basic-v1 rule.
	selected, err := Select([]rulelib.Rule{rule}, []string{rule.ID})
	if err != nil || len(selected.Rules) != 1 {
		t.Fatalf("Select(explicit) failed: len=%d err=%v", len(selected.Rules), err)
	}

	// Incompatible RuntimeReason / unsupported profile rule is rejected in explicit Select.
	incompat := rule
	incompatMeta := *rule.Nuclei
	incompatMeta.ExecutionProfile = "unsupported"
	incompatMeta.RuntimeReason = "uses payloads"
	incompat.Nuclei = &incompatMeta
	if _, err := Select([]rulelib.Rule{incompat}, []string{incompat.ID}); err == nil {
		t.Fatal("expected incompatible rule to fail Select")
	}
}
