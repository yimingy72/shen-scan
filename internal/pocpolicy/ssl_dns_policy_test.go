package pocpolicy

import (
	"testing"

	"scanplatform/internal/rulelib"
)

func TestAssessAndSelectSSLAndDNSBasicV1(t *testing.T) {
	sslTpl := `id: ssl-expired-check
info:
  name: Expired SSL Check
  author: security-team
  severity: medium
  tags: ssl,tls
ssl:
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: word
        part: expired
        words: ["true"]
`
	dnsTpl := `id: dns-dmarc-check
info:
  name: DMARC TXT Check
  author: security-team
  severity: low
  tags: dns,dmarc
dns:
  - name: "_dmarc.{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words: ["v=DMARC1"]
`
	sslRule, err := rulelib.ParseNucleiOriginalWithProducts(sslTpl, nil)
	if err != nil {
		t.Fatalf("ParseNucleiOriginalWithProducts(ssl) failed: %v", err)
	}
	sslRule.Enabled = true
	sslRule.Nuclei.CatalogOnly = false

	dnsRule, err := rulelib.ParseNucleiOriginalWithProducts(dnsTpl, nil)
	if err != nil {
		t.Fatalf("ParseNucleiOriginalWithProducts(dns) failed: %v", err)
	}
	dnsRule.Enabled = true
	dnsRule.Nuclei.CatalogOnly = false

	for _, rule := range []rulelib.Rule{sslRule, dnsRule} {
		decision := Assess(rule)
		if !decision.AutoEligible || decision.Blocked {
			t.Fatalf("expected AutoEligible rule %s, got %+v", rule.ID, decision)
		}
		autoSel, err := Select([]rulelib.Rule{rule}, nil)
		if err != nil || len(autoSel.Rules) != 1 {
			t.Fatalf("Select(auto) %s failed: len=%d err=%v", rule.ID, len(autoSel.Rules), err)
		}
		explicitSel, err := Select([]rulelib.Rule{rule}, []string{rule.ID})
		if err != nil || len(explicitSel.Rules) != 1 {
			t.Fatalf("Select(explicit) %s failed: len=%d err=%v", rule.ID, len(explicitSel.Rules), err)
		}
		catalogRule := rule
		meta := *rule.Nuclei
		meta.CatalogOnly = true
		catalogRule.Nuclei = &meta
		if d := Assess(catalogRule); !d.Blocked || d.AutoEligible {
			t.Fatalf("CatalogOnly rule %s must stay blocked, got %+v", rule.ID, d)
		}
	}
}
