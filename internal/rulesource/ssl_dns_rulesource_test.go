package rulesource

import (
	"testing"

	"scanplatform/internal/rulelib"
)

func TestConvertNucleiSSLDNSIsolatedAndCompatible(t *testing.T) {
	if ConverterVersion != "9" {
		t.Fatalf("ConverterVersion = %q, want 9", ConverterVersion)
	}
	sslYAML := []byte(`id: ssl-weak-tls
info:
  name: Weak TLS Check
  author: security-team
  severity: medium
  tags: ssl,tls
ssl:
  - address: "{{Host}}:{{Port}}"
    matchers:
      - type: word
        part: tls_version
        words: ["tls10"]
`)
	dnsYAML := []byte(`id: dns-dmarc-check
info:
  name: DMARC Check
  author: security-team
  severity: info
  tags: dns,dmarc
dns:
  - name: "_dmarc.{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words: ["v=DMARC1"]
`)
	catalog, err := ConvertNuclei(map[string][]byte{
		"LICENSE.md":          []byte(testMITLicense),
		"ssl/weak-tls.yaml":   sslYAML,
		"dns/dmarc-check.yaml": dnsYAML,
	})
	if err != nil {
		t.Fatalf("ConvertNuclei failed: %v", err)
	}
	if len(catalog.Rules) != 2 {
		t.Fatalf("expected 2 catalog rules, got %d", len(catalog.Rules))
	}
	byID := map[string]rulelib.Rule{}
	for _, r := range catalog.Rules {
		byID[r.Nuclei.TemplateID] = r
		if r.Kind != "poc" || !r.Nuclei.CatalogOnly || r.Enabled || r.Nuclei.RuntimeReason == "" {
			t.Fatalf("upstream ssl/dns rule must remain isolated catalog_only and disabled: %+v", r)
		}
	}
	if got := byID["ssl-weak-tls"].Nuclei.CompatibleProfile; got != rulelib.NucleiExecutionProfileSSLBasicV1 {
		t.Fatalf("ssl CompatibleProfile = %q, want %q", got, rulelib.NucleiExecutionProfileSSLBasicV1)
	}
	if got := byID["dns-dmarc-check"].Nuclei.CompatibleProfile; got != rulelib.NucleiExecutionProfileDNSBasicV1 {
		t.Fatalf("dns CompatibleProfile = %q, want %q", got, rulelib.NucleiExecutionProfileDNSBasicV1)
	}
}
