package rulesource

import (
	"testing"

	"scanplatform/internal/rulelib"
)

func TestConverterVersionAndTCPCatalogClassification(t *testing.T) {
	if ConverterVersion != "9" {
		t.Fatalf("ConverterVersion = %q, want 9", ConverterVersion)
	}

	sshYAML := []byte(`id: cve-2023-openssh-check
info:
  name: OpenSSH Banner Check
  author: nuclei-community
  severity: medium
  tags: cve,ssh,network
  metadata:
    product: OpenSSH
tcp:
  - host:
      - "{{Hostname}}"
    matchers:
      - type: word
        words: ["SSH-2.0-OpenSSH_7.4"]
`)
	unsafeYAML := []byte(`id: tcp-brute-unsafe
info:
  name: Unsafe TCP Brute
  author: test
  severity: high
  tags: network
tcp:
  - host:
      - "{{Hostname}}"
    attack: clusterbomb
    payloads:
      pass: ["a", "b"]
    inputs:
      - data: "{{pass}}\r\n"
    matchers:
      - type: word
        words: ["OK"]
`)
	catalog, err := ConvertNuclei(map[string][]byte{
		"LICENSE.md":                            []byte("MIT License\n"),
		"network/ssh/cve-2023-openssh-check.yaml": sshYAML,
		"network/ssh/tcp-brute-unsafe.yaml":       unsafeYAML,
	})
	if err != nil {
		t.Fatalf("ConvertNuclei failed: %v", err)
	}
	if len(catalog.Rules) != 2 {
		t.Fatalf("expected 2 catalog rules, got %d (skipped=%v)", len(catalog.Rules), catalog.Skipped)
	}
	byID := map[string]rulelib.Rule{}
	for _, r := range catalog.Rules {
		if r.Nuclei != nil {
			byID[r.Nuclei.TemplateID] = r
		}
	}
	sshRule, ok := byID["cve-2023-openssh-check"]
	if !ok {
		t.Fatalf("missing cve-2023-openssh-check in catalog")
	}
	if sshRule.Kind != "poc" || sshRule.Enabled || !sshRule.Nuclei.CatalogOnly {
		t.Fatalf("unexpected TCP catalog rule state: %+v", sshRule)
	}
	if sshRule.Nuclei.CompatibleProfile != rulelib.NucleiExecutionProfileTCPBasicV1 {
		t.Fatalf("CompatibleProfile = %q, want %q", sshRule.Nuclei.CompatibleProfile, rulelib.NucleiExecutionProfileTCPBasicV1)
	}

	unsafeRule, ok := byID["tcp-brute-unsafe"]
	if !ok {
		t.Fatalf("missing tcp-brute-unsafe in catalog")
	}
	if unsafeRule.Nuclei.CompatibleProfile != "" || unsafeRule.Nuclei.CompatibilityReason == "" {
		t.Fatalf("expected unsafe TCP template to have empty CompatibleProfile and clear reason, got %+v", unsafeRule.Nuclei)
	}
}
