package control

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
)

func mustTCPTestRule(t *testing.T, id, product string, enabled bool) rulelib.Rule {
	t.Helper()
	tpl := "id: " + id + "\ninfo:\n  name: " + id + "\n  author: test\n  severity: medium\n  tags: cve,network\n  metadata:\n    product: " + product + "\ntcp:\n  - host:\n      - \"{{Hostname}}\"\n    matchers:\n      - type: word\n        words:\n          - \"BANNER\"\n"
	rule, err := rulelib.ParseNucleiOriginalWithProducts(tpl, []string{product})
	if err != nil {
		t.Fatalf("ParseNucleiOriginalWithProducts(%s): %v", id, err)
	}
	rule.Enabled = enabled
	rule.Nuclei.CatalogOnly = false
	rule.Nuclei.PurposeClass = pocpolicy.ClassVulnerability
	return rule
}

func TestSelectPOCRulesForTCPService(t *testing.T) {
	sshRule := mustTCPTestRule(t, "poc-ssh-1", "OpenSSH", true)
	redisRule := mustTCPTestRule(t, "poc-redis-1", "Redis", true)
	catalogRule := mustTCPTestRule(t, "poc-catalog-only", "OpenSSH", true)
	catalogRule.Nuclei.CatalogOnly = true

	rules := []rulelib.Rule{sshRule, redisRule, catalogRule}
	index := compileNucleiProductIndex(rules)

	// Strategy A: fingerprint match for OpenSSH service selects only sshRule.
	chosen := selectPOCRulesForEndpoint(rules, index, nil, false, false, nil, []string{"OpenSSH", "ssh"}, nil, true)
	if len(chosen) != 1 || chosen[0].Rule.ID != sshRule.ID || chosen[0].TriggerReason != "service_fingerprint_match" {
		t.Fatalf("unexpected fingerprint TCP selection: %+v", chosen)
	}

	// Strategy A: unrecognized/unrelated service selects nothing.
	none := selectPOCRulesForEndpoint(rules, index, nil, false, false, nil, []string{"mysql"}, nil, true)
	if len(none) != 0 {
		t.Fatalf("expected no misdispatch for mysql service, got %+v", none)
	}

	// Strategy B: direct mode skips applies_to and dispatches explicit TCP rule.
	direct := selectPOCRulesForEndpoint(rules, index, map[string]bool{redisRule.ID: true}, true, false, nil, []string{"ssh"}, nil, true)
	if len(direct) != 1 || direct[0].Rule.ID != redisRule.ID || !strings.Contains(direct[0].TriggerReason, "explicit_direct_rule") {
		t.Fatalf("unexpected direct TCP selection: %+v", direct)
	}

	// HTTP-only pass excludes tcp-basic-v1 rules.
	httpPass := selectPOCRulesForEndpoint(rules, index, nil, false, false, []string{"OpenSSH"}, nil, nil, false)
	if len(httpPass) != 0 {
		t.Fatalf("expected HTTP candidate selection to skip tcp-basic-v1, got %+v", httpPass)
	}
}

func TestCreateRunModesAndHostPortSeeds(t *testing.T) {
	modes, err := normalizeModes([]string{"port", "service"})
	if err != nil || len(modes) != 2 {
		t.Fatalf("normalizeModes failed: %v %v", modes, err)
	}
	if _, err := normalizeModes([]string{"port", "bogus"}); err == nil {
		t.Fatal("expected unsupported mode error")
	}

	// IP:Port generates a service seed.
	seeds, err := buildTaskSeeds([]string{"8.8.8.8:22"}, []string{"service"}, false)
	if err != nil || len(seeds) != 1 || seeds[0].typeName != "service" {
		t.Fatalf("unexpected IP:Port seeds: %+v err=%v", seeds, err)
	}

	// Protected / documentation / loopback host:port must be blocked by target guard.
	if _, err := buildTaskSeeds([]string{"127.0.0.1:22"}, []string{"service"}, false); err == nil {
		t.Fatal("expected loopback ip:port to be rejected when allowPrivate=false")
	}
	if _, err := buildTaskSeeds([]string{"192.0.2.1:22"}, []string{"service"}, true); err == nil {
		t.Fatal("expected RFC 5737 documentation ip:port to be rejected even when allowPrivate=true")
	}
	if _, err := buildTaskSeeds([]string{"169.254.169.254:80"}, []string{"service"}, true); err == nil {
		t.Fatal("expected metadata address to be rejected")
	}

	// Hostname:Port produces tcp_direct_target which expands into direct POC task.
	hostSeeds, err := buildTaskSeeds([]string{"example.com:6379"}, []string{"service"}, false)
	if err != nil || len(hostSeeds) != 1 || hostSeeds[0].typeName != "tcp_direct_target" {
		t.Fatalf("unexpected host:port seed: %+v err=%v", hostSeeds, err)
	}

	tcpRule := mustTCPTestRule(t, "poc-redis-direct", "Redis", false)
	if err := validateRunPOCModeCompatibility([]string{"service"}, true, "direct", []rulelib.Rule{tcpRule}, hostSeeds); err != nil {
		t.Fatalf("expected direct TCP hostname:port run to be valid: %v", err)
	}
	expanded, err := expandDirectTCPSeeds(hostSeeds, []rulelib.Rule{tcpRule})
	if err != nil || len(expanded) != 1 || expanded[0].typeName != "poc" {
		t.Fatalf("expandDirectTCPSeeds failed: %+v err=%v", expanded, err)
	}

	// Incompatible mode checks.
	if err := validateRunPOCModeCompatibility([]string{"port"}, true, "direct", []rulelib.Rule{tcpRule}, nil); err != nil {
		t.Fatalf("expected direct TCP rule with port mode to be valid: %v", err)
	}
	if err := validateRunPOCModeCompatibility([]string{"http"}, true, "direct", []rulelib.Rule{tcpRule}, nil); err == nil {
		t.Fatal("expected TCP direct rule with only http mode to fail validation")
	}
	if err := validateRunPOCModeCompatibility([]string{"port"}, true, "fingerprint", []rulelib.Rule{tcpRule}, nil); err != nil {
		t.Fatalf("expected fingerprint mode with port mode to be valid: %v", err)
	}
	_ = netip.Addr{}
}

func TestValidatePOCObservationTCP(t *testing.T) {
	tcpRule := mustTCPTestRule(t, "poc-ssh-obs", "OpenSSH", true)
	payloadBytes, _ := json.Marshal(map[string]any{
		"endpoint": taskEndpoint{Host: "ssh.example.test", IP: "93.184.216.34", Port: 22},
		"rules":    []rulelib.Rule{tcpRule},
	})

	validObs := &Observation{
		Kind:             "poc",
		RuleID:           tcpRule.ID,
		RuleRevision:     tcpRule.Revision,
		RuleName:         tcpRule.Name,
		Severity:         tcpRule.Severity,
		Engine:           tcpRule.Engine,
		TemplateID:       tcpRule.Nuclei.TemplateID,
		ExecutionProfile: tcpRule.Nuclei.ExecutionProfile,
		ContentSHA256:    tcpRule.Nuclei.ContentSHA256,
		EngineVersion:    "3.11.1",
		EvidenceProfile:  "nuclei-3.11.1-tcp-response-v1",
		Protocol:         "tcp",
		Port:             22,
		URL:              "tcp://ssh.example.test:22",
		Host:             "ssh.example.test",
		MatchedAt:        "ssh.example.test:22",
		FindingStatus:    "matched",
		ResponseRaw:      "SSH-2.0-OpenSSH_7.4 BANNER",
		CanProveNoMatch:  true,
	}
	if err := validatePOCObservation(payloadBytes, validObs); err != nil {
		t.Fatalf("expected valid TCP PoC observation, got %v", err)
	}

	leakedLoopback := *validObs
	leakedLoopback.MatchedAt = "127.0.0.1:41234"
	if err := validatePOCObservation(payloadBytes, &leakedLoopback); err == nil {
		t.Fatal("expected leaked loopback proxy address to be rejected")
	}

	wrongPort := *validObs
	wrongPort.Port = 2222
	if err := validatePOCObservation(payloadBytes, &wrongPort); err == nil {
		t.Fatal("expected mismatched TCP port to be rejected")
	}
}

func TestOriginalNucleiClaimCapabilityGateIncludesTCPBasicV1(t *testing.T) {
	if !strings.Contains(originalNucleiExecutionProfileSQL, "http-basic-v1") ||
		!strings.Contains(originalNucleiExecutionProfileSQL, "tcp-basic-v1") {
		t.Fatalf("originalNucleiExecutionProfileSQL = %q, must gate both http-basic-v1 and tcp-basic-v1", originalNucleiExecutionProfileSQL)
	}
}
