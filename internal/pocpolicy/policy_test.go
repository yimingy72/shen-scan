package pocpolicy

import (
	"strings"
	"testing"

	"scanplatform/internal/rulelib"
)

func originalRule(t *testing.T, template string) rulelib.Rule {
	t.Helper()
	rule, err := rulelib.ParseNucleiOriginal(template)
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	return rule
}

func fixtureTemplate(id, name, tags string) string {
	return `id: ` + id + `
info:
  name: ` + name + `
  author: fixture
  severity: info
  tags: ` + tags + `
  metadata:
    product: acme
http:
  - method: GET
    path: ["{{BaseURL}}/login"]
    matchers-condition: and
    matchers:
      - type: word
        part: body
        words: ["Acme Portal"]
      - type: status
        status: [200]
`
}

func vulnerabilityTemplate(id, name, tags string) string {
	return strings.Replace(fixtureTemplate(id, name, tags), "Acme Portal", "root:x:0:0", 1)
}

func nativeRule(id string, appliesTo []string) rulelib.Rule {
	return rulelib.Rule{ID: id, Kind: "poc", Name: id, Engine: "native", Severity: "info", Enabled: true,
		AppliesTo: appliesTo, Definition: rulelib.Definition{Condition: "and", Requests: []rulelib.Request{{
			Method: "GET", Path: "/health", Condition: "and",
			Matchers: []rulelib.Matcher{{Part: "status", Type: "status", Status: []int{200}}},
		}}}}
}

func TestAssessKeepsPurposeAndExecutionRiskSeparate(t *testing.T) {
	unknown := originalRule(t, fixtureTemplate("acme-panel", "Acme panel", "misconfig"))
	assessment := Assess(unknown)
	if assessment.Class != ClassUnknown || assessment.AutoEligible || !assessment.ExplicitOnly || assessment.Blocked {
		t.Fatalf("unknown assessment=%+v", assessment)
	}
	if unknown.Nuclei.PurposeClass != "" {
		t.Fatal("assess must not mutate metadata")
	}
	// Severity info is not a purpose signal: the same severity is still a
	// vulnerability when the template carries an explicit vulnerability marker.
	vulnerability := originalRule(t, vulnerabilityTemplate("acme-cve", "Acme issue", "cve-2026-12345"))
	assessment = Assess(vulnerability)
	if assessment.Class != ClassVulnerability || !assessment.AutoEligible || assessment.Blocked {
		t.Fatalf("vulnerability assessment=%+v", assessment)
	}
	if len(assessment.ExecutionRiskFlags) != 0 {
		t.Fatalf("vulnerability incorrectly risk-labeled: %+v", assessment.ExecutionRiskFlags)
	}
}

func TestAssessBlocksFingerprintAndUnsupportedExecution(t *testing.T) {
	fingerprint := originalRule(t, fixtureTemplate("acme-detect", "Acme detector", "tech"))
	if assessment := Assess(fingerprint); assessment.Class != ClassFingerprint || !assessment.Blocked {
		t.Fatalf("fingerprint assessment=%+v", assessment)
	}
	catalog := originalRule(t, fixtureTemplate("acme-catalog", "Acme issue", "cve-2026-12345"))
	catalog.Nuclei.CatalogOnly = true
	if assessment := Assess(catalog); !assessment.Blocked || !strings.Contains(assessment.BlockReason, "catalog-only") {
		t.Fatalf("catalog assessment=%+v", assessment)
	}
	unsupported := originalRule(t, fixtureTemplate("acme-profile", "Acme issue", "cve-2026-12345"))
	unsupported.Nuclei.ExecutionProfile = "headless-v1"
	if assessment := Assess(unsupported); !assessment.Blocked || !strings.Contains(assessment.BlockReason, "unsupported") {
		t.Fatalf("profile assessment=%+v", assessment)
	}
	// Actual bytes are checked again, not only stored labels.
	corrupt := originalRule(t, fixtureTemplate("acme-corrupt", "Acme issue", "cve-2026-12345"))
	corrupt.Template = "not: [valid"
	if assessment := Assess(corrupt); !assessment.Blocked || !strings.Contains(assessment.BlockReason, "capability") {
		t.Fatalf("corrupt assessment=%+v", assessment)
	}
}

func TestExecutionRiskUsesTagsCapabilitiesAndTemplateContent(t *testing.T) {
	cases := []struct {
		name   string
		tags   string
		mutate func(*rulelib.Rule)
		want   string
		assess bool
	}{
		{"intrusive", "cve-2026-12345,intrusive", nil, "intrusive", true},
		{"fuzz capability", "cve-2026-12345", func(r *rulelib.Rule) { r.Nuclei.Capabilities = []string{"fuzzing"} }, "fuzz", false},
		{"headless", "cve-2026-12345,headless", nil, "headless", true},
		{"code", "cve-2026-12345", func(r *rulelib.Rule) { r.Nuclei.Capabilities = []string{"javascript"} }, "code", false},
		{"interactsh marker", "cve-2026-12345", func(r *rulelib.Rule) { r.Template += "\n# interactsh-url\n" }, "oast", false},
		{"dos", "cve-2026-12345,dos", nil, "dos", true},
		{"default login", "cve-2026-12345,default-login", nil, "default-login", true},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			rule := originalRule(t, fixtureTemplate("acme-risk", "Acme issue", test.tags))
			if test.mutate != nil {
				test.mutate(&rule)
			}
			flags := ExecutionRiskFlags(rule)
			found := false
			for _, flag := range flags {
				found = found || flag == test.want
			}
			if !found {
				t.Fatalf("flags=%v, want %s", flags, test.want)
			}
			if test.assess {
				assessment := Assess(rule)
				if assessment.AutoEligible || assessment.Blocked {
					t.Fatalf("risky rule must be explicit-only: %+v", assessment)
				}
			}
		})
	}
	// Severity is not an execution risk.
	info := originalRule(t, fixtureTemplate("acme-info", "Acme panel", "misconfig"))
	if flags := ExecutionRiskFlags(info); len(flags) != 0 {
		t.Fatalf("severity/info became risk: %v", flags)
	}
}

func TestSelectAutoSkipsUnknownMixedRiskyAndFingerprint(t *testing.T) {
	vulnerability := originalRule(t, vulnerabilityTemplate("acme-cve", "Acme issue", "cve-2026-12345"))
	unknown := originalRule(t, fixtureTemplate("acme-panel", "Acme panel", "misconfig"))
	mixed := originalRule(t, fixtureTemplate("acme-mixed", "Acme detector", "tech,cve-2026-12345"))
	fingerprint := originalRule(t, fixtureTemplate("acme-detect", "Acme detector", "tech"))
	intrusive := originalRule(t, vulnerabilityTemplate("acme-intrusive", "Acme issue", "cve-2026-12345,intrusive"))
	boundNative := nativeRule("native-bound", []string{"Acme"})
	unboundNative := nativeRule("native-unbound", nil)
	selection, err := Select([]rulelib.Rule{vulnerability, unknown, mixed, fingerprint, intrusive, boundNative, unboundNative}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selection.Rules) != 2 {
		t.Fatalf("auto rules=%v", ruleIDs(selection.Rules))
	}
	autoIDs := map[string]bool{}
	for _, rule := range selection.Rules {
		autoIDs[rule.ID] = true
	}
	if !autoIDs[vulnerability.ID] || !autoIDs[boundNative.ID] {
		t.Fatalf("auto rules=%v", ruleIDs(selection.Rules))
	}
	if len(selection.Decisions) != 5 {
		t.Fatalf("auto decisions=%+v", selection.Decisions)
	}
	for _, decision := range selection.Decisions {
		switch decision.RuleID {
		case vulnerability.ID:
			if decision.Selection != "auto" {
				t.Fatalf("vulnerability decision=%+v", decision)
			}
		case fingerprint.ID:
			if decision.Selection != "blocked" || decision.Class != ClassFingerprint {
				t.Fatalf("fingerprint decision=%+v", decision)
			}
		default:
			if decision.Selection != "skipped" {
				t.Fatalf("%s decision=%+v", decision.RuleID, decision)
			}
		}
	}
}

func TestSelectExplicitAllowsSupportedMixedButRejectsIncompatible(t *testing.T) {
	unknown := originalRule(t, fixtureTemplate("acme-panel", "Acme panel", "misconfig"))
	mixed := originalRule(t, fixtureTemplate("acme-mixed", "Acme detector", "tech,cve-2026-12345"))
	intrusive := originalRule(t, vulnerabilityTemplate("acme-intrusive", "Acme issue", "cve-2026-12345,intrusive"))
	unboundNative := nativeRule("native-unbound", nil)
	selection, err := Select([]rulelib.Rule{unknown, mixed, intrusive, unboundNative},
		[]string{unknown.ID, mixed.ID, intrusive.ID, unboundNative.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(selection.Rules) != 4 {
		t.Fatalf("explicit rules=%v", ruleIDs(selection.Rules))
	}
	modes := map[string]string{}
	for _, decision := range selection.Decisions {
		modes[decision.RuleID] = decision.Selection
	}
	for _, id := range []string{unknown.ID, mixed.ID, intrusive.ID} {
		if modes[id] != "explicit" {
			t.Fatalf("%s mode=%q decisions=%+v", id, modes[id], selection.Decisions)
		}
	}

	fingerprint := originalRule(t, fixtureTemplate("acme-detect", "Acme detector", "tech"))
	if _, err := Select([]rulelib.Rule{fingerprint}, []string{fingerprint.ID}); err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("explicit fingerprint error=%v", err)
	}
	catalog := originalRule(t, fixtureTemplate("acme-catalog", "Acme issue", "cve-2026-12345"))
	catalog.Nuclei.CatalogOnly = true
	if _, err := Select([]rulelib.Rule{catalog}, []string{catalog.ID}); err == nil || !strings.Contains(err.Error(), "catalog-only") {
		t.Fatalf("explicit catalog error=%v", err)
	}
	headless := originalRule(t, fixtureTemplate("acme-headless", "Acme issue", "cve-2026-12345"))
	headless.Nuclei.ExecutionProfile = "headless-v1"
	if _, err := Select([]rulelib.Rule{headless}, []string{headless.ID}); err == nil || !strings.Contains(err.Error(), "unsupported") {
		t.Fatalf("explicit profile error=%v", err)
	}
	if _, err := Select([]rulelib.Rule{unknown}, []string{"missing"}); err == nil {
		t.Fatal("missing explicit id was accepted")
	}
}

func TestSelectDeduplicatesExactContentAndKeepsSourceProvenance(t *testing.T) {
	first := originalRule(t, vulnerabilityTemplate("acme-cve", "Acme issue", "cve-2026-12345"))
	second := first
	second.ID = "zzz-acme-cve-second"
	first.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("a", 40), Path: "http/cves/first.yaml", SHA256: strings.Repeat("1", 64)}
	second.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("a", 40), Path: "http/cves/second.yaml", SHA256: strings.Repeat("2", 64)}
	second.Nuclei = first.Nuclei
	selection, err := Select([]rulelib.Rule{first, second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selection.Rules) != 1 || selection.Rules[0].ID != first.ID {
		t.Fatalf("deduplicated rules=%v", ruleIDs(selection.Rules))
	}
	var duplicate *Decision
	for index := range selection.Decisions {
		if selection.Decisions[index].RuleID == second.ID && selection.Decisions[index].Selection == "deduplicated" {
			duplicate = &selection.Decisions[index]
		}
	}
	if duplicate == nil || duplicate.DuplicateOf != first.ID || duplicate.SourcePath != "http/cves/second.yaml" ||
		duplicate.SourceSHA256 != strings.Repeat("2", 64) || duplicate.SourceRevision != strings.Repeat("a", 40) {
		t.Fatalf("duplicate provenance=%+v", duplicate)
	}
	// Explicit selection of the same content also runs once, never twice.
	selection, err = Select([]rulelib.Rule{first, second}, []string{first.ID, second.ID})
	if err != nil || len(selection.Rules) != 1 {
		t.Fatalf("explicit duplicate selection=%v err=%v", ruleIDs(selection.Rules), err)
	}
}

func TestSelectTreatsSameTemplateIDDifferentContentAsConflict(t *testing.T) {
	first := originalRule(t, vulnerabilityTemplate("acme-cve", "Acme issue", "cve-2026-12345"))
	second := originalRule(t, strings.Replace(vulnerabilityTemplate("acme-cve", "Acme issue", "cve-2026-12345"), "root:x:0:0", "root:x:0:0 v2", 1))
	if first.Nuclei.TemplateID != second.Nuclei.TemplateID || first.Nuclei.ContentSHA256 == second.Nuclei.ContentSHA256 {
		t.Fatal("fixture did not produce a content conflict")
	}
	selection, err := Select([]rulelib.Rule{first, second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selection.Rules) != 0 {
		t.Fatalf("conflicting auto rules became executable: %v", ruleIDs(selection.Rules))
	}
	conflicts := 0
	for _, decision := range selection.Decisions {
		if decision.Selection == "conflict" {
			conflicts++
		}
	}
	if conflicts != 2 {
		t.Fatalf("conflict decisions=%+v", selection.Decisions)
	}
	if _, err := Select([]rulelib.Rule{first, second}, []string{first.ID, second.ID}); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("explicit conflict error=%v", err)
	}
	selection, err = Select([]rulelib.Rule{first, second}, []string{second.ID})
	if err != nil || len(selection.Rules) != 1 || selection.Rules[0].ID != second.ID {
		t.Fatalf("explicit single conflict selection=%v err=%v", ruleIDs(selection.Rules), err)
	}
}

func TestSelectRecordsAllSkippedAndClassificationErrors(t *testing.T) {
	unknown := originalRule(t, fixtureTemplate("acme-panel", "Acme panel", "misconfig"))
	mixed := originalRule(t, fixtureTemplate("acme-mixed", "Acme detector", "tech,cve-2026-12345"))
	selection, err := Select([]rulelib.Rule{unknown, mixed}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selection.Rules) != 0 || len(selection.Decisions) != 2 {
		t.Fatalf("all skipped rules=%v decisions=%+v", ruleIDs(selection.Rules), selection.Decisions)
	}
	corrupt := originalRule(t, fixtureTemplate("acme-corrupt", "Acme issue", "cve-2026-12345"))
	corrupt.Template = "not: [valid"
	selection, err = Select([]rulelib.Rule{corrupt}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selection.Rules) != 0 || len(selection.Decisions) != 1 || selection.Decisions[0].Selection != "blocked" {
		t.Fatalf("classification error decisions=%+v", selection.Decisions)
	}
	if !strings.Contains(strings.Join(selection.Decisions[0].Reasons, " "), "capability") {
		t.Fatalf("classification error reason=%+v", selection.Decisions[0])
	}
}

func TestAnnotateCatalogPersistsSharedPurpose(t *testing.T) {
	rule := originalRule(t, fixtureTemplate("acme-panel", "Acme panel", "misconfig"))
	assessment := AnnotateCatalog(&rule)
	if assessment.Class != ClassUnknown || rule.Nuclei.PurposeClass != ClassUnknown || len(rule.Nuclei.PurposeReasons) == 0 {
		t.Fatalf("catalog annotation=%+v metadata=%+v", assessment, rule.Nuclei)
	}
}

func ruleIDs(rules []rulelib.Rule) []string {
	ids := make([]string, len(rules))
	for index := range rules {
		ids[index] = rules[index].ID
	}
	return ids
}

func TestAuditCatalogSeparatesExactNearAndConflicts(t *testing.T) {
	base := fixtureTemplate("acme-shared", "Acme detector", "tech,cve-2026-1111")
	first := originalRule(t, base)
	second := originalRule(t, base)
	second.ID = "zzz-acme-shared-copy"
	first.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("b", 40), Path: "http/technologies/first.yaml", SHA256: strings.Repeat("3", 64)}
	second.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("b", 40), Path: "http/technologies/second.yaml", SHA256: strings.Repeat("4", 64)}
	near := originalRule(t, base+"# formatting only\n")
	near.ID = "zzz-acme-shared-near"
	near.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("b", 40), Path: "http/technologies/near.yaml", SHA256: strings.Repeat("5", 64)}
	conflict := originalRule(t, strings.Replace(fixtureTemplate("acme-shared", "Acme detector", "tech,cve-2026-1111"), "Acme Portal", "Acme Portal v2", 1))
	conflict.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("b", 40), Path: "http/technologies/conflict.yaml", SHA256: strings.Repeat("6", 64)}
	unknown := originalRule(t, fixtureTemplate("acme-panel", "Acme panel", "misconfig"))
	unknown.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("b", 40), Path: "http/misconfiguration/panel.yaml", SHA256: strings.Repeat("7", 64)}
	intrusive := originalRule(t, fixtureTemplate("acme-intrusive", "Acme issue", "cve-2026-2222,intrusive"))
	intrusive.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("b", 40), Path: "http/intrusive/issue.yaml", SHA256: strings.Repeat("8", 64)}
	shared := originalRule(t, fixtureTemplate("acme-other", "Acme other", "cve-2026-1111"))
	shared.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Revision: strings.Repeat("b", 40), Path: "http/cves/other.yaml", SHA256: strings.Repeat("9", 64)}
	rules := []rulelib.Rule{first, second, near, conflict, unknown, intrusive, shared}
	audit := AuditCatalog(rules)
	if audit.Total != len(rules) {
		t.Fatalf("audit total=%+v", audit)
	}
	if audit.Purpose[ClassFingerprint]+audit.Purpose[ClassVulnerability]+audit.Purpose[ClassMixed]+audit.Purpose[ClassUnknown] != len(rules) {
		t.Fatalf("purpose counts=%+v", audit.Purpose)
	}
	if audit.Protocols["http"] != len(rules) || audit.Severities["info"] != len(rules) {
		t.Fatalf("protocol/severity counts=%+v %+v", audit.Protocols, audit.Severities)
	}
	if audit.Risks["intrusive"] != 1 {
		t.Fatalf("risk counts=%+v", audit.Risks)
	}
	if audit.Duplicates.ExactGroups < 1 || audit.Duplicates.ExactRedundant < 1 || audit.Duplicates.NearGroups < 2 {
		t.Fatalf("duplicate stats=%+v", audit.Duplicates)
	}
	if audit.Conflicts.SameTemplateID < 1 || audit.Conflicts.SharedCVE < 1 {
		t.Fatalf("conflict stats=%+v", audit.Conflicts)
	}
	var exact, nearSample, conflictSample, cveSample bool
	for _, sample := range audit.Duplicates.Samples {
		switch sample.Kind {
		case "exact_content":
			exact = exact || (len(sample.Paths) >= 2 && sample.Kept != "")
		case "same_template_id", "normalized_content":
			nearSample = nearSample || len(sample.Paths) >= 2
		}
	}
	for _, sample := range audit.Conflicts.Samples {
		switch sample.Kind {
		case "same_template_id":
			conflictSample = conflictSample || len(sample.Paths) >= 2
		case "shared_cve":
			cveSample = cveSample || sample.CVE == "CVE-2026-1111"
		}
	}
	if !exact || !nearSample || !conflictSample || !cveSample {
		t.Fatalf("missing duplicate/conflict samples exact=%t near=%t conflict=%t cve=%t: %+v %+v",
			exact, nearSample, conflictSample, cveSample, audit.Duplicates.Samples, audit.Conflicts.Samples)
	}
	for _, rule := range rules {
		if rule.Nuclei == nil || rule.Nuclei.PurposeClass == "" {
			t.Fatalf("catalog rule was not annotated: %+v", rule)
		}
	}
}

func TestAuditCatalogClassificationErrorIsNotVulnerability(t *testing.T) {
	broken := originalRule(t, fixtureTemplate("acme-broken", "Acme issue", "cve-2026-12345"))
	broken.Template = "not: [valid"
	broken.Upstream = &rulelib.Upstream{SourceID: "nuclei-templates", Path: "http/cves/broken.yaml"}
	audit := AuditCatalog([]rulelib.Rule{broken})
	if audit.Total != 1 || audit.Purpose[ClassInvalid] != 1 || audit.Purpose[ClassVulnerability] != 0 {
		t.Fatalf("classification error audit=%+v", audit)
	}
}

func TestExecutionRiskCannotBeHiddenByPlatformTags(t *testing.T) {
	rule := originalRule(t, vulnerabilityTemplate("review-risk", "Acme issue", "cve-2026-12345,intrusive"))
	if assessment := Assess(rule); assessment.AutoEligible {
		t.Fatalf("intrusive template was auto-eligible: %+v", assessment)
	}
	rule.Tags = []string{"reviewed"}
	if err := rulelib.Validate(rule); err != nil {
		t.Fatal(err)
	}
	flags := ExecutionRiskFlags(rule)
	found := false
	for _, flag := range flags {
		found = found || flag == "intrusive"
	}
	if !found {
		t.Fatalf("platform tags hid original intrusive risk: %v", flags)
	}
	if assessment := Assess(rule); assessment.AutoEligible {
		t.Fatalf("editable tags enabled auto selection: %+v", assessment)
	}
}

func TestLegacyRiskTagsComeFromTemplate(t *testing.T) {
	rule, err := rulelib.ParseNuclei(vulnerabilityTemplate("review-legacy-risk", "Acme issue", "cve-2026-12345,intrusive"))
	if err != nil {
		t.Fatal(err)
	}
	rule.Enabled = true
	rule.Tags = nil
	flags := ExecutionRiskFlags(rule)
	found := false
	for _, flag := range flags {
		found = found || flag == "intrusive"
	}
	if !found {
		t.Fatalf("legacy template risk was hidden: %v", flags)
	}
	assessment := Assess(rule)
	if assessment.TemplateID != rule.ID || assessment.AutoEligible || assessment.Blocked {
		t.Fatalf("legacy assessment=%+v", assessment)
	}
}

func TestSelectDistinctLegacyTemplateIDs(t *testing.T) {
	var rules []rulelib.Rule
	for _, id := range []string{"review-legacy-a", "review-legacy-b"} {
		rule, err := rulelib.ParseNuclei(vulnerabilityTemplate(id, "Acme issue", "cve-2026-12345"))
		if err != nil {
			t.Fatal(err)
		}
		rule.Enabled = true
		rules = append(rules, rule)
	}
	auto, err := Select(append([]rulelib.Rule(nil), rules...), nil)
	if err != nil || len(auto.Rules) != 2 {
		t.Fatalf("auto legacy rules=%v err=%v decisions=%+v", ruleIDs(auto.Rules), err, auto.Decisions)
	}
	for _, decision := range auto.Decisions {
		if decision.Selection == "conflict" {
			t.Fatalf("unrelated legacy IDs collided: %+v", decision)
		}
	}
	explicit, err := Select(rules, []string{rules[0].ID, rules[1].ID})
	if err != nil || len(explicit.Rules) != 2 {
		t.Fatalf("explicit legacy rules=%v err=%v", ruleIDs(explicit.Rules), err)
	}
}

func TestSelectConflictsIncludeIneligibleVersions(t *testing.T) {
	a := originalRule(t, vulnerabilityTemplate("review-conflict", "Acme issue", "cve-2026-12345"))
	b := originalRule(t, vulnerabilityTemplate("review-conflict", "Acme issue", "cve-2026-12345,intrusive"))
	selection, err := Select([]rulelib.Rule{a, b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(selection.Rules) != 0 {
		t.Fatalf("auto silently selected a conflicted version: %v", ruleIDs(selection.Rules))
	}
	conflicts := 0
	for _, decision := range selection.Decisions {
		if decision.Selection == "conflict" {
			conflicts++
		}
	}
	if conflicts != 2 {
		t.Fatalf("conflict decisions=%+v", selection.Decisions)
	}
	// Explicit selection may choose exactly one supported version.
	if selection, err = Select([]rulelib.Rule{a, b}, []string{a.ID}); err != nil || len(selection.Rules) != 1 {
		t.Fatalf("explicit single version=%v err=%v", ruleIDs(selection.Rules), err)
	}
	if _, err = Select([]rulelib.Rule{a, b}, []string{a.ID, b.ID}); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("explicit both versions error=%v", err)
	}
}

func TestSelectDuplicateRefersOnlyToRetainedRule(t *testing.T) {
	a := originalRule(t, vulnerabilityTemplate("review-dup-conflict", "Acme issue", "cve-2026-12345"))
	a.ID = "review-a"
	duplicate := a
	duplicate.ID = "review-b"
	b := originalRule(t, strings.Replace(vulnerabilityTemplate("review-dup-conflict", "Acme issue", "cve-2026-12345"), "root:x:0:0", "root:x:0:0 v2", 1))
	b.ID = "review-c"
	selection, err := Select([]rulelib.Rule{a, duplicate, b}, nil)
	if err != nil {
		t.Fatal(err)
	}
	selected := map[string]bool{}
	for _, rule := range selection.Rules {
		selected[rule.ID] = true
	}
	for _, decision := range selection.Decisions {
		if decision.Selection == "deduplicated" && !selected[decision.DuplicateOf] {
			t.Fatalf("duplicate_of points at a non-retained rule: %+v selected=%v", decision, selected)
		}
	}
	// Explicit A/A is deduplicated against a retained A; A/B remains a conflict.
	selection, err = Select([]rulelib.Rule{a, duplicate, b}, []string{a.ID, duplicate.ID})
	if err != nil || len(selection.Rules) != 1 {
		t.Fatalf("explicit duplicate selection=%v err=%v", ruleIDs(selection.Rules), err)
	}
	if _, err = Select([]rulelib.Rule{a, duplicate, b}, []string{a.ID, b.ID}); err == nil {
		t.Fatal("explicit conflicting versions were accepted")
	}
}
