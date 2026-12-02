// Package pocpolicy keeps Nuclei identification intent, execution risk and
// dispatch selection separate. It never changes a matcher or adds exploit
// code: it only decides whether an existing, enabled rule may be selected for
// a scan and records why.
package pocpolicy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"scanplatform/internal/rulelib"
)

const (
	ClassFingerprint   = "fingerprint"
	ClassVulnerability = "vulnerability"
	ClassMixed         = "mixed"
	ClassUnknown       = "unknown"
	ClassInvalid       = "invalid"
)

// Assessment is intentionally independent from execution compatibility. A
// vulnerability purpose does not by itself permit a default scan.
type Assessment struct {
	RuleID             string   `json:"rule_id,omitempty"`
	TemplateID         string   `json:"template_id,omitempty"`
	Class              string   `json:"class,omitempty"`
	Reasons            []string `json:"reasons,omitempty"`
	ExecutionRiskFlags []string `json:"execution_risk_flags,omitempty"`
	AutoEligible       bool     `json:"auto_eligible,omitempty"`
	ExplicitOnly       bool     `json:"explicit_only,omitempty"`
	Blocked            bool     `json:"blocked,omitempty"`
	BlockReason        string   `json:"block_reason,omitempty"`
	Scoped             bool     `json:"scoped,omitempty"`
}

// Decision records the selection outcome for one Nuclei PoC in the run
// snapshot. It is an audit trail, not a replacement for the rule itself.
type Decision struct {
	RuleID             string   `json:"rule_id"`
	RuleRevision       int      `json:"rule_revision,omitempty"`
	RuleSource         string   `json:"rule_source,omitempty"`
	TemplateID         string   `json:"template_id,omitempty"`
	Class              string   `json:"class,omitempty"`
	ExecutionRiskFlags []string `json:"execution_risk_flags,omitempty"`
	SourceID           string   `json:"source_id,omitempty"`
	SourceRevision     string   `json:"source_revision,omitempty"`
	SourcePath         string   `json:"source_path,omitempty"`
	SourceSHA256       string   `json:"source_sha256,omitempty"`
	DuplicateOf        string   `json:"duplicate_of,omitempty"`
	Selection          string   `json:"selection"`
	Reasons            []string `json:"reasons,omitempty"`
}

type Selection struct {
	Rules     []rulelib.Rule
	Decisions []Decision
}

var executionRiskTokens = map[string]string{
	"intrusive":           "intrusive",
	"fuzz":                "fuzz",
	"fuzzing":             "fuzz",
	"fuzzer":              "fuzz",
	"headless":            "headless",
	"code":                "code",
	"javascript":          "code",
	"oast":                "oast",
	"interactsh":          "oast",
	"callback":            "oast",
	"out-of-band":         "oast",
	"dos":                 "dos",
	"dos-attack":          "dos",
	"destructive":         "destructive",
	"brute-force":         "bruteforce",
	"bruteforce":          "bruteforce",
	"default-login":       "default-login",
	"default-logins":      "default-login",
	"default-credential":  "default-login",
	"default-credentials": "default-login",
	"credential-stuffing": "credential-stuffing",
	"password-spray":      "password-spray",
	"token-spray":         "token-spray",
	"race":                "race",
	"race-condition":      "race",
	"authenticated":       "authenticated",
	"dast":                "dast",
	"raw":                 "raw",
	"payloads":            "payloads",
	"workflow":            "workflow",
	"workflows":           "workflow",
	"flow":                "workflow",
}

var executionRiskPathSegments = map[string]string{
	"intrusive":           "intrusive",
	"fuzzing":             "fuzz",
	"headless":            "headless",
	"code":                "code",
	"dast":                "dast",
	"default-logins":      "default-login",
	"credential-stuffing": "credential-stuffing",
	"token-spray":         "token-spray",
}

// Classify exposes the shared purpose classifier without execution-policy
// interpretation. Callers must not treat a vulnerability class as permission.
func Classify(rule rulelib.Rule) (rulelib.NucleiPurposeAssessment, error) {
	upstreamPath := ""
	if rule.Upstream != nil {
		upstreamPath = rule.Upstream.Path
	}
	return rulelib.ClassifyNucleiPurpose(upstreamPath, []byte(rule.Template))
}

// AnnotateCatalog stores the shared purpose evidence on a catalog rule. It
// does not run execution checks because catalog entries are never executable.
func AnnotateCatalog(rule *rulelib.Rule) Assessment {
	assessment := Assessment{RuleID: rule.ID, Scoped: true}
	if rule.Nuclei != nil {
		assessment.TemplateID = rule.Nuclei.TemplateID
	}
	purpose, err := Classify(*rule)
	if err != nil {
		assessment.Class = ClassInvalid
		assessment.Reasons = []string{"purpose classification failed: " + err.Error()}
	} else {
		assessment.Class = purpose.Class
		assessment.Reasons = append([]string(nil), purpose.Reasons...)
	}
	assessment.ExecutionRiskFlags = ExecutionRiskFlags(*rule)
	if rule.Nuclei != nil {
		rule.Nuclei.PurposeClass = assessment.Class
		rule.Nuclei.PurposeReasons = append([]string(nil), assessment.Reasons...)
		if err == nil {
			rule.Nuclei.RiskFlags = append([]string(nil), purpose.RiskFlags...)
		} else {
			rule.Nuclei.RiskFlags = nil
		}
	}
	return assessment
}

// Assess classifies one enabled Nuclei PoC and verifies actual execution
// capability. Stored labels are evidence only; the current bytes are checked
// again so an explicit selection cannot bypass capability limits.
func Assess(rule rulelib.Rule) Assessment {
	assessment := Assessment{RuleID: rule.ID}
	if rule.Kind != "poc" || rule.Engine != "nuclei" {
		return assessment
	}
	assessment.Scoped = true
	if rule.Nuclei != nil {
		assessment.TemplateID = rule.Nuclei.TemplateID
		if rule.Nuclei.CatalogOnly {
			return block(assessment, "catalog-only source rule is not executable")
		}
		if rule.Nuclei.RuntimeReason != "" {
			return block(assessment, "runtime is unavailable: "+rule.Nuclei.RuntimeReason)
		}
		switch rule.Nuclei.ExecutionProfile {
		case "", rulelib.NucleiExecutionProfileHTTPBasic:
		case rulelib.NucleiExecutionProfileFingerprint:
			return block(assessment, "fingerprint identification profile is not a PoC execution profile")
		default:
			return block(assessment, "unsupported Nuclei execution profile "+rule.Nuclei.ExecutionProfile)
		}
	}
	if strings.TrimSpace(rule.Template) == "" {
		return block(assessment, "Nuclei template bytes are missing")
	}
	if err := rulelib.Validate(rule); err != nil {
		return block(assessment, "execution capability check failed: "+err.Error())
	}
	purpose, err := Classify(rule)
	if err != nil {
		if rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileHTTPBasic {
			return block(assessment, "purpose classification failed for http-basic-v1: "+err.Error())
		}
		// Legacy normalized templates can contain shapes the original-YAML
		// classifier rejects. Never infer a vulnerability: keep them manual.
		assessment.Class = ClassUnknown
		assessment.Reasons = []string{"purpose classification failed: " + err.Error()}
	} else {
		assessment.Class = purpose.Class
		assessment.Reasons = append([]string(nil), purpose.Reasons...)
	}
	assessment.ExecutionRiskFlags = ExecutionRiskFlags(rule)
	switch {
	case assessment.Class == ClassFingerprint:
		return block(assessment, "fingerprint identification templates cannot run as vulnerability PoCs")
	case assessment.Class == ClassVulnerability && len(assessment.ExecutionRiskFlags) == 0:
		assessment.AutoEligible = true
	case assessment.Class == ClassVulnerability:
		assessment.ExplicitOnly = true
	default:
		assessment.ExplicitOnly = true
	}
	return assessment
}

// Annotate stores shared purpose evidence on an executable rule. Execution
// risk stays a policy decision and is not written into the metadata field used
// for classifier evidence.
func Annotate(rule *rulelib.Rule) Assessment {
	assessment := Assess(*rule)
	if rule.Nuclei != nil && assessment.Scoped {
		metadata := *rule.Nuclei
		metadata.PurposeClass = assessment.Class
		metadata.PurposeReasons = append([]string(nil), assessment.Reasons...)
		if purpose, err := Classify(*rule); err == nil {
			metadata.RiskFlags = append([]string(nil), purpose.RiskFlags...)
		} else {
			metadata.RiskFlags = nil
		}
		rule.Nuclei = &metadata
	}
	return assessment
}

func block(assessment Assessment, reason string) Assessment {
	assessment.Blocked = true
	assessment.BlockReason = reason
	assessment.AutoEligible = false
	assessment.ExplicitOnly = false
	if len(assessment.Reasons) == 0 || assessment.Reasons[len(assessment.Reasons)-1] != reason {
		assessment.Reasons = append(assessment.Reasons, reason)
	}
	return assessment
}

// PolicyNote is a bounded, human-readable policy explanation. It must not be
// used as an authorization decision; Assess recomputes the decision.
func PolicyNote(assessment Assessment) string {
	reasons := make([]string, 0, 4)
	if assessment.Blocked {
		reasons = append(reasons, "blocked: "+assessment.BlockReason)
	}
	if assessment.Class != "" {
		reasons = append(reasons, "purpose="+assessment.Class)
	}
	if len(assessment.ExecutionRiskFlags) != 0 {
		reasons = append(reasons, "execution risk="+strings.Join(assessment.ExecutionRiskFlags, ","))
	}
	if assessment.ExplicitOnly {
		reasons = append(reasons, "explicit selection required")
	}
	if assessment.AutoEligible {
		reasons = append(reasons, "default selection eligible")
	}
	return "policy: " + strings.Join(reasons, "; ")
}

// ExecutionRiskFlags reports actual template capabilities that make a rule
// unsuitable for an unattended default selection. Severity, CVE labels and
// info severity are not risk signals by themselves.
func ExecutionRiskFlags(rule rulelib.Rule) []string {
	found := map[string]bool{}
	values := append([]string(nil), rule.Tags...)
	if len(values) == 0 && rule.Nuclei != nil && len(rule.Nuclei.Info) != 0 {
		values = append(values, infoTags(rule.Nuclei.Info)...)
	}
	if rule.Nuclei != nil {
		values = append(values, rule.Nuclei.Capabilities...)
		values = append(values, rule.Nuclei.Protocols...)
		if rule.Nuclei.Raw {
			found["raw"] = true
		}
	}
	for _, value := range values {
		addRiskToken(found, value)
	}
	if rule.Upstream != nil {
		for _, segment := range strings.Split(strings.ToLower(rule.Upstream.Path), "/") {
			if risk, ok := executionRiskPathSegments[segment]; ok {
				found[risk] = true
			}
		}
	}
	// Actual template content can reveal a callback or request capability even
	// when a source label is missing. This is a marker check, not matching logic.
	lowerTemplate := strings.ToLower(rule.Template)
	for _, marker := range []string{"interactsh", "oast", "callback"} {
		if strings.Contains(lowerTemplate, marker) {
			found["oast"] = true
		}
	}
	flags := make([]string, 0, len(found))
	for flag := range found {
		flags = append(flags, flag)
	}
	sort.Strings(flags)
	return flags
}

func addRiskToken(found map[string]bool, value string) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return
	}
	value = strings.NewReplacer("_", "-", " ", "-").Replace(value)
	if risk, ok := executionRiskTokens[value]; ok {
		found[risk] = true
	}
}

func infoTags(raw json.RawMessage) []string {
	var info map[string]any
	if json.Unmarshal(raw, &info) != nil {
		return nil
	}
	switch tags := info["tags"].(type) {
	case string:
		result := make([]string, 0, 4)
		for _, tag := range strings.Split(tags, ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				result = append(result, tag)
			}
		}
		return result
	case []any:
		result := make([]string, 0, len(tags))
		for _, tag := range tags {
			if text, ok := tag.(string); ok && strings.TrimSpace(text) != "" {
				result = append(result, strings.TrimSpace(text))
			}
		}
		return result
	}
	return nil
}

// Select decides which enabled PoC rules belong in a run snapshot. An empty
// explicit list means automatic selection: only vulnerability-class Nuclei
// rules with no execution risk and product-bound native rules are included.
// Explicit IDs preserve the user's choice for mixed/unknown/risky rules but
// never bypass capability checks or turn a fingerprint template into a PoC.
func Select(rules []rulelib.Rule, explicit []string) (Selection, error) {
	explicitSet := make(map[string]bool, len(explicit))
	for _, id := range explicit {
		id = strings.TrimSpace(id)
		if id == "" || explicitSet[id] {
			return Selection{}, fmt.Errorf("poc_rule_ids must contain unique non-empty ids")
		}
		explicitSet[id] = true
	}
	explicitMode := len(explicitSet) != 0
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	assessments := make(map[string]Assessment, len(rules))
	present := make(map[string]bool, len(rules))
	type candidate struct {
		rule       rulelib.Rule
		assessment Assessment
	}
	candidates := make([]candidate, 0, len(rules))
	for _, rule := range rules {
		if rule.Kind != "poc" {
			continue
		}
		assessment := Assess(rule)
		assessments[rule.ID] = assessment
		present[rule.ID] = true
		if !assessment.Scoped {
			// Native rules keep their existing product-binding behavior.
			if explicitMode {
				if explicitSet[rule.ID] {
					candidates = append(candidates, candidate{rule: rule})
				}
				continue
			}
			if len(rule.AppliesTo) == 0 {
				continue
			}
			candidates = append(candidates, candidate{rule: rule})
			continue
		}
		if explicitMode {
			if !explicitSet[rule.ID] {
				continue
			}
			if assessment.Blocked {
				return Selection{}, fmt.Errorf("poc_rule_ids selected %s: %s", rule.ID, assessment.BlockReason)
			}
			candidates = append(candidates, candidate{rule: rule, assessment: assessment})
			continue
		}
		if assessment.Blocked || !assessment.AutoEligible {
			continue
		}
		candidates = append(candidates, candidate{rule: rule, assessment: assessment})
	}
	if explicitMode {
		for id := range explicitSet {
			if !present[id] {
				return Selection{}, fmt.Errorf("poc_rule_ids contains a missing or disabled PoC rule %s", id)
			}
		}
	}
	// Exact content duplicates are the same logical check. Keep the
	// lexicographically first rule ID and record the redundant entries with
	// their own source provenance.
	byContent := make(map[string][]int)
	for index, item := range candidates {
		if item.assessment.Scoped {
			byContent[contentKey(item.rule)] = append(byContent[contentKey(item.rule)], index)
		}
	}
	contentCanonical := make(map[string]string)
	for key, indexes := range byContent {
		if len(indexes) < 2 {
			continue
		}
		contentCanonical[key] = candidates[indexes[0]].rule.ID
	}
	// A shared template ID with different content is an ambiguous conflict.
	// Automatic selection drops the whole group; explicit selection must pick
	// exactly one version instead of silently scanning an arbitrary one.
	byTemplate := make(map[string][]int)
	for index, item := range candidates {
		if !item.assessment.Scoped {
			continue
		}
		key := strings.ToLower(item.assessment.TemplateID)
		byTemplate[key] = append(byTemplate[key], index)
	}
	conflictGroups := make(map[string][]int)
	for key, indexes := range byTemplate {
		if len(indexes) < 2 {
			continue
		}
		unique := map[string]bool{}
		for _, index := range indexes {
			unique[contentKey(candidates[index].rule)] = true
		}
		if len(unique) > 1 {
			conflictGroups[key] = indexes
		}
	}
	if explicitMode && len(conflictGroups) != 0 {
		for key, indexes := range conflictGroups {
			ids := make([]string, 0, len(indexes))
			for _, index := range indexes {
				ids = append(ids, candidates[index].rule.ID)
			}
			sort.Strings(ids)
			return Selection{}, fmt.Errorf("poc_rule_ids selects conflicting Nuclei template %s with different content: %s; keep one", key, strings.Join(ids, ", "))
		}
	}
	removed := make(map[int]removal)
	for index, item := range candidates {
		if !item.assessment.Scoped {
			continue
		}
		if canonical := contentCanonical[contentKey(item.rule)]; canonical != "" && canonical != item.rule.ID {
			removed[index] = removal{duplicateOf: canonical}
			continue
		}
		if _, conflict := conflictGroups[strings.ToLower(item.assessment.TemplateID)]; conflict {
			removed[index] = removal{conflict: true}
		}
	}
	selection := Selection{Rules: make([]rulelib.Rule, 0, len(candidates)), Decisions: make([]Decision, 0, len(rules))}
	selected := make(map[int]bool)
	for index, item := range candidates {
		if outcome, ok := removed[index]; ok {
			if outcome.duplicateOf != "" {
				decision := decision(item.rule, item.assessment, "deduplicated",
					"identical template content already selected as "+outcome.duplicateOf)
				decision.DuplicateOf = outcome.duplicateOf
				selection.Decisions = append(selection.Decisions, decision)
			} else {
				selection.Decisions = append(selection.Decisions, decision(item.rule, item.assessment, "conflict",
					"another selected rule has the same Nuclei template id with different content"))
			}
			continue
		}
		selected[index] = true
	}
	for index, item := range candidates {
		if !selected[index] {
			continue
		}
		rule := item.rule
		if item.assessment.Scoped {
			Annotate(&rule)
			mode := "auto"
			if explicitMode {
				mode = "explicit"
			}
			reasons := append([]string(nil), item.assessment.Reasons...)
			if explicitMode {
				reasons = append(reasons, "selected by poc_rule_ids")
			}
			selection.Decisions = append(selection.Decisions, decision(rule, item.assessment, mode, strings.Join(reasons, "; ")))
		}
		selection.Rules = append(selection.Rules, rule)
	}
	// Record Nuclei exclusions that were considered but never selected, so an
	// operator can explain why a PoC did not run without guessing.
	for _, rule := range rules {
		if rule.Kind != "poc" || !assessments[rule.ID].Scoped {
			continue
		}
		if _, ok := selectedIndexForRule(selection.Rules, rule.ID); ok {
			continue
		}
		if hasDecision(selection.Decisions, rule.ID) {
			continue
		}
		assessment := assessments[rule.ID]
		mode := "skipped"
		reasons := append([]string(nil), assessment.Reasons...)
		if assessment.Blocked {
			mode = "blocked"
			if len(reasons) == 0 || reasons[len(reasons)-1] != assessment.BlockReason {
				reasons = append(reasons, assessment.BlockReason)
			}
		} else if explicitMode {
			mode = "not_selected"
			reasons = append(reasons, "not listed in poc_rule_ids")
		} else if assessment.ExplicitOnly {
			reasons = append(reasons, "manual selection required")
		}
		selection.Decisions = append(selection.Decisions, decision(rule, assessment, mode, strings.Join(reasons, "; ")))
	}
	sort.Slice(selection.Rules, func(i, j int) bool { return selection.Rules[i].ID < selection.Rules[j].ID })
	sort.Slice(selection.Decisions, func(i, j int) bool {
		if selection.Decisions[i].RuleID == selection.Decisions[j].RuleID {
			return selection.Decisions[i].Selection < selection.Decisions[j].Selection
		}
		return selection.Decisions[i].RuleID < selection.Decisions[j].RuleID
	})
	return selection, nil
}

type removal struct {
	duplicateOf string
	conflict    bool
}

func selectedIndexForRule(rules []rulelib.Rule, id string) (int, bool) {
	for index := range rules {
		if rules[index].ID == id {
			return index, true
		}
	}
	return 0, false
}

func hasDecision(decisions []Decision, id string) bool {
	for _, value := range decisions {
		if value.RuleID == id {
			return true
		}
	}
	return false
}

func decision(rule rulelib.Rule, assessment Assessment, selection, reason string) Decision {
	decision := Decision{RuleID: rule.ID, RuleRevision: rule.Revision, RuleSource: rule.Source,
		TemplateID: assessment.TemplateID, Class: assessment.Class,
		ExecutionRiskFlags: append([]string(nil), assessment.ExecutionRiskFlags...), Selection: selection,
		Reasons: boundedReasons(reason)}
	if rule.Upstream != nil {
		decision.SourceID = rule.Upstream.SourceID
		decision.SourceRevision = rule.Upstream.Revision
		decision.SourcePath = rule.Upstream.Path
		decision.SourceSHA256 = rule.Upstream.SHA256
	}
	return decision
}

func boundedReasons(value string) []string {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if len(value) > 1024 {
		value = value[:1024]
	}
	return []string{value}
}

func contentKey(rule rulelib.Rule) string {
	if rule.Nuclei != nil && rule.Nuclei.ContentSHA256 != "" {
		return strings.ToLower(rule.Nuclei.ContentSHA256)
	}
	sum := sha256.Sum256([]byte(rule.Template))
	return hex.EncodeToString(sum[:])
}
