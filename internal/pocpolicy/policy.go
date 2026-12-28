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

	"gopkg.in/yaml.v3"
	"scanplatform/internal/rulelib"
)

// PurposePolicyVersion identifies the derived purpose/risk evidence contract.
// Bump it if the shared classification semantics change so existing executable
// libraries can be upgraded without recomputing on every list.
const PurposePolicyVersion = "r3-response-exposure-v1"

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
		case "", rulelib.NucleiExecutionProfileHTTPBasic, rulelib.NucleiExecutionProfileTCPBasicV1,
			rulelib.NucleiExecutionProfileSSLBasicV1, rulelib.NucleiExecutionProfileDNSBasicV1:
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
	if assessment.TemplateID == "" {
		if rule.Nuclei == nil {
			// Legacy validation requires parsed template ID == rule ID; use that
			// reliable identity instead of grouping unrelated legacy rules under "".
			assessment.TemplateID = rule.ID
		} else if analysis, err := rulelib.InspectNucleiTemplate([]byte(rule.Template)); err == nil {
			assessment.TemplateID = analysis.TemplateID
		}
	}
	if assessment.TemplateID == "" {
		return block(assessment, "Nuclei template id is missing")
	}
	purpose, err := Classify(rule)
	if err != nil {
		if rule.Nuclei != nil && (rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileHTTPBasic ||
			rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileTCPBasicV1 ||
			rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileSSLBasicV1 ||
			rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileDNSBasicV1) {
			return block(assessment, "purpose classification failed for "+rule.Nuclei.ExecutionProfile+": "+err.Error())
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
	// The validated original Info and template are authoritative. Platform
	// tags are editable display metadata and may only add risk, never replace
	// or hide original intrusive/DoS/default-login/OAST signals.
	values := make([]string, 0, len(rule.Tags)+8)
	if rule.Nuclei != nil {
		values = append(values, infoTags(rule.Nuclei.Info)...)
	}
	values = append(values, templateInfoTags(rule.Template)...)
	values = append(values, rule.Tags...)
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

func templateInfoTags(template string) []string {
	if strings.TrimSpace(template) == "" {
		return nil
	}
	var document struct {
		Info struct {
			Tags any `yaml:"tags"`
		} `yaml:"info"`
	}
	if yaml.Unmarshal([]byte(template), &document) != nil {
		return nil
	}
	return anyTagList(document.Info.Tags)
}

func anyTagList(value any) []string {
	switch tags := value.(type) {
	case string:
		result := make([]string, 0, 4)
		for _, tag := range strings.Split(tags, ",") {
			if tag = strings.TrimSpace(tag); tag != "" {
				result = append(result, tag)
			}
		}
		return result
	case []string:
		return tags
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
type ruleState struct {
	rule       rulelib.Rule
	assessment Assessment
}

// Select decides which enabled PoC rules belong in a run snapshot. Conflicts
// are established on all validated identities before automatic eligibility, so
// a risky or unknown version cannot hide an ambiguous same-ID group. Explicit
// selection may still choose exactly one content version from such a group.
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
	states := make([]ruleState, 0, len(rules))
	present := make(map[string]bool, len(rules))
	for _, rule := range rules {
		if rule.Kind != "poc" {
			continue
		}
		states = append(states, ruleState{rule: rule, assessment: Assess(rule)})
		present[rule.ID] = true
	}
	if explicitMode {
		for id := range explicitSet {
			if !present[id] {
				return Selection{}, fmt.Errorf("poc_rule_ids contains a missing or disabled PoC rule %s", id)
			}
		}
		for _, state := range states {
			if state.assessment.Scoped && explicitSet[state.rule.ID] && state.assessment.Blocked {
				return Selection{}, fmt.Errorf("poc_rule_ids selected %s: %s", state.rule.ID, state.assessment.BlockReason)
			}
		}
	}

	// Conflict identity is based on validated template ID plus content, not on
	// whether the current version happens to be auto-eligible.
	conflict := make(map[int]bool)
	if explicitMode {
		groups := scopedConflictGroups(states, func(index int) bool {
			return explicitSet[states[index].rule.ID]
		})
		for key, indexes := range groups {
			if !multipleContents(states, indexes) {
				continue
			}
			ids := make([]string, 0, len(indexes))
			for _, index := range indexes {
				ids = append(ids, states[index].rule.ID)
			}
			sort.Strings(ids)
			return Selection{}, fmt.Errorf("poc_rule_ids selects conflicting Nuclei template %s with different content: %s; keep one", key, strings.Join(ids, ", "))
		}
	} else {
		for _, indexes := range scopedConflictGroups(states, func(int) bool { return true }) {
			if multipleContents(states, indexes) {
				for _, index := range indexes {
					conflict[index] = true
				}
			}
		}
	}

	candidate := make(map[int]bool, len(states))
	for index, state := range states {
		if !state.assessment.Scoped {
			// Native rules keep their existing product-binding behavior.
			if explicitMode {
				if explicitSet[state.rule.ID] {
					candidate[index] = true
				}
			} else if len(state.rule.AppliesTo) != 0 {
				candidate[index] = true
			}
			continue
		}
		if state.assessment.Blocked {
			continue
		}
		if explicitMode {
			if explicitSet[state.rule.ID] {
				candidate[index] = true
			}
			continue
		}
		if !conflict[index] && state.assessment.AutoEligible {
			candidate[index] = true
		}
	}

	// Exact duplicates are removed only among candidates that survived conflict
	// handling. The first kept candidate is a real retained rule, so
	// duplicate_of can never point at a conflict-removed record.
	canonical := make(map[string]int)
	duplicateOf := make(map[int]int)
	for index, state := range states {
		if !candidate[index] || !state.assessment.Scoped {
			continue
		}
		key := contentKey(state.rule)
		if first, ok := canonical[key]; ok {
			duplicateOf[index] = first
		} else {
			canonical[key] = index
		}
	}

	selection := Selection{Rules: make([]rulelib.Rule, 0, len(states)), Decisions: make([]Decision, 0, len(states))}
	decided := make(map[int]bool, len(states))
	addDecision := func(index int, value Decision) {
		selection.Decisions = append(selection.Decisions, value)
		decided[index] = true
	}
	for index, state := range states {
		if !state.assessment.Scoped {
			if candidate[index] {
				selection.Rules = append(selection.Rules, state.rule)
			}
			continue
		}
		if conflict[index] {
			addDecision(index, decision(state.rule, state.assessment, "conflict",
				"another enabled rule has the same Nuclei template id with different content; automatic selection skipped the whole group"))
			continue
		}
		if first, duplicate := duplicateOf[index]; duplicate {
			value := decision(state.rule, state.assessment, "deduplicated",
				"identical template content already selected as "+states[first].rule.ID)
			value.DuplicateOf = states[first].rule.ID
			addDecision(index, value)
			continue
		}
		if !candidate[index] {
			continue
		}
		rule := state.rule
		Annotate(&rule)
		mode := "auto"
		if explicitMode {
			mode = "explicit"
		}
		reasons := append([]string(nil), state.assessment.Reasons...)
		if explicitMode {
			reasons = append(reasons, "selected by poc_rule_ids")
		}
		addDecision(index, decision(rule, state.assessment, mode, strings.Join(reasons, "; ")))
		selection.Rules = append(selection.Rules, rule)
	}
	for index, state := range states {
		if !state.assessment.Scoped || decided[index] {
			continue
		}
		mode := "skipped"
		reasons := append([]string(nil), state.assessment.Reasons...)
		if state.assessment.Blocked {
			mode = "blocked"
			if len(reasons) == 0 || reasons[len(reasons)-1] != state.assessment.BlockReason {
				reasons = append(reasons, state.assessment.BlockReason)
			}
		} else if explicitMode {
			mode = "not_selected"
			reasons = append(reasons, "not listed in poc_rule_ids")
		} else if state.assessment.ExplicitOnly {
			reasons = append(reasons, "manual selection required")
		}
		addDecision(index, decision(state.rule, state.assessment, mode, strings.Join(reasons, "; ")))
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

func scopedConflictGroups(states []ruleState, allowed func(int) bool) map[string][]int {
	groups := make(map[string][]int)
	for index, state := range states {
		if !state.assessment.Scoped || state.assessment.Blocked || !allowed(index) {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(state.assessment.TemplateID))
		if key == "" {
			continue
		}
		groups[key] = append(groups[key], index)
	}
	return groups
}

func multipleContents(states []ruleState, indexes []int) bool {
	contents := make(map[string]bool, len(indexes))
	for _, index := range indexes {
		contents[contentKey(states[index].rule)] = true
	}
	return len(contents) > 1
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
