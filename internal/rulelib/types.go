package rulelib

import "encoding/json"

type Rule struct {
	ID      string `json:"id" yaml:"id"`
	Kind    string `json:"kind" yaml:"kind"`
	Purpose string `json:"purpose,omitempty" yaml:"purpose,omitempty"`
	// PolicyClass stores derived Nuclei purpose evidence for legacy rules that
	// cannot carry NucleiMetadata. The version and content SHA identify whether
	// the cached value is current; they are display/policy metadata, not an
	// execution grant.
	PolicyClass         string          `json:"policy_class,omitempty" yaml:"policy_class,omitempty"`
	PolicyClassVersion  string          `json:"policy_class_version,omitempty" yaml:"policy_class_version,omitempty"`
	PolicyContentSHA256 string          `json:"policy_content_sha256,omitempty" yaml:"policy_content_sha256,omitempty"`
	PolicySourcePath    string          `json:"policy_source_path,omitempty" yaml:"policy_source_path,omitempty"`
	PolicyInputMD5      string          `json:"policy_input_md5,omitempty" yaml:"policy_input_md5,omitempty"`
	PolicyReasons       []string        `json:"policy_reasons,omitempty" yaml:"policy_reasons,omitempty"`
	PolicyRiskFlags     []string        `json:"policy_risk_flags,omitempty" yaml:"policy_risk_flags,omitempty"`
	Name                string          `json:"name" yaml:"name"`
	Description         string          `json:"description,omitempty" yaml:"description,omitempty"`
	Engine              string          `json:"engine" yaml:"engine"`
	Severity            string          `json:"severity" yaml:"severity"`
	Enabled             bool            `json:"enabled" yaml:"enabled"`
	Builtin             bool            `json:"builtin" yaml:"builtin"`
	Revision            int             `json:"revision" yaml:"revision"`
	Tags                []string        `json:"tags,omitempty" yaml:"tags,omitempty"`
	AppliesTo           []string        `json:"applies_to,omitempty" yaml:"applies_to,omitempty"`
	Verification        *Verification   `json:"verification,omitempty" yaml:"verification,omitempty"`
	Upstream            *Upstream       `json:"upstream,omitempty" yaml:"upstream,omitempty"`
	Nuclei              *NucleiMetadata `json:"nuclei,omitempty" yaml:"nuclei,omitempty"`
	Fingerprint         json.RawMessage `json:"fingerprint,omitempty" yaml:"fingerprint,omitempty"`
	Collection          *HTTPCollection `json:"collection,omitempty" yaml:"collection,omitempty"`
	Source              string          `json:"source,omitempty" yaml:"source,omitempty"`
	Definition          Definition      `json:"definition" yaml:"definition"`
	Template            string          `json:"template,omitempty" yaml:"template,omitempty"`
}

// HTTPCollection is an optional product-confirmation GET, separate from PoC.
// Its complete definition is frozen in the run's HTTP rule snapshot.
type HTTPCollection struct {
	Path               string   `json:"path" yaml:"path"`
	Products           []string `json:"products" yaml:"products"`
	SourceRuleID       string   `json:"source_rule_id,omitempty" yaml:"source_rule_id,omitempty"`
	SourceRuleRevision int      `json:"source_rule_revision,omitempty" yaml:"source_rule_revision,omitempty"`
}

type Upstream struct {
	SourceID string `json:"source_id" yaml:"source_id"`
	Revision string `json:"revision,omitempty" yaml:"revision,omitempty"`
	Path     string `json:"path" yaml:"path"`
	SHA256   string `json:"sha256" yaml:"sha256"`
}

type NucleiMetadata struct {
	PurposeClass   string   `json:"purpose_class,omitempty" yaml:"purpose_class,omitempty"`
	PurposeReasons []string `json:"purpose_reasons,omitempty" yaml:"purpose_reasons,omitempty"`
	RiskFlags      []string `json:"risk_flags,omitempty" yaml:"risk_flags,omitempty"`

	TemplateID            string          `json:"template_id" yaml:"template_id"`
	ExecutionProfile      string          `json:"execution_profile,omitempty" yaml:"execution_profile,omitempty"`
	CompatibleProfile     string          `json:"compatible_profile,omitempty" yaml:"compatible_profile,omitempty"`
	CompatibilityReason   string          `json:"compatibility_reason,omitempty" yaml:"compatibility_reason,omitempty"`
	ContentSHA256         string          `json:"content_sha256,omitempty" yaml:"content_sha256,omitempty"`
	CatalogOnly           bool            `json:"catalog_only,omitempty" yaml:"catalog_only,omitempty"`
	Protocols             []string        `json:"protocols,omitempty" yaml:"protocols,omitempty"`
	Raw                   bool            `json:"raw,omitempty" yaml:"raw,omitempty"`
	Capabilities          []string        `json:"capabilities,omitempty" yaml:"capabilities,omitempty"`
	DefaultDisabledReason string          `json:"default_disabled_reason,omitempty" yaml:"default_disabled_reason,omitempty"`
	Info                  json.RawMessage `json:"info,omitempty" yaml:"info,omitempty"`
	Classification        json.RawMessage `json:"classification,omitempty" yaml:"classification,omitempty"`
	RuntimeReason         string          `json:"runtime_reason,omitempty" yaml:"runtime_reason,omitempty"`
	RequestCount          *int            `json:"request_count" yaml:"request_count"`
}

type Definition struct {
	Service            string    `json:"service,omitempty" yaml:"service,omitempty"`
	Product            string    `json:"product,omitempty" yaml:"product,omitempty"`
	VersionRegex       string    `json:"version_regex,omitempty" yaml:"version_regex,omitempty"`
	VersionPart        string    `json:"version_part,omitempty" yaml:"version_part,omitempty"`
	UseDetectedVersion bool      `json:"use_detected_version,omitempty" yaml:"use_detected_version,omitempty"`
	Condition          string    `json:"condition,omitempty" yaml:"condition,omitempty"`
	Matchers           []Matcher `json:"matchers,omitempty" yaml:"matchers,omitempty"`
	Requests           []Request `json:"requests,omitempty" yaml:"requests,omitempty"`
}

type Matcher struct {
	Part          string   `json:"part" yaml:"part"`
	Type          string   `json:"type" yaml:"type"`
	Words         []string `json:"words,omitempty" yaml:"words,omitempty"`
	Regex         []string `json:"regex,omitempty" yaml:"regex,omitempty"`
	Status        []int    `json:"status,omitempty" yaml:"status,omitempty"`
	Condition     string   `json:"condition,omitempty" yaml:"condition,omitempty"`
	Negative      bool     `json:"negative,omitempty" yaml:"negative,omitempty"`
	CaseSensitive bool     `json:"case_sensitive,omitempty" yaml:"case_sensitive,omitempty"`
}

type Request struct {
	Method    string            `json:"method" yaml:"method"`
	Path      string            `json:"path" yaml:"path"`
	Role      string            `json:"role,omitempty" yaml:"role,omitempty"`
	Headers   map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	Condition string            `json:"condition,omitempty" yaml:"condition,omitempty"`
	Matchers  []Matcher         `json:"matchers" yaml:"matchers"`
}

type Verification struct {
	ID            string    `json:"id" yaml:"id"`
	CVEs          []string  `json:"cves" yaml:"cves"`
	Category      string    `json:"category" yaml:"category"`
	EvidenceLevel string    `json:"evidence_level" yaml:"evidence_level"`
	Summary       string    `json:"summary" yaml:"summary"`
	References    []string  `json:"references,omitempty" yaml:"references,omitempty"`
	SourcePin     SourcePin `json:"source_pin" yaml:"source_pin"`
}

type SourcePin struct {
	SourceID   string `json:"source_id" yaml:"source_id"`
	Repository string `json:"repository" yaml:"repository"`
	Revision   string `json:"revision" yaml:"revision"`
	Path       string `json:"path" yaml:"path"`
	SHA256     string `json:"sha256" yaml:"sha256"`
}

type CheckEvidence struct {
	RequestRaw  string `json:"request_raw"`
	ResponseRaw string `json:"response_raw"`
}

type Input struct {
	Body    string `json:"body,omitempty"`
	Header  string `json:"header,omitempty"`
	Title   string `json:"title,omitempty"`
	Status  int    `json:"status,omitempty"`
	Banner  string `json:"banner,omitempty"`
	Service string `json:"service,omitempty"`
	Product string `json:"product,omitempty"`
	Version string `json:"version,omitempty"`
}

type MatchResult struct {
	Service  string `json:"service,omitempty"`
	Product  string `json:"product,omitempty"`
	Version  string `json:"version,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}
