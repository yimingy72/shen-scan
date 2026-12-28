package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
	"scanplatform/internal/webevidence"
)

const (
	maxImportedRuleCount   = 10_000
	maxLibraryImportBody   = 32 << 20
	maxRuleBatchCount      = 1000
	currentRuleSeedVersion = 1
)

type ruleSummary struct {
	MatchSummary           string                  `json:"match_summary"`
	ID                     string                  `json:"id"`
	Kind                   string                  `json:"kind"`
	Name                   string                  `json:"name"`
	Description            string                  `json:"description,omitempty"`
	Engine                 string                  `json:"engine"`
	Severity               string                  `json:"severity"`
	Enabled                bool                    `json:"enabled"`
	Builtin                bool                    `json:"builtin"`
	Revision               int                     `json:"revision"`
	Tags                   []string                `json:"tags,omitempty"`
	Source                 string                  `json:"source,omitempty"`
	AppliesTo              []string                `json:"applies_to,omitempty"`
	SourceID               string                  `json:"source_id,omitempty"`
	Purpose                string                  `json:"purpose"`
	VerificationID         string                  `json:"verification_id,omitempty"`
	CVEs                   []string                `json:"cves,omitempty"`
	VerificationCategory   string                  `json:"verification_category,omitempty"`
	EvidenceLevel          string                  `json:"evidence_level,omitempty"`
	Capabilities           []string                `json:"capabilities,omitempty"`
	DefaultDisabledReason  string                  `json:"default_disabled_reason,omitempty"`
	RuntimeReason          string                  `json:"runtime_reason,omitempty"`
	CatalogOnly            bool                    `json:"catalog_only,omitempty"`
	ExecutionProfile       string                  `json:"execution_profile,omitempty"`
	CompatibleProfile      string                  `json:"compatible_profile,omitempty"`
	HTTPBasicCompatible    bool                    `json:"http_basic_compatible"`
	TCPBasicCompatible     bool                    `json:"tcp_basic_compatible"`
	SSLBasicCompatible     bool                    `json:"ssl_basic_compatible"`
	DNSBasicCompatible     bool                    `json:"dns_basic_compatible"`
	Compatible             bool                    `json:"compatible"`
	CompatibilityReason    string                  `json:"compatibility_reason,omitempty"`
	Protocols              []string                `json:"protocols,omitempty"`
	Promoted               bool                    `json:"promoted,omitempty"`
	TemplateID             string                  `json:"template_id,omitempty"`
	ContentSHA256          string                  `json:"content_sha256,omitempty"`
	ExecutionAvailable     bool                    `json:"execution_available"`
	PurposeClass           string                  `json:"purpose_class,omitempty"`
	PurposeReasons         []string                `json:"purpose_reasons,omitempty"`
	PurposeRiskFlags       []string                `json:"purpose_risk_flags,omitempty"`
	ExecutionRiskFlags     []string                `json:"execution_risk_flags,omitempty"`
	AutoRunEligible        bool                    `json:"auto_run_eligible"`
	CatalogSanitizedFields []string                `json:"catalog_sanitized_fields,omitempty"`
	Upstream               *rulelib.Upstream       `json:"upstream,omitempty"`
	Collection             *rulelib.HTTPCollection `json:"collection,omitempty"`
}

type ruleExportLicense struct {
	SourceID    string `json:"source_id"`
	Repository  string `json:"repository"`
	Revision    string `json:"revision"`
	License     string `json:"license"`
	LicenseText string `json:"license_text"`
}

type ruleExportNotice struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

type ruleExportPackage struct {
	Items    []rulelib.Rule      `json:"items"`
	Licenses []ruleExportLicense `json:"licenses"`
	Notices  []ruleExportNotice  `json:"notices"`
}

type ruleSnapshot struct {
	SourceIR                map[string]string           `json:"source_ir_snapshots,omitempty"`
	WebScanOptions          *webevidence.WebScanOptions `json:"web_scan_options,omitempty"`
	BrowserCFFSHA256        string                      `json:"browser_cff_sha256,omitempty"`
	BrowserRulesRequired    *bool                       `json:"browser_rules_required,omitempty"`
	WebBrowserProfile       string                      `json:"web_browser_profile,omitempty"`
	WebExecutionProfile     string                      `json:"web_execution_profile,omitempty"`
	FingerprintBundleSchema string                      `json:"fingerprint_bundle_schema,omitempty"`
	ServiceProfile          string                      `json:"service_profile,omitempty"`
	FingerprintBundle       string                      `json:"fingerprint_bundle,omitempty"`
	WebProfile              string                      `json:"web_profile,omitempty"`
	WebEnrichmentProfile    string                      `json:"web_enrichment_profile,omitempty"`
	HTTP                    []rulelib.Rule              `json:"http"`
	Port                    []rulelib.Rule              `json:"port"`
	POC                     []rulelib.Rule              `json:"poc"`
	POCPolicy               string                      `json:"poc_policy,omitempty"`
	POCDispatchMode         string                      `json:"poc_dispatch_mode,omitempty"`
	ExplicitPOCRuleIDs      []string                    `json:"explicit_poc_rule_ids,omitempty"`
	POCDecisions            []pocpolicy.Decision        `json:"poc_decisions,omitempty"`
}

type executionRule struct {
	Source   string                  `json:"source,omitempty"`
	Nuclei   *rulelib.NucleiMetadata `json:"nuclei,omitempty"`
	Template string                  `json:"template,omitempty"`
	Purpose  string                  `json:"purpose,omitempty"`
	Upstream *rulelib.Upstream       `json:"upstream,omitempty"`

	ID          string                  `json:"id"`
	Kind        string                  `json:"kind"`
	Name        string                  `json:"name"`
	Engine      string                  `json:"engine"`
	Severity    string                  `json:"severity"`
	Enabled     bool                    `json:"enabled"`
	Revision    int                     `json:"revision"`
	Definition  rulelib.Definition      `json:"definition"`
	Fingerprint json.RawMessage         `json:"fingerprint,omitempty"`
	Collection  *rulelib.HTTPCollection `json:"collection,omitempty"`
}

func executionRules(rules []rulelib.Rule) []executionRule {
	result := make([]executionRule, 0, len(rules))
	for _, rule := range rules {
		result = append(result, executionRule{ID: rule.ID, Kind: rule.Kind, Name: rule.Name, Engine: rule.Engine,
			Severity: rule.Severity, Enabled: rule.Enabled, Revision: rule.Revision, Definition: rule.Definition,
			Fingerprint: rule.Fingerprint, Collection: rule.Collection, Nuclei: rule.Nuclei, Source: rule.Source, Template: rule.Template, Purpose: rule.Purpose, Upstream: rule.Upstream})
	}
	return result
}

func loadRuleSnapshot(ctx context.Context, tx pgx.Tx, pocEnabled bool, selected []string) (ruleSnapshot, error) {
	return loadRuleSnapshotWithMode(ctx, tx, pocEnabled, selected, "fingerprint")
}

func loadRuleSnapshotWithMode(ctx context.Context, tx pgx.Tx, pocEnabled bool, selected []string, dispatchMode string) (ruleSnapshot, error) {
	dispatchMode = strings.TrimSpace(dispatchMode)
	if dispatchMode == "" {
		dispatchMode = "fingerprint"
	}
	if dispatchMode != "fingerprint" && dispatchMode != "direct" {
		return ruleSnapshot{}, errors.New("poc_dispatch_mode must be fingerprint or direct")
	}
	explicit := make([]string, 0, len(selected))
	seenExplicit := make(map[string]bool, len(selected))
	for _, id := range selected {
		id = strings.TrimSpace(id)
		if id == "" || seenExplicit[id] {
			return ruleSnapshot{}, errors.New("poc_rule_ids must contain unique non-empty ids")
		}
		seenExplicit[id] = true
		explicit = append(explicit, id)
	}
	if dispatchMode == "direct" {
		if !pocEnabled {
			return ruleSnapshot{}, errors.New("direct poc_dispatch_mode requires poc_enabled")
		}
		if len(explicit) == 0 || len(explicit) > 20 {
			return ruleSnapshot{}, errors.New("direct poc_dispatch_mode requires 1 to 20 poc_rule_ids")
		}
	}
	rows, err := tx.Query(ctx, `SELECT rule FROM rule_library WHERE deleted_at IS NULL AND (rule->>'enabled')::boolean ORDER BY rule->>'kind',id`)
	if err != nil {
		return ruleSnapshot{}, err
	}
	defer rows.Close()
	snapshot := ruleSnapshot{HTTP: []rulelib.Rule{}, Port: []rulelib.Rule{}, POC: []rulelib.Rule{},
		POCPolicy: "fingerprint", POCDispatchMode: dispatchMode, ExplicitPOCRuleIDs: explicit}
	pocCandidates := make([]rulelib.Rule, 0, 64)
	directFound := make(map[string]bool, len(explicit))
	for rows.Next() {
		var raw []byte
		var rule rulelib.Rule
		if err = rows.Scan(&raw); err != nil || json.Unmarshal(raw, &rule) != nil {
			return ruleSnapshot{}, errors.New("invalid stored rule")
		}
		if rule.Nuclei != nil && (rule.Nuclei.CatalogOnly || rule.Nuclei.RuntimeReason != "") {
			// Keep PoC entries available for an explicit, explainable rejection
			// instead of reporting them as a generic missing/disabled rule.
			if rule.Kind == "poc" && pocEnabled {
				if dispatchMode == "direct" && !seenExplicit[rule.ID] {
					continue
				}
				pocCandidates = append(pocCandidates, rule)
				directFound[rule.ID] = true
			}
			continue
		}
		switch rule.Kind {
		case "http":
			if rule.Engine != "nuclei" || rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileFingerprint {
				snapshot.HTTP = append(snapshot.HTTP, rule)
			}
		case "port":
			snapshot.Port = append(snapshot.Port, rule)
		case "poc":
			if pocEnabled {
				if dispatchMode == "direct" && !seenExplicit[rule.ID] {
					continue
				}
				pocCandidates = append(pocCandidates, rule)
				directFound[rule.ID] = true
			}
		}
	}
	if err = rows.Err(); err != nil {
		return ruleSnapshot{}, err
	}
	rows.Close()
	snapshot.SourceIR = map[string]string{}
	refs, err := tx.Query(ctx, `SELECT id,ir_snapshot_id FROM rule_sources WHERE ir_snapshot_id<>'' AND ir_generation=generation ORDER BY id`)
	if err != nil {
		return ruleSnapshot{}, err
	}
	for refs.Next() {
		var id, ref string
		if err = refs.Scan(&id, &ref); err != nil {
			refs.Close()
			return ruleSnapshot{}, err
		}
		snapshot.SourceIR[id] = ref
	}
	refs.Close()
	if err = refs.Err(); err != nil {
		return ruleSnapshot{}, err
	}
	if !pocEnabled {
		if len(explicit) != 0 {
			return ruleSnapshot{}, errors.New("poc_rule_ids requires poc_enabled")
		}
		return snapshot, nil
	}
	if dispatchMode == "direct" {
		missing := make([]string, 0)
		for _, id := range explicit {
			if !directFound[id] {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			libRows, err := tx.Query(ctx, `SELECT rule FROM rule_library WHERE deleted_at IS NULL AND id=ANY($1)`, missing)
			if err != nil {
				return ruleSnapshot{}, err
			}
			for libRows.Next() {
				var raw []byte
				var rule rulelib.Rule
				if err = libRows.Scan(&raw); err != nil || json.Unmarshal(raw, &rule) != nil {
					libRows.Close()
					return ruleSnapshot{}, errors.New("invalid stored rule")
				}
				if rule.Kind != "poc" {
					libRows.Close()
					return ruleSnapshot{}, fmt.Errorf("poc_rule_ids selected non-poc rule %s", rule.ID)
				}
				if rule.Nuclei == nil || (!rule.Nuclei.CatalogOnly && rule.Nuclei.RuntimeReason == "") {
					// Direct scan enables the selected rule only inside the frozen run snapshot.
					rule.Enabled = true
				}
				pocCandidates = append(pocCandidates, rule)
				directFound[rule.ID] = true
			}
			libRows.Close()
			if err = libRows.Err(); err != nil {
				return ruleSnapshot{}, err
			}
		}
		stillMissing := make([]string, 0)
		for _, id := range explicit {
			if !directFound[id] {
				stillMissing = append(stillMissing, id)
			}
		}
		if len(stillMissing) > 0 {
			type catalogRuleEntry struct {
				rule     rulelib.Rule
				revision string
			}
			catRows, err := tx.Query(ctx, `SELECT c.rule, s.revision FROM rule_source_catalog c
				JOIN rule_sources s ON s.id=c.source_id AND s.revision=c.revision AND s.converter_version=c.converter_version
				WHERE c.source_id=$1 AND c.id=ANY($2)`, rulesource.NucleiID, stillMissing)
			if err != nil {
				return ruleSnapshot{}, err
			}
			entries := make([]catalogRuleEntry, 0, len(stillMissing))
			for catRows.Next() {
				var raw []byte
				var revision string
				var rule rulelib.Rule
				if err = catRows.Scan(&raw, &revision); err != nil || json.Unmarshal(raw, &rule) != nil {
					catRows.Close()
					return ruleSnapshot{}, errors.New("invalid catalog rule")
				}
				entries = append(entries, catalogRuleEntry{rule: rule, revision: revision})
			}
			catRows.Close()
			if err = catRows.Err(); err != nil {
				return ruleSnapshot{}, err
			}
			for _, entry := range entries {
				rule := entry.rule
				// catalogRuleJSON strips rule.Template before inserting into rule_source_catalog;
				// restore the original YAML bytes from rule_source_files before validation.
				if rule.Kind == "poc" && rule.Engine == "nuclei" && rule.Template == "" && rule.Upstream != nil && rule.Upstream.Path != "" {
					sourceID := rule.Upstream.SourceID
					if sourceID == "" {
						sourceID = rulesource.NucleiID
					}
					rev := rule.Upstream.Revision
					if rev == "" {
						rev = entry.revision
					}
					var template []byte
					err = tx.QueryRow(ctx, `SELECT data FROM rule_source_files WHERE source_id=$1 AND revision=$2 AND path=$3`,
						sourceID, rev, rule.Upstream.Path).Scan(&template)
					if errors.Is(err, pgx.ErrNoRows) {
						return ruleSnapshot{}, fmt.Errorf("source catalog template file not found: %s", rule.ID)
					}
					if err != nil {
						return ruleSnapshot{}, err
					}
					rule.Template = string(template)
				}
				promoted, err := promoteCatalogRuleForDirectScan(rule)
				if err != nil {
					return ruleSnapshot{}, err
				}
				pocCandidates = append(pocCandidates, promoted)
				directFound[promoted.ID] = true
			}
		}
	}
	selection, err := pocpolicy.Select(pocCandidates, explicit)
	if err != nil {
		return ruleSnapshot{}, err
	}
	snapshot.POC = selection.Rules
	snapshot.POCDecisions = selection.Decisions
	return snapshot, nil
}

func promoteCatalogRuleForDirectScan(rule rulelib.Rule) (rulelib.Rule, error) {
	if rule.Kind != "poc" {
		return rulelib.Rule{}, fmt.Errorf("poc_rule_ids selected non-poc catalog rule %s", rule.ID)
	}
	analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template))
	if err != nil {
		return rulelib.Rule{}, fmt.Errorf("poc_rule_ids selected %s: not compatible with http-basic-v1, tcp-basic-v1, ssl-basic-v1, or dns-basic-v1: %w", rule.ID, err)
	}
	promoted := rule
	promoted.Kind = "poc"
	promoted.Purpose = "check"
	promoted.Engine = "nuclei"
	promoted.Enabled = true
	promoted.Builtin = false
	promoted.Definition = rulelib.Definition{}
	if promoted.Revision < 1 {
		promoted.Revision = 1
	}
	if len(analysis.Products) > 0 {
		promoted.AppliesTo = append([]string(nil), analysis.Products...)
	} else if len(promoted.AppliesTo) == 0 {
		switch analysis.Metadata.ExecutionProfile {
		case rulelib.NucleiExecutionProfileSSLBasicV1:
			promoted.AppliesTo = []string{"tls"}
		case rulelib.NucleiExecutionProfileDNSBasicV1:
			promoted.AppliesTo = []string{"dns"}
		default:
			fallback := "direct-" + promoted.ID
			if len(fallback) > 128 {
				fallback = fallback[:128]
			}
			promoted.AppliesTo = []string{fallback}
		}
	}
	meta := analysis.Metadata
	promoted.Nuclei = &meta
	if err := rulelib.Validate(promoted); err != nil {
		return rulelib.Rule{}, fmt.Errorf("poc_rule_ids selected %s: %w", rule.ID, err)
	}
	if assessment := pocpolicy.Annotate(&promoted); assessment.Blocked {
		return rulelib.Rule{}, fmt.Errorf("poc_rule_ids selected %s: %s", rule.ID, assessment.BlockReason)
	}
	return promoted, nil
}

func attachClaimRules(ctx context.Context, tx pgx.Tx, runID, taskType string, payload json.RawMessage, useRuleSets bool) (json.RawMessage, error) {
	if taskType != "http" && taskType != "service" {
		return payload, nil
	}
	if useRuleSets {
		var hasSnapshot bool
		if err := tx.QueryRow(ctx, `SELECT rules_snapshot IS NOT NULL AND jsonb_typeof(rules_snapshot)='object' FROM runs WHERE id=$1`, runID).Scan(&hasSnapshot); err != nil {
			return nil, err
		}
		if !hasSnapshot {
			return payload, nil
		}
		var value map[string]any
		if err := json.Unmarshal(payload, &value); err != nil {
			return nil, err
		}
		delete(value, "rules")
		delete(value, "poc_rules")
		value["rules_ref"] = runID + ":" + taskType
		return json.Marshal(value)
	}
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT rules_snapshot FROM runs WHERE id=$1`, runID).Scan(&raw); err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return payload, nil
	}
	var snapshot ruleSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return nil, err
	}
	var value map[string]any
	if err := json.Unmarshal(payload, &value); err != nil {
		return nil, err
	}
	if taskType == "service" {
		value["rules"] = executionRules(snapshot.Port)
	} else {
		value["rules"] = executionRules(snapshot.HTTP)
		delete(value, "poc_rules")
	}
	delete(value, "rules_ref")
	return json.Marshal(value)
}

func summarizeRule(rule rulelib.Rule, sourceID string) ruleSummary {
	parts := []string{}
	if rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileHTTPBasic {
		if analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template)); err == nil {
			for _, request := range analysis.Plan.Requests {
				prefix := "{{BaseURL}}"
				if request.Root {
					prefix = "{{RootURL}}"
				}
				parts = append(parts, request.Method+" "+prefix+request.Path)
			}
		}
	} else if rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileTCPBasicV1 {
		if analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template)); err == nil {
			for _, req := range analysis.Plan.TCPRequests {
				host := strings.Join(req.Hosts, ",")
				parts = append(parts, fmt.Sprintf("TCP %s (%d input(s))", host, req.Inputs))
			}
		}
	} else if rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileSSLBasicV1 {
		if analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template)); err == nil {
			for _, req := range analysis.Plan.SSLRequests {
				parts = append(parts, "SSL "+strings.Join(req.Addresses, ","))
			}
		}
	} else if rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileDNSBasicV1 {
		if analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template)); err == nil {
			for _, req := range analysis.Plan.DNSRequests {
				parts = append(parts, fmt.Sprintf("DNS %s %s", req.Type, strings.Join(req.Names, ",")))
			}
		}
	} else if rule.Kind == "poc" {
		for _, request := range rule.Definition.Requests {
			parts = append(parts, request.Method+" "+request.Path)
		}
	} else {
		for _, matcher := range rule.Definition.Matchers {
			values := append(append([]string{}, matcher.Words...), matcher.Regex...)
			if matcher.Type == "status" {
				for _, status := range matcher.Status {
					values = append(values, strconv.Itoa(status))
				}
			}
			prefix := matcher.Part + " · "
			if matcher.Negative {
				prefix += "NOT "
			}
			parts = append(parts, prefix+strings.Join(values, " | "))
		}
	}
	if len(parts) == 0 && len(rule.Fingerprint) != 0 {
		var fingerprint map[string]json.RawMessage
		if json.Unmarshal(rule.Fingerprint, &fingerprint) == nil {
			keys := make([]string, 0, len(fingerprint))
			for key := range fingerprint {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			parts = append(parts, "Wappalyzer app JSON · "+strings.Join(keys, ", "))
		}
	}
	if len(parts) == 0 && rule.Nuclei != nil {
		parts = append(parts, "Nuclei · "+strings.Join(rule.Nuclei.Protocols, ", "))
	}
	summary := []rune(strings.Join(parts, "; "))
	if len(summary) > 180 {
		summary = append(summary[:180], '…')
	}
	item := ruleSummary{MatchSummary: string(summary), ID: rule.ID, Kind: rule.Kind, Name: rule.Name, Description: rule.Description,
		Engine: rule.Engine, Severity: rule.Severity, Enabled: rule.Enabled, Builtin: rule.Builtin,
		Revision: rule.Revision, Tags: rule.Tags, Source: rule.Source, AppliesTo: rule.AppliesTo, SourceID: sourceID,
		Purpose: rulelib.VerificationPurpose(rule), ExecutionAvailable: true, Collection: rule.Collection}
	if rule.Verification != nil {
		item.VerificationID = rule.Verification.ID
		item.CVEs = rule.Verification.CVEs
		item.VerificationCategory = rule.Verification.Category
		item.EvidenceLevel = rule.Verification.EvidenceLevel
	}
	item.Upstream = rule.Upstream
	if rule.Engine == "nuclei" && rule.Kind == "poc" {
		item.ExecutionRiskFlags = pocpolicy.ExecutionRiskFlags(rule)
	}
	if rule.Nuclei != nil {
		item.Capabilities = rule.Nuclei.Capabilities
		item.Protocols = rule.Nuclei.Protocols
		item.DefaultDisabledReason = rule.Nuclei.DefaultDisabledReason
		item.RuntimeReason = rule.Nuclei.RuntimeReason
		item.CatalogOnly = rule.Nuclei.CatalogOnly
		item.ExecutionProfile = rule.Nuclei.ExecutionProfile
		item.TemplateID = rule.Nuclei.TemplateID
		item.ContentSHA256 = rule.Nuclei.ContentSHA256
		item.PurposeClass = rule.Nuclei.PurposeClass
		item.PurposeReasons = rule.Nuclei.PurposeReasons
		item.PurposeRiskFlags = rule.Nuclei.RiskFlags
		if len(item.CVEs) == 0 && len(rule.Nuclei.Classification) > 0 {
			item.CVEs = extractNucleiCVEs(rule.Nuclei.Classification)
		}
		if rule.Engine == "nuclei" && rule.Kind == "poc" {
			profile := rule.Nuclei.ExecutionProfile
			if profile == "" {
				profile = rule.Nuclei.CompatibleProfile
			}
			switch {
			case profile == rulelib.NucleiExecutionProfileHTTPBasic:
				item.CompatibleProfile = rulelib.NucleiExecutionProfileHTTPBasic
				item.HTTPBasicCompatible = true
				item.Compatible = true
				if rule.Nuclei.ExecutionProfile != "" {
					item.CompatibilityReason = "compatible"
				} else {
					item.CompatibilityReason = rule.Nuclei.CompatibilityReason
				}
			case profile == rulelib.NucleiExecutionProfileTCPBasicV1:
				item.CompatibleProfile = rulelib.NucleiExecutionProfileTCPBasicV1
				item.TCPBasicCompatible = true
				item.Compatible = true
				if rule.Nuclei.ExecutionProfile != "" {
					item.CompatibilityReason = "compatible"
				} else {
					item.CompatibilityReason = rule.Nuclei.CompatibilityReason
				}
			case profile == rulelib.NucleiExecutionProfileSSLBasicV1:
				item.CompatibleProfile = rulelib.NucleiExecutionProfileSSLBasicV1
				item.SSLBasicCompatible = true
				item.Compatible = true
				if rule.Nuclei.ExecutionProfile != "" {
					item.CompatibilityReason = "compatible"
				} else {
					item.CompatibilityReason = rule.Nuclei.CompatibilityReason
				}
			case profile == rulelib.NucleiExecutionProfileDNSBasicV1:
				item.CompatibleProfile = rulelib.NucleiExecutionProfileDNSBasicV1
				item.DNSBasicCompatible = true
				item.Compatible = true
				if rule.Nuclei.ExecutionProfile != "" {
					item.CompatibilityReason = "compatible"
				} else {
					item.CompatibilityReason = rule.Nuclei.CompatibilityReason
				}
			case rule.Nuclei.CompatibilityReason != "":
				item.CompatibilityReason = rule.Nuclei.CompatibilityReason
			case rule.Template != "":
				if analysis, err := rulelib.AnalyzeNucleiOriginal([]byte(rule.Template)); err == nil {
					item.CompatibleProfile = analysis.Metadata.ExecutionProfile
					item.HTTPBasicCompatible = analysis.Metadata.ExecutionProfile == rulelib.NucleiExecutionProfileHTTPBasic
					item.TCPBasicCompatible = analysis.Metadata.ExecutionProfile == rulelib.NucleiExecutionProfileTCPBasicV1
					item.SSLBasicCompatible = analysis.Metadata.ExecutionProfile == rulelib.NucleiExecutionProfileSSLBasicV1
					item.DNSBasicCompatible = analysis.Metadata.ExecutionProfile == rulelib.NucleiExecutionProfileDNSBasicV1
					item.Compatible = true
					item.CompatibilityReason = "compatible"
				} else {
					item.CompatibilityReason = err.Error()
				}
			}
		}
		if rule.Engine == "nuclei" && rule.Kind == "poc" && !rule.Nuclei.CatalogOnly && rule.Nuclei.RuntimeReason == "" {
			item.AutoRunEligible = pocpolicy.Assess(rule).AutoEligible
		}
		item.ExecutionAvailable = !rule.Nuclei.CatalogOnly && rule.Nuclei.RuntimeReason == ""
		// Discovery templates have no execution binding; display their upstream
		// product metadata in the isolated catalog without changing stored rules.
		if item.CatalogOnly && len(item.AppliesTo) == 0 {
			var info struct {
				Metadata struct {
					Product json.RawMessage `json:"product"`
				} `json:"metadata"`
			}
			if json.Unmarshal(rule.Nuclei.Info, &info) == nil {
				var product string
				var products []string
				if json.Unmarshal(info.Metadata.Product, &product) == nil {
					products = strings.Split(product, ",")
				} else {
					_ = json.Unmarshal(info.Metadata.Product, &products)
				}
				for _, value := range products {
					if value = strings.TrimSpace(value); value != "" {
						item.AppliesTo = append(item.AppliesTo, value)
					}
				}
			}
		}
	}
	if rule.Engine == "nuclei" && rule.Kind == "poc" {
		switch {
		case purposeMetadataCurrent(rule):
			item.PurposeClass = rule.PolicyClass
			item.PurposeReasons = rule.PolicyReasons
			item.PurposeRiskFlags = rule.PolicyRiskFlags
		case rule.Template != "":
			// Old nonempty labels can be stale after a classifier upgrade.
			// Display the current derivation until the bounded backfill persists it.
			if purpose, err := pocpolicy.Classify(rule); err == nil {
				item.PurposeClass = purpose.Class
				item.PurposeReasons = purpose.Reasons
				item.PurposeRiskFlags = purpose.RiskFlags
			} else if item.PurposeClass == "" {
				item.PurposeClass = rule.PolicyClass
				item.PurposeReasons = rule.PolicyReasons
				item.PurposeRiskFlags = rule.PolicyRiskFlags
			}
		case item.PurposeClass == "":
			item.PurposeClass = rule.PolicyClass
			item.PurposeReasons = rule.PolicyReasons
			item.PurposeRiskFlags = rule.PolicyRiskFlags
		}
		if rule.Nuclei == nil {
			item.AutoRunEligible = pocpolicy.Assess(rule).AutoEligible
			item.ExecutionAvailable = true
		}
	}
	return item
}

func seedRuleLibrary(ctx context.Context, db *pgxpool.Pool) error {
	tx, err := db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	retiredIDs, retiredSources := rulelib.RetiredHTTPSeeds()
	if _, err = tx.Exec(ctx, `UPDATE rule_library AS rules SET deleted_at=now(),updated_at=now()
	 FROM unnest($1::text[],$2::text[]) AS retired(id,source)
	 WHERE rules.id=retired.id AND rules.deleted_at IS NULL
	 AND rules.rule->>'kind'='http' AND rules.rule->>'engine'='native'
	 AND rules.rule->>'builtin'='true' AND COALESCE(rules.rule->>'source','')=retired.source`, retiredIDs, retiredSources); err != nil {
		return fmt.Errorf("retire built-in HTTP rules: %w", err)
	}
	for _, rule := range rulelib.Builtins() {
		if err := rulelib.Validate(rule); err != nil {
			return fmt.Errorf("builtin %s: %w", rule.ID, err)
		}
		raw, err := json.Marshal(rule)
		if err != nil {
			return err
		}
		inserted, err := tx.Exec(ctx, `INSERT INTO rule_library(id,rule,seed_version) VALUES($1,$2,$3) ON CONFLICT(id) DO NOTHING`,
			rule.ID, raw, currentRuleSeedVersion)
		if err != nil {
			return err
		}
		if inserted.RowsAffected() != 0 {
			continue
		}
		var currentRaw []byte
		var deletedAt *time.Time
		var seedVersion int
		if err = tx.QueryRow(ctx, `SELECT rule,deleted_at,seed_version FROM rule_library WHERE id=$1 FOR UPDATE`, rule.ID).Scan(&currentRaw, &deletedAt, &seedVersion); err != nil {
			return err
		}
		if seedVersion >= currentRuleSeedVersion {
			continue
		}
		if deletedAt != nil {
			_, err = tx.Exec(ctx, `UPDATE rule_library SET seed_version=$2 WHERE id=$1`, rule.ID, currentRuleSeedVersion)
			if err != nil {
				return err
			}
			continue
		}
		var current rulelib.Rule
		if json.Unmarshal(currentRaw, &current) != nil {
			return fmt.Errorf("decode stored builtin %s", rule.ID)
		}
		if current.Builtin && current.Kind == "poc" && len(current.AppliesTo) == 0 && len(rule.AppliesTo) != 0 {
			current.AppliesTo = append([]string(nil), rule.AppliesTo...)
			current.Revision++
			if err = rulelib.Validate(current); err != nil {
				return fmt.Errorf("upgrade builtin %s: %w", rule.ID, err)
			}
			currentRaw, _ = json.Marshal(current)
		}
		if _, err = tx.Exec(ctx, `UPDATE rule_library SET rule=$2,seed_version=$3,updated_at=now() WHERE id=$1`,
			rule.ID, currentRaw, currentRuleSeedVersion); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func libraryFilter(value, name string, allowed ...string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value != "" && !contains(allowed, value) {
		return "", fmt.Errorf("invalid %s %q", name, value)
	}
	return value, nil
}

func ruleSourceFilter(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if _, ok := rulesource.SourceByID(value); !ok {
		return "", fmt.Errorf("invalid source_id %q", value)
	}
	return value, nil
}

func (s *Server) listLibrary(w http.ResponseWriter, r *http.Request) {
	limit, offset, err := pagination(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kind, err := libraryFilter(r.URL.Query().Get("kind"), "kind", "http", "port", "poc")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	engine, err := libraryFilter(r.URL.Query().Get("engine"), "engine", "native", "nuclei")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("enabled")))
	if enabled != "" && enabled != "true" && enabled != "false" {
		writeError(w, http.StatusBadRequest, "enabled must be true or false")
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	sourceID, err := ruleSourceFilter(r.URL.Query().Get("source_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	purpose, err := libraryFilter(r.URL.Query().Get("purpose"), "purpose", "discovery", "verification", "check")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	purposeClass, err := libraryFilter(r.URL.Query().Get("purpose_class"), "purpose_class", "fingerprint", "vulnerability", "mixed", "unknown", "invalid")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	severity, err := libraryFilter(r.URL.Query().Get("severity"), "severity", "info", "low", "medium", "high", "critical")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	product := strings.TrimSpace(r.URL.Query().Get("product"))
	compatible, err := libraryFilter(r.URL.Query().Get("compatible"), "compatible", "true", "false")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	executionProfile, err := libraryFilter(r.URL.Query().Get("execution_profile"), "execution_profile",
		rulelib.NucleiExecutionProfileHTTPBasic, rulelib.NucleiExecutionProfileTCPBasicV1,
		rulelib.NucleiExecutionProfileSSLBasicV1, rulelib.NucleiExecutionProfileDNSBasicV1, "native")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	protocol, err := libraryFilter(r.URL.Query().Get("protocol"), "protocol", "http", "tcp", "ssl", "dns", "native")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if purposeClass != "" {
		// Old libraries may predate purpose evidence. Fill it before count and
		// page so the same filter cannot show a total that excludes its own rows.
		if err = backfillNucleiPurpose(r.Context(), s.db); err != nil {
			if errors.Is(err, errPurposeMetadataIncomplete) {
				w.Header().Set("Retry-After", "1")
				writeError(w, http.StatusServiceUnavailable, "rule purpose metadata is still refreshing; retry the request")
				return
			}
			writeError(w, http.StatusInternalServerError, "prepare rule purpose metadata failed")
			return
		}
	}
	if s.db == nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	const filtered = ` FROM rule_library WHERE deleted_at IS NULL AND ($1='' OR rule->>'kind'=$1) AND ($2='' OR rule->>'engine'=$2)
	 AND ($3='' OR rule->>'enabled'=$3) AND ($4='' OR rule::text ILIKE '%'||$4||'%')
	 AND ($5='' OR source_id=$5 OR ($5='nuclei-templates' AND (rule#>>'{upstream,source_id}'='nuclei-templates' OR (rule->>'engine'='nuclei' AND NOT COALESCE((rule->>'builtin')::boolean,false)))))
	 AND ($6='' OR CASE WHEN rule->>'purpose' IN ('verification','check') THEN rule->>'purpose' ELSE 'discovery' END=$6)
	 AND ($7='' OR COALESCE(NULLIF(rule->>'policy_class',''),NULLIF(rule#>>'{nuclei,purpose_class}',''))=$7)
	 AND ($8='' OR lower(COALESCE(rule->>'severity','info'))=$8)
	 AND ($9='' OR COALESCE(rule->'applies_to','[]'::jsonb)::text ILIKE '%'||$9||'%' OR COALESCE(rule->'definition'->>'product','') ILIKE '%'||$9||'%')
	 AND ($10='' OR ($10='true' AND COALESCE(rule#>>'{nuclei,execution_profile}','') IN ('http-basic-v1','tcp-basic-v1','ssl-basic-v1','dns-basic-v1')) OR ($10='false' AND COALESCE(rule#>>'{nuclei,execution_profile}','') NOT IN ('http-basic-v1','tcp-basic-v1','ssl-basic-v1','dns-basic-v1')))
	 AND ($11='' OR ($11='native' AND rule->>'engine'='native') OR ($11<>'native' AND COALESCE(rule#>>'{nuclei,execution_profile}','')=$11))
	 AND ($12='' OR ($12='native' AND rule->>'engine'='native') OR ($12='tcp' AND (COALESCE(rule#>>'{nuclei,execution_profile}','')='tcp-basic-v1' OR COALESCE(rule->'nuclei'->'protocols','[]'::jsonb) ? 'tcp')) OR ($12='ssl' AND (COALESCE(rule#>>'{nuclei,execution_profile}','')='ssl-basic-v1' OR COALESCE(rule->'nuclei'->'protocols','[]'::jsonb) ? 'ssl')) OR ($12='dns' AND (COALESCE(rule#>>'{nuclei,execution_profile}','')='dns-basic-v1' OR COALESCE(rule->'nuclei'->'protocols','[]'::jsonb) ? 'dns')) OR ($12='http' AND (rule->>'engine'='native' OR COALESCE(rule#>>'{nuclei,execution_profile}','')='http-basic-v1' OR COALESCE(rule->'nuclei'->'protocols','[]'::jsonb) ? 'http')))`
	var total int64
	if err = s.db.QueryRow(r.Context(), `SELECT count(*)`+filtered, kind, engine, enabled, query, sourceID, purpose, purposeClass, severity, product, compatible, executionProfile, protocol).Scan(&total); err != nil {
		writeError(w, http.StatusInternalServerError, "load rule library failed")
		return
	}
	rows, err := s.db.Query(r.Context(), `SELECT rule,source_id`+filtered+` ORDER BY rule->>'kind',lower(rule->>'name'),id LIMIT $13 OFFSET $14`, kind, engine, enabled, query, sourceID, purpose, purposeClass, severity, product, compatible, executionProfile, protocol, limit, offset)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule library failed")
		return
	}
	defer rows.Close()
	items := make([]ruleSummary, 0)
	for rows.Next() {
		var raw []byte
		var itemSourceID string
		var rule rulelib.Rule
		if err = rows.Scan(&raw, &itemSourceID); err != nil || json.Unmarshal(raw, &rule) != nil {
			writeError(w, http.StatusInternalServerError, "load rule library failed")
			return
		}
		items = append(items, summarizeRule(rule, itemSourceID))
	}
	if err = rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "load rule library failed")
		return
	}
	counts := map[string]int64{"http": 0, "port": 0, "poc": 0}
	countRows, err := s.db.Query(r.Context(), `SELECT rule->>'kind',count(*) FROM rule_library
		WHERE deleted_at IS NULL GROUP BY rule->>'kind'`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule library failed")
		return
	}
	defer countRows.Close()
	for countRows.Next() {
		var value string
		var count int64
		if err = countRows.Scan(&value, &count); err != nil {
			writeError(w, http.StatusInternalServerError, "load rule library failed")
			return
		}
		counts[value] = count
	}
	if err = countRows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "load rule library failed")
		return
	}
	purposeCounts := map[string]int64{"discovery": 0, "verification": 0, "check": 0}
	purposeRows, err := s.db.Query(r.Context(), `SELECT CASE WHEN rule->>'purpose' IN ('verification','check') THEN rule->>'purpose' ELSE 'discovery' END,count(*)
		FROM rule_library WHERE deleted_at IS NULL AND rule->>'kind'='poc' GROUP BY 1`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule library failed")
		return
	}
	defer purposeRows.Close()
	for purposeRows.Next() {
		var value string
		var count int64
		if err = purposeRows.Scan(&value, &count); err != nil {
			writeError(w, http.StatusInternalServerError, "load rule library failed")
			return
		}
		purposeCounts[value] = count
	}
	if err = purposeRows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "load rule library failed")
		return
	}
	var pocEnabledCount, pocDisabledCount, pocHTTPBasicCount, pocHTTPBasicEnabledCount, pocTCPBasicCount, pocTCPBasicEnabledCount, pocSSLBasicCount, pocSSLBasicEnabledCount, pocDNSBasicCount, pocDNSBasicEnabledCount, pocNativeCount int64
	if err = s.db.QueryRow(r.Context(), `SELECT
		COUNT(*) FILTER (WHERE (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE NOT (rule->>'enabled')::boolean),
		COUNT(*) FILTER (WHERE rule#>>'{nuclei,execution_profile}'='http-basic-v1'),
		COUNT(*) FILTER (WHERE (rule->>'enabled')::boolean AND rule#>>'{nuclei,execution_profile}'='http-basic-v1'),
		COUNT(*) FILTER (WHERE rule#>>'{nuclei,execution_profile}'='tcp-basic-v1'),
		COUNT(*) FILTER (WHERE (rule->>'enabled')::boolean AND rule#>>'{nuclei,execution_profile}'='tcp-basic-v1'),
		COUNT(*) FILTER (WHERE rule#>>'{nuclei,execution_profile}'='ssl-basic-v1'),
		COUNT(*) FILTER (WHERE (rule->>'enabled')::boolean AND rule#>>'{nuclei,execution_profile}'='ssl-basic-v1'),
		COUNT(*) FILTER (WHERE rule#>>'{nuclei,execution_profile}'='dns-basic-v1'),
		COUNT(*) FILTER (WHERE (rule->>'enabled')::boolean AND rule#>>'{nuclei,execution_profile}'='dns-basic-v1'),
		COUNT(*) FILTER (WHERE rule->>'engine'='native')
		FROM rule_library WHERE deleted_at IS NULL AND rule->>'kind'='poc'`).Scan(&pocEnabledCount, &pocDisabledCount, &pocHTTPBasicCount, &pocHTTPBasicEnabledCount, &pocTCPBasicCount, &pocTCPBasicEnabledCount, &pocSSLBasicCount, &pocSSLBasicEnabledCount, &pocDNSBasicCount, &pocDNSBasicEnabledCount, &pocNativeCount); err != nil {
		writeError(w, http.StatusInternalServerError, "load rule library failed")
		return
	}
	pocCounts := map[string]int64{
		"total":              counts["poc"],
		"enabled":            pocEnabledCount,
		"disabled":           pocDisabledCount,
		"http_basic_v1":      pocHTTPBasicCount,
		"http_basic_enabled": pocHTTPBasicEnabledCount,
		"tcp_basic_v1":       pocTCPBasicCount,
		"tcp_basic_enabled":  pocTCPBasicEnabledCount,
		"ssl_basic_v1":       pocSSLBasicCount,
		"ssl_basic_enabled":  pocSSLBasicEnabledCount,
		"dns_basic_v1":       pocDNSBasicCount,
		"dns_basic_enabled":  pocDNSBasicEnabledCount,
		"native":             pocNativeCount,
		"verification":       purposeCounts["verification"],
		"discovery":          purposeCounts["discovery"],
		"check":              purposeCounts["check"],
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total, "counts": counts, "purpose_counts": purposeCounts, "poc_counts": pocCounts})
}

func (s *Server) loadLibraryRule(ctx context.Context, id string) (rulelib.Rule, error) {
	var raw []byte
	var rule rulelib.Rule
	err := s.db.QueryRow(ctx, `SELECT rule FROM rule_library WHERE id=$1 AND deleted_at IS NULL`, id).Scan(&raw)
	if err == nil {
		err = json.Unmarshal(raw, &rule)
	}
	return rule, err
}

func (s *Server) getLibraryRule(w http.ResponseWriter, r *http.Request) {
	rule, err := s.loadLibraryRule(r.Context(), r.PathValue("id"))
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule failed")
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func normalizeNewRule(rule *rulelib.Rule) error {
	rule.Builtin = false
	rule.Revision = 1
	if err := normalizeNucleiDefinition(rule); err != nil {
		return err
	}
	if err := rulelib.Validate(*rule); err != nil {
		return err
	}
	if err := validateRuleRuntimeState(*rule); err != nil {
		return err
	}
	return validateExecutableLibraryRule(*rule)
}

func isSafeNucleiPOCProfile(profile string) bool {
	return profile == rulelib.NucleiExecutionProfileHTTPBasic ||
		profile == rulelib.NucleiExecutionProfileTCPBasicV1 ||
		profile == rulelib.NucleiExecutionProfileSSLBasicV1 ||
		profile == rulelib.NucleiExecutionProfileDNSBasicV1
}

func normalizeNucleiDefinition(rule *rulelib.Rule) error {
	if rule.Engine != "nuclei" {
		return nil
	}
	if rule.Nuclei != nil && rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileFingerprint {
		if rule.Kind != "http" {
			return errors.New("fingerprint-http-v1 rules must use http kind")
		}
		parsed, err := rulelib.ParseNucleiFingerprint(rule.Template)
		if err != nil {
			return err
		}
		// Like http-basic-v1 edits, rederive execution metadata from the new
		// original bytes. Upstream still identifies the unmodified source record;
		// updateLibraryRule records the local revision without altering that source.
		rule.Purpose = parsed.Purpose
		rule.Nuclei = parsed.Nuclei
		// PoC caches are not HTTP fingerprint metadata. In particular, an old
		// policy_class must not shadow the freshly parsed class in library filters.
		rule.PolicyClass = ""
		rule.PolicyClassVersion = ""
		rule.PolicyContentSHA256 = ""
		rule.PolicySourcePath = ""
		rule.PolicyInputMD5 = ""
		rule.PolicyReasons = nil
		rule.PolicyRiskFlags = nil
		if strings.TrimSpace(rule.Name) == "" {
			rule.Name = parsed.Name
		}
		return nil
	}
	requestedProfile := ""
	if rule.Nuclei != nil {
		requestedProfile = strings.TrimSpace(rule.Nuclei.ExecutionProfile)
	}
	if isSafeNucleiPOCProfile(requestedProfile) ||
		(rule.Kind == "poc" && !rule.Builtin && (rule.Nuclei == nil || (!rule.Nuclei.CatalogOnly && rule.Nuclei.RuntimeReason == "" && requestedProfile == ""))) {
		if rule.Kind != "poc" {
			return fmt.Errorf("%s rules must use poc kind", requestedProfile)
		}
		parsed, err := rulelib.ParseNucleiOriginalWithProducts(rule.Template, rule.AppliesTo)
		if err != nil {
			return err
		}
		if requestedProfile != "" && (parsed.Nuclei == nil || parsed.Nuclei.ExecutionProfile != requestedProfile) {
			return fmt.Errorf("template protocol does not match execution_profile %q", requestedProfile)
		}
		if strings.TrimSpace(rule.ID) == "" {
			rule.ID = parsed.ID
		}
		rule.Purpose = "check"
		rule.Nuclei = parsed.Nuclei
		if len(rule.AppliesTo) == 0 {
			rule.AppliesTo = parsed.AppliesTo
		}
		rule.Template = parsed.Template
		if strings.TrimSpace(rule.Name) == "" {
			rule.Name = parsed.Name
		}
		if strings.TrimSpace(rule.Description) == "" {
			rule.Description = parsed.Description
		}
		if strings.TrimSpace(rule.Severity) == "" {
			rule.Severity = parsed.Severity
		}
		if len(rule.Tags) == 0 {
			rule.Tags = parsed.Tags
		}
		assessment := pocpolicy.Annotate(rule)
		if assessment.Blocked {
			return errors.New(assessment.BlockReason)
		}
		rule.PolicyClass = assessment.Class
		rule.PolicyClassVersion = pocpolicy.PurposePolicyVersion
		rule.PolicyContentSHA256 = purposeContentSHA(*rule)
		rule.PolicySourcePath = purposeSourcePath(*rule)
		rule.PolicyInputMD5 = purposeInputMD5(*rule)
		rule.PolicyReasons = append([]string(nil), rule.Nuclei.PurposeReasons...)
		rule.PolicyRiskFlags = append([]string(nil), rule.Nuclei.RiskFlags...)
		if assessment.AutoEligible {
			rule.Nuclei.DefaultDisabledReason = ""
		} else {
			rule.Nuclei.DefaultDisabledReason = pocpolicy.PolicyNote(assessment)
		}
		return nil
	}
	if rule.Nuclei != nil && rule.Nuclei.ExecutionProfile != "" {
		return fmt.Errorf("unsupported nuclei execution profile %q", rule.Nuclei.ExecutionProfile)
	}
	if rule.Nuclei != nil && (rule.Nuclei.CatalogOnly || rule.Nuclei.RuntimeReason != "") {
		return nil
	}
	parsed, err := rulelib.ParseNuclei(rule.Template)
	if err != nil {
		return err
	}
	if parsed.ID != rule.ID {
		return errors.New("nuclei template id does not match rule id")
	}
	rule.Definition = parsed.Definition
	rule.Template = parsed.Template
	if purpose, err := pocpolicy.Classify(*rule); err == nil {
		rule.PolicyClass = purpose.Class
		rule.PolicyClassVersion = pocpolicy.PurposePolicyVersion
		rule.PolicyContentSHA256 = purposeContentSHA(*rule)
		rule.PolicySourcePath = purposeSourcePath(*rule)
		rule.PolicyInputMD5 = purposeInputMD5(*rule)
		rule.PolicyReasons = append([]string(nil), purpose.Reasons...)
		rule.PolicyRiskFlags = append([]string(nil), purpose.RiskFlags...)
	}
	return nil
}

func validateRuleRuntimeState(rule rulelib.Rule) error {
	if rule.Enabled && rule.Nuclei != nil && (rule.Nuclei.CatalogOnly || rule.Nuclei.RuntimeReason != "") {
		return fmt.Errorf("rule cannot be enabled: %s", rule.Nuclei.RuntimeReason)
	}
	return nil
}

func validateExecutableLibraryRule(rule rulelib.Rule) error {
	if rule.Nuclei != nil && rule.Nuclei.CatalogOnly {
		return errors.New("catalog-only source rules cannot be added to the executable library")
	}
	return nil
}

func (s *Server) createLibraryRule(w http.ResponseWriter, r *http.Request) {
	var rule rulelib.Rule
	if err := decodeJSON(w, r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := normalizeNewRule(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, _ := json.Marshal(rule)
	result, err := s.db.Exec(r.Context(), `INSERT INTO rule_library(id,rule,seed_version) VALUES($1,$2,$3) ON CONFLICT(id) DO NOTHING`, rule.ID, raw, currentRuleSeedVersion)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "create rule failed")
		return
	}
	if result.RowsAffected() == 0 {
		writeError(w, http.StatusConflict, "rule id already exists")
		return
	}
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) updateLibraryRule(w http.ResponseWriter, r *http.Request) {
	var request struct {
		rulelib.Rule
		ExpectedRevision int `json:"expected_revision"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.ID != r.PathValue("id") || request.ExpectedRevision < 1 {
		writeError(w, http.StatusBadRequest, "rule id must match path and expected_revision must be positive")
		return
	}
	current, err := s.loadLibraryRule(r.Context(), request.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, http.StatusNotFound, "rule not found")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule failed")
		return
	}
	request.Builtin = current.Builtin
	request.Revision = request.ExpectedRevision + 1
	if err = normalizeNucleiDefinition(&request.Rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err = rulelib.Validate(request.Rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err = validateRuleRuntimeState(request.Rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err = validateExecutableLibraryRule(request.Rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, _ := json.Marshal(request.Rule)
	result, err := s.db.Exec(r.Context(), `UPDATE rule_library SET rule=$1,
		local_modified=CASE WHEN source_id<>'' THEN true ELSE local_modified END,updated_at=now()
		WHERE id=$2 AND deleted_at IS NULL AND (rule->>'revision')::int=$3`, raw, request.ID, request.ExpectedRevision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "update rule failed")
		return
	}
	if result.RowsAffected() == 0 {
		writeError(w, http.StatusConflict, "rule revision conflict")
		return
	}
	writeJSON(w, http.StatusOK, request.Rule)
}

func (s *Server) patchLibraryRule(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Enabled          *bool `json:"enabled"`
		ExpectedRevision int   `json:"expected_revision"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.Enabled == nil || request.ExpectedRevision < 1 {
		writeError(w, http.StatusBadRequest, "enabled and positive expected_revision are required")
		return
	}
	var rowsAffected int64
	if *request.Enabled {
		rule, err := s.loadLibraryRule(r.Context(), r.PathValue("id"))
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "load rule failed")
			return
		}
		rule.Enabled = true
		if err = validateRuleRuntimeState(rule); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		if _, err = refreshRulePurpose(&rule); err != nil {
			writeError(w, http.StatusConflict, "refresh rule purpose metadata: "+err.Error())
			return
		}
		rule.Revision = request.ExpectedRevision + 1
		raw, err := json.Marshal(rule)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encode rule failed")
			return
		}
		result, err := s.db.Exec(r.Context(), `UPDATE rule_library SET rule=$1,
		 enabled_override=CASE WHEN source_id<>'' THEN true ELSE enabled_override END,updated_at=now()
		 WHERE id=$2 AND deleted_at IS NULL AND (rule->>'revision')::int=$3`, raw, r.PathValue("id"), request.ExpectedRevision)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "update rule failed")
			return
		}
		rowsAffected = result.RowsAffected()
	} else {
		result, err := s.db.Exec(r.Context(), `UPDATE rule_library SET rule=jsonb_set(jsonb_set(rule,'{enabled}',to_jsonb($1::boolean)),'{revision}',to_jsonb($2::int)),
		 enabled_override=CASE WHEN source_id<>'' THEN $1 ELSE enabled_override END,updated_at=now()
		 WHERE id=$3 AND deleted_at IS NULL AND (rule->>'revision')::int=$4`, false, request.ExpectedRevision+1, r.PathValue("id"), request.ExpectedRevision)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "update rule failed")
			return
		}
		rowsAffected = result.RowsAffected()
	}
	if rowsAffected == 0 {
		var exists bool
		_ = s.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM rule_library WHERE id=$1 AND deleted_at IS NULL)`, r.PathValue("id")).Scan(&exists)
		if !exists {
			writeError(w, http.StatusNotFound, "rule not found")
		} else {
			writeError(w, http.StatusConflict, "rule revision conflict")
		}
		return
	}
	rule, err := s.loadLibraryRule(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load updated rule failed")
		return
	}
	writeJSON(w, http.StatusOK, rule)
}

func (s *Server) deleteLibraryRule(w http.ResponseWriter, r *http.Request) {
	revision, err := strconv.Atoi(r.URL.Query().Get("expected_revision"))
	if err != nil || revision < 1 {
		writeError(w, http.StatusBadRequest, "positive expected_revision is required")
		return
	}
	result, err := s.db.Exec(r.Context(), `UPDATE rule_library SET deleted_at=now(),updated_at=now()
		WHERE id=$1 AND deleted_at IS NULL AND (rule->>'revision')::int=$2`, r.PathValue("id"), revision)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "delete rule failed")
		return
	}
	if result.RowsAffected() == 0 {
		var exists bool
		if err = s.db.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM rule_library WHERE id=$1 AND deleted_at IS NULL)`, r.PathValue("id")).Scan(&exists); err != nil {
			writeError(w, http.StatusInternalServerError, "delete rule failed")
		} else if exists {
			writeError(w, http.StatusConflict, "rule revision conflict")
		} else {
			writeError(w, http.StatusNotFound, "rule not found")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

type ruleDeleteItem struct {
	ID               string `json:"id"`
	ExpectedRevision int    `json:"expected_revision"`
}

func (s *Server) deleteLibraryRules(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Items []ruleDeleteItem `json:"items"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(request.Items) == 0 || len(request.Items) > maxRuleBatchCount {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("items must contain 1 to %d rules", maxRuleBatchCount))
		return
	}
	ids := make([]string, 0, len(request.Items))
	wanted := make(map[string]int, len(request.Items))
	for _, item := range request.Items {
		item.ID = strings.TrimSpace(item.ID)
		if item.ID == "" || item.ExpectedRevision < 1 {
			writeError(w, http.StatusBadRequest, "each item requires id and positive expected_revision")
			return
		}
		if _, duplicate := wanted[item.ID]; duplicate {
			writeError(w, http.StatusBadRequest, "items contains duplicate rule id "+item.ID)
			return
		}
		wanted[item.ID] = item.ExpectedRevision
		ids = append(ids, item.ID)
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	rows, err := tx.Query(r.Context(), `SELECT id,(rule->>'revision')::int FROM rule_library
		WHERE id=ANY($1) AND deleted_at IS NULL FOR UPDATE`, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "delete rules failed")
		return
	}
	found := make(map[string]int, len(ids))
	for rows.Next() {
		var id string
		var revision int
		if err = rows.Scan(&id, &revision); err != nil {
			rows.Close()
			writeError(w, http.StatusInternalServerError, "delete rules failed")
			return
		}
		found[id] = revision
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "delete rules failed")
		return
	}
	for _, id := range ids {
		revision, ok := found[id]
		if !ok {
			writeError(w, http.StatusNotFound, "rule not found: "+id)
			return
		}
		if revision != wanted[id] {
			writeError(w, http.StatusConflict, "rule revision conflict: "+id)
			return
		}
	}
	result, err := tx.Exec(r.Context(), `UPDATE rule_library SET deleted_at=now(),updated_at=now() WHERE id=ANY($1)`, ids)
	if err != nil || result.RowsAffected() != int64(len(ids)) {
		writeError(w, http.StatusInternalServerError, "delete rules failed")
		return
	}
	if err = tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"deleted_count": len(ids)})
}

func (s *Server) batchEnableLibraryRules(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Items   []ruleDeleteItem `json:"items"`
		Enabled bool             `json:"enabled"`
	}
	if err := decodeJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(request.Items) == 0 || len(request.Items) > maxRuleBatchCount {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("items must contain 1 to %d rules", maxRuleBatchCount))
		return
	}
	ids := make([]string, 0, len(request.Items))
	wanted := make(map[string]int, len(request.Items))
	for _, item := range request.Items {
		item.ID = strings.TrimSpace(item.ID)
		if item.ID == "" || item.ExpectedRevision < 1 {
			writeError(w, http.StatusBadRequest, "each item requires id and positive expected_revision")
			return
		}
		if _, duplicate := wanted[item.ID]; duplicate {
			writeError(w, http.StatusBadRequest, "items contains duplicate rule id "+item.ID)
			return
		}
		wanted[item.ID] = item.ExpectedRevision
		ids = append(ids, item.ID)
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	rows, err := tx.Query(r.Context(), `SELECT id,rule,source_id FROM rule_library WHERE id=ANY($1) AND deleted_at IS NULL FOR UPDATE`, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "batch update rules failed")
		return
	}
	loaded := make(map[string]rulelib.Rule, len(ids))
	sources := make(map[string]string, len(ids))
	for rows.Next() {
		var id, sid string
		var raw []byte
		var rule rulelib.Rule
		if err = rows.Scan(&id, &raw, &sid); err != nil || json.Unmarshal(raw, &rule) != nil {
			rows.Close()
			writeError(w, http.StatusInternalServerError, "batch update rules failed")
			return
		}
		loaded[id] = rule
		sources[id] = sid
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "batch update rules failed")
		return
	}
	updated := make([]ruleSummary, 0, len(ids))
	for _, id := range ids {
		rule, ok := loaded[id]
		if !ok {
			writeError(w, http.StatusNotFound, "rule not found: "+id)
			return
		}
		if rule.Revision != wanted[id] {
			writeError(w, http.StatusConflict, "rule revision conflict: "+id)
			return
		}
		rule.Enabled = request.Enabled
		if request.Enabled {
			if err = validateRuleRuntimeState(rule); err != nil {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			if _, err = refreshRulePurpose(&rule); err != nil {
				writeError(w, http.StatusConflict, "refresh rule purpose metadata: "+err.Error())
				return
			}
		}
		rule.Revision = wanted[id] + 1
		raw, err := json.Marshal(rule)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "encode rule failed")
			return
		}
		if _, err = tx.Exec(r.Context(), `UPDATE rule_library SET rule=$1,
			enabled_override=CASE WHEN source_id<>'' THEN $2 ELSE enabled_override END,updated_at=now()
			WHERE id=$3`, raw, request.Enabled, id); err != nil {
			writeError(w, http.StatusInternalServerError, "batch update rules failed")
			return
		}
		updated = append(updated, summarizeRule(rule, sources[id]))
	}
	if err = tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated_count": len(updated), "items": updated})
}

func extractNucleiCVEs(raw json.RawMessage) []string {
	var classification struct {
		CVEID json.RawMessage `json:"cve-id"`
	}
	if json.Unmarshal(raw, &classification) != nil || len(classification.CVEID) == 0 {
		return nil
	}
	var one string
	var list []string
	if json.Unmarshal(classification.CVEID, &one) == nil {
		list = strings.Split(one, ",")
	} else {
		_ = json.Unmarshal(classification.CVEID, &list)
	}
	out := make([]string, 0, len(list))
	seen := map[string]bool{}
	for _, value := range list {
		value = strings.ToUpper(strings.TrimSpace(value))
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}

func decodeRuleJSON(content string) ([]rulelib.Rule, error) {
	decode := func(dst any) error {
		decoder := json.NewDecoder(bytes.NewReader([]byte(content)))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(dst); err != nil {
			return err
		}
		if err := decoder.Decode(&struct{}{}); err != io.EOF {
			return errors.New("content must contain one JSON value")
		}
		return nil
	}
	var rules []rulelib.Rule
	if err := decode(&rules); err == nil {
		return rules, nil
	}
	var exported ruleExportPackage
	if err := decode(&exported); err == nil {
		return exported.Items, nil
	}
	var rule rulelib.Rule
	if err := decode(&rule); err != nil {
		return nil, err
	}
	return []rulelib.Rule{rule}, nil
}

func (s *Server) importLibrary(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Format           string `json:"format"`
		Content          string `json:"content"`
		ExecutionProfile string `json:"execution_profile,omitempty"`
	}
	if err := decodeJSONLimit(w, r, &request, maxLibraryImportBody); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	request.Format = strings.ToLower(strings.TrimSpace(request.Format))
	request.ExecutionProfile = strings.ToLower(strings.TrimSpace(request.ExecutionProfile))
	var rules []rulelib.Rule
	var err error
	switch request.Format {
	case "json":
		if request.ExecutionProfile != "" {
			writeError(w, http.StatusBadRequest, "execution_profile is only valid for nuclei imports")
			return
		}
		rules, err = decodeRuleJSON(request.Content)
	case "nuclei":
		var rule rulelib.Rule
		switch request.ExecutionProfile {
		case "", "legacy":
			rule, err = rulelib.ParseNuclei(request.Content)
		case rulelib.NucleiExecutionProfileHTTPBasic, rulelib.NucleiExecutionProfileTCPBasicV1,
			rulelib.NucleiExecutionProfileSSLBasicV1, rulelib.NucleiExecutionProfileDNSBasicV1:
			rule, err = rulelib.ParseNucleiOriginal(request.Content)
			if err == nil && (rule.Nuclei == nil || rule.Nuclei.ExecutionProfile != request.ExecutionProfile) {
				err = fmt.Errorf("template protocol does not match execution_profile %q", request.ExecutionProfile)
			}
		case rulelib.NucleiExecutionProfileFingerprint:
			rule, err = rulelib.ParseNucleiFingerprint(request.Content)
		default:
			err = fmt.Errorf("execution_profile must be fingerprint-http-v1, http-basic-v1, tcp-basic-v1, ssl-basic-v1, dns-basic-v1 or legacy")
		}
		rules = []rulelib.Rule{rule}
	default:
		err = errors.New("format must be json or nuclei")
	}
	if err != nil || len(rules) == 0 || len(rules) > maxImportedRuleCount {
		if err == nil {
			err = fmt.Errorf("import must contain 1 to %d rules", maxImportedRuleCount)
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ids := make([]string, 0, len(rules))
	seen := make(map[string]bool)
	for index := range rules {
		rules[index].Enabled = false
		if err = normalizeNewRule(&rules[index]); err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("rule %d: %v", index+1, err))
			return
		}
		if seen[rules[index].ID] {
			writeError(w, http.StatusConflict, "import contains duplicate rule id "+rules[index].ID)
			return
		}
		seen[rules[index].ID] = true
		ids = append(ids, rules[index].ID)
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	defer tx.Rollback(r.Context())
	rows, err := tx.Query(r.Context(), `SELECT id,(rule->>'revision')::int,deleted_at IS NOT NULL FROM rule_library WHERE id=ANY($1) FOR UPDATE`, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "import rules failed")
		return
	}
	type existingRule struct {
		revision int
		deleted  bool
	}
	existing := make(map[string]existingRule, len(ids))
	for rows.Next() {
		var id string
		var state existingRule
		if err = rows.Scan(&id, &state.revision, &state.deleted); err != nil {
			rows.Close()
			writeError(w, http.StatusInternalServerError, "import rules failed")
			return
		}
		existing[id] = state
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "import rules failed")
		return
	}
	for _, rule := range rules {
		if state, ok := existing[rule.ID]; ok && !state.deleted {
			writeError(w, http.StatusConflict, "rule id already exists: "+rule.ID)
			return
		}
	}
	for index := range rules {
		state, restoring := existing[rules[index].ID]
		if restoring {
			rules[index].Revision = state.revision + 1
		}
		raw, _ := json.Marshal(rules[index])
		if restoring {
			_, err = tx.Exec(r.Context(), `UPDATE rule_library SET rule=$2,deleted_at=NULL,seed_version=$3,
				local_modified=CASE WHEN source_id<>'' THEN true ELSE local_modified END,upstream_retired=false,updated_at=now() WHERE id=$1`,
				rules[index].ID, raw, currentRuleSeedVersion)
		} else {
			_, err = tx.Exec(r.Context(), `INSERT INTO rule_library(id,rule,seed_version) VALUES($1,$2,$3)`,
				rules[index].ID, raw, currentRuleSeedVersion)
		}
		if err != nil {
			writeError(w, http.StatusInternalServerError, "import rules failed")
			return
		}
	}
	if err = tx.Commit(r.Context()); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"items": rules, "count": len(rules)})
}

func (s *Server) exportLibrary(w http.ResponseWriter, r *http.Request) {
	kind, err := libraryFilter(r.URL.Query().Get("kind"), "kind", "http", "port", "poc")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	engine, err := libraryFilter(r.URL.Query().Get("engine"), "engine", "native", "nuclei")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	enabled := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("enabled")))
	if enabled != "" && enabled != "true" && enabled != "false" {
		writeError(w, http.StatusBadRequest, "enabled must be true or false")
		return
	}
	ids, err := parseRuleIDs(r.URL.Query().Get("ids"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	sourceID, err := ruleSourceFilter(r.URL.Query().Get("source_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	purpose, err := libraryFilter(r.URL.Query().Get("purpose"), "purpose", "discovery", "verification", "check")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	query := strings.TrimSpace(r.URL.Query().Get("q"))
	rows, err := s.db.Query(r.Context(), `SELECT rule,source_id FROM rule_library WHERE deleted_at IS NULL
		AND ($1='' OR rule->>'kind'=$1) AND ($2='' OR rule->>'engine'=$2) AND ($3='' OR rule->>'enabled'=$3)
		AND ($4='' OR rule::text ILIKE '%'||$4||'%')
		AND ($5='' OR source_id=$5 OR ($5='nuclei-templates' AND (rule#>>'{upstream,source_id}'='nuclei-templates' OR (rule->>'engine'='nuclei' AND NOT COALESCE((rule->>'builtin')::boolean,false)))))
		AND ($6='' OR CASE WHEN rule->>'purpose' IN ('verification','check') THEN rule->>'purpose' ELSE 'discovery' END=$6)
		AND (NOT $7 OR id=ANY($8))
		ORDER BY rule->>'kind',lower(rule->>'name'),id`, kind, engine, enabled, query, sourceID, purpose, len(ids) != 0, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "export rules failed")
		return
	}
	items := make([]rulelib.Rule, 0)
	sourceIDs := make(map[string]bool)
	includeBuiltinNotice := false
	bootstrapNoticeIDs := make(map[string]bool)
	for _, builtin := range rulelib.Builtins() {
		if strings.Contains(strings.ToLower(builtin.Source), "projectdiscovery/wappalyzergo") {
			bootstrapNoticeIDs[builtin.ID] = true
		}
	}
	for _, verification := range rulelib.ReviewedVerifications() {
		bootstrapNoticeIDs[verification.ID] = true
	}
	for rows.Next() {
		var raw []byte
		var itemSourceID string
		var rule rulelib.Rule
		if err = rows.Scan(&raw, &itemSourceID); err != nil || json.Unmarshal(raw, &rule) != nil {
			rows.Close()
			writeError(w, http.StatusInternalServerError, "export rules failed")
			return
		}
		items = append(items, rule)
		if itemSourceID != "" {
			sourceIDs[itemSourceID] = true
		}
		if bootstrapNoticeIDs[rule.ID] {
			includeBuiltinNotice = true
		}
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "export rules failed")
		return
	}
	licenses, err := s.loadExportLicenses(r.Context(), sourceIDs)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "export rule licenses failed")
		return
	}
	notices := make([]ruleExportNotice, 0, 1)
	if includeBuiltinNotice {
		notice := rulelib.ThirdPartyNotices()
		if notice == "" {
			writeError(w, http.StatusInternalServerError, "export rule notices failed")
			return
		}
		notices = append(notices, ruleExportNotice{Name: "internal/rulelib/THIRD_PARTY_NOTICES.md", Text: notice})
	}
	writeJSON(w, http.StatusOK, ruleExportPackage{Items: items, Licenses: licenses, Notices: notices})
}

func (s *Server) loadExportLicenses(ctx context.Context, wanted map[string]bool) ([]ruleExportLicense, error) {
	licenses := make([]ruleExportLicense, 0, len(wanted))
	if len(wanted) == 0 {
		return licenses, nil
	}
	ids := make([]string, 0, len(wanted))
	for id := range wanted {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	rows, err := s.db.Query(ctx, `SELECT id,repository,revision,license,license_text FROM rule_sources WHERE id=ANY($1) ORDER BY id`, ids)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var item ruleExportLicense
		if err = rows.Scan(&item.SourceID, &item.Repository, &item.Revision, &item.License, &item.LicenseText); err != nil {
			rows.Close()
			return nil, err
		}
		if item.Repository == "" || item.Revision == "" || item.License == "" || item.LicenseText == "" {
			rows.Close()
			return nil, errors.New("exported rule source license is incomplete")
		}
		licenses = append(licenses, item)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(licenses) != len(ids) {
		return nil, errors.New("exported rule source metadata is missing")
	}
	return licenses, nil
}

func parseRuleIDs(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxRuleBatchCount {
		return nil, fmt.Errorf("ids must contain at most %d rules", maxRuleBatchCount)
	}
	ids := make([]string, 0, len(parts))
	seen := make(map[string]bool, len(parts))
	for _, id := range parts {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil, errors.New("ids contains an empty rule id")
		}
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (s *Server) listLibraryProducts(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(r.Context(), `SELECT min(btrim(rule->'definition'->>'product')) product FROM rule_library
		WHERE deleted_at IS NULL AND rule->>'kind' IN ('http','port')
		AND COALESCE(btrim(rule->'definition'->>'product'),'')<>''
		GROUP BY lower(btrim(rule->'definition'->>'product')) ORDER BY lower(btrim(rule->'definition'->>'product'))`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load library products failed")
		return
	}
	defer rows.Close()
	items := make([]string, 0)
	for rows.Next() {
		var product string
		if err = rows.Scan(&product); err != nil {
			writeError(w, http.StatusInternalServerError, "load library products failed")
			return
		}
		items = append(items, product)
	}
	if err = rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "load library products failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

type nucleiValidateResponse struct {
	Valid               bool     `json:"valid"`
	Kind                string   `json:"kind,omitempty"`
	ExecutionProfile    string   `json:"execution_profile,omitempty"`
	CompatibleProfile   string   `json:"compatible_profile,omitempty"`
	CompatibilityReason string   `json:"compatibility_reason,omitempty"`
	TemplateID          string   `json:"template_id,omitempty"`
	Name                string   `json:"name,omitempty"`
	Severity            string   `json:"severity,omitempty"`
	Tags                []string `json:"tags,omitempty"`
	Protocols           []string `json:"protocols,omitempty"`
	SuggestedAppliesTo  []string `json:"suggested_applies_to,omitempty"`
	AutoRunEligible     bool     `json:"auto_run_eligible"`
	ExecutionRiskFlags  []string `json:"execution_risk_flags,omitempty"`
	Errors              []string `json:"errors,omitempty"`
}

func (s *Server) validateNucleiYAML(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Template  string   `json:"template"`
		AppliesTo []string `json:"applies_to,omitempty"`
	}
	if err := decodeJSONLimit(w, r, &request, 1<<20); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(request.Template) == "" {
		writeError(w, http.StatusBadRequest, "template is required")
		return
	}
	resp := validateNucleiTemplateDryRun(request.Template, request.AppliesTo)
	writeJSON(w, http.StatusOK, resp)
}

func validateNucleiTemplateDryRun(template string, appliesTo []string) nucleiValidateResponse {
	resp := nucleiValidateResponse{Kind: "poc"}
	meta, inspectErr := rulelib.InspectNucleiTemplate([]byte(template))
	if inspectErr != nil {
		resp.CompatibilityReason = inspectErr.Error()
		resp.Errors = []string{inspectErr.Error()}
		return resp
	}
	resp.TemplateID = meta.TemplateID
	resp.Protocols = meta.Protocols
	var info struct {
		Name     string          `json:"name"`
		Severity string          `json:"severity"`
		Tags     json.RawMessage `json:"tags"`
	}
	if json.Unmarshal(meta.Info, &info) == nil {
		resp.Name = strings.TrimSpace(info.Name)
		resp.Severity = strings.ToLower(strings.TrimSpace(info.Severity))
	}

	analysis, analyzeErr := rulelib.AnalyzeNucleiOriginal([]byte(template))
	if analyzeErr != nil {
		resp.CompatibilityReason = analyzeErr.Error()
		resp.Errors = []string{analyzeErr.Error()}
		return resp
	}
	resp.ExecutionProfile = analysis.Metadata.ExecutionProfile
	resp.CompatibleProfile = analysis.Metadata.ExecutionProfile
	resp.Name = analysis.Name
	resp.Severity = analysis.Severity
	resp.Tags = analysis.Tags
	resp.Protocols = analysis.Metadata.Protocols

	suggested := inferNucleiAppliesTo(analysis.Metadata.ExecutionProfile, analysis.Products, analysis.Tags, "")
	resp.SuggestedAppliesTo = suggested

	effectiveAppliesTo := cleanAppliesToList(appliesTo)
	if len(effectiveAppliesTo) == 0 {
		effectiveAppliesTo = analysis.Products
	}
	if len(effectiveAppliesTo) == 0 && (analysis.Metadata.ExecutionProfile == rulelib.NucleiExecutionProfileSSLBasicV1 || analysis.Metadata.ExecutionProfile == rulelib.NucleiExecutionProfileDNSBasicV1) {
		effectiveAppliesTo = suggested
	}

	rule, parseErr := rulelib.ParseNucleiOriginalWithProducts(template, effectiveAppliesTo)
	if parseErr != nil {
		resp.CompatibilityReason = parseErr.Error()
		resp.Errors = []string{parseErr.Error()}
		return resp
	}
	if valErr := rulelib.Validate(rule); valErr != nil {
		resp.CompatibilityReason = valErr.Error()
		resp.Errors = []string{valErr.Error()}
		return resp
	}
	assessment := pocpolicy.Annotate(&rule)
	resp.ExecutionRiskFlags = assessment.ExecutionRiskFlags
	resp.AutoRunEligible = assessment.AutoEligible
	if assessment.Blocked {
		resp.CompatibilityReason = assessment.BlockReason
		resp.Errors = []string{assessment.BlockReason}
		return resp
	}
	resp.Valid = true
	resp.CompatibilityReason = "compatible"
	return resp
}

var ignoredAppliesToTags = map[string]bool{
	"cve": true, "cwe": true, "http": true, "https": true, "tcp": true, "network": true,
	"ssl": true, "tls": true, "dns": true, "panel": true, "tech": true, "detect": true,
	"exposure": true, "exposed": true, "misconfig": true, "misconfiguration": true, "config": true,
	"intrusive": true, "dos": true, "fuzz": true, "fuzzing": true, "oast": true, "interactsh": true,
	"xss": true, "sqli": true, "rce": true, "lfi": true, "ssrf": true, "xxe": true, "ssti": true,
	"auth-bypass": true, "unauth": true, "default-login": true, "default-logins": true, "bruteforce": true,
	"workflow": true, "workflows": true, "all": true, "any": true, "web": true, "info": true,
	"low": true, "medium": true, "high": true, "critical": true, "iot": true, "cloud": true,
	"devops": true, "disclosure": true, "vuln": true, "vulnerability": true, "verified": true,
	"token-spray": true, "credential-stuffing": true, "osint": true, "takeover": true,
	"subdomain-takeover": true, "passive": true, "safe": true, "ssl-tls": true, "tls-ssl": true,
	"cert": true, "certificate": true, "cves": true, "vulnerabilities": true, "exposures": true,
	"technologies": true, "exposed-panels": true, "dnssec": true,
}

func cleanAppliesToList(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		norm := strings.ToLower(strings.Join(strings.Fields(strings.NewReplacer("_", " ", "-", " ").Replace(v)), " "))
		if v == "" || len(v) > 128 || strings.Contains(v, "*") || norm == "/" || norm == "all" || norm == "any" || norm == "http" || norm == "https" || norm == "web" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, v)
		if len(out) >= 32 {
			break
		}
	}
	return out
}

func inferNucleiAppliesTo(profile string, explicitProducts, tags []string, upstreamPath string) []string {
	if cleaned := cleanAppliesToList(explicitProducts); len(cleaned) > 0 {
		return cleaned
	}
	candidates := make([]string, 0, 4)
	for _, tag := range tags {
		t := strings.TrimSpace(tag)
		lower := strings.ToLower(t)
		if lower == "" || ignoredAppliesToTags[lower] || strings.HasPrefix(lower, "cve-") || strings.HasPrefix(lower, "cve20") || strings.HasPrefix(lower, "cwe-") {
			continue
		}
		candidates = append(candidates, t)
		if len(candidates) >= 3 {
			break
		}
	}
	if cleaned := cleanAppliesToList(candidates); len(cleaned) > 0 {
		return cleaned
	}
	if upstreamPath != "" {
		segments := strings.Split(strings.ToLower(strings.TrimSpace(upstreamPath)), "/")
		for i := len(segments) - 2; i >= 0; i-- {
			seg := strings.TrimSpace(segments[i])
			if seg == "" || ignoredAppliesToTags[seg] || len(seg) == 4 && seg >= "1990" && seg <= "2099" {
				continue
			}
			if cleaned := cleanAppliesToList([]string{seg}); len(cleaned) > 0 {
				return cleaned
			}
		}
	}
	switch profile {
	case rulelib.NucleiExecutionProfileSSLBasicV1:
		return []string{"tls"}
	case rulelib.NucleiExecutionProfileDNSBasicV1:
		return []string{"dns"}
	}
	return nil
}
