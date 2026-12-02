package rulelib

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

const NucleiExecutionProfileFingerprint = "fingerprint-http-v1"

// NucleiPurposeAssessment is deliberately independent of execution support.
// Unknown and mixed templates stay in the catalog; neither is a vulnerability claim.
type NucleiPurposeAssessment struct {
	RiskFlags []string `json:"risk_flags,omitempty"`
	Class     string   `json:"class"` // fingerprint, vulnerability, mixed, unknown
	Reasons   []string `json:"reasons"`
}

var vulnerabilitySignal = regexp.MustCompile(`(?i)(cve-\d{4}-\d+|cwe-\d+|sql.?injection|remote.code.execution|command.injection|path.traversal|unauthori[sz]ed|default.credentials|default.login|password.spray|credential.stuff|deserializ|\bxxe\b|\bxss\b|\bssrf\b|/etc/passwd|root:.*:0:0|\.git/config|/\.env\b|aws_secret_access_key|private.key-----|interactsh)`)

// ClassifyNucleiPurpose considers intent, request behavior and positive product
// evidence together. A directory or severity alone can never authorize a scan.
func ClassifyNucleiPurpose(filePath string, data []byte) (NucleiPurposeAssessment, error) {
	meta, err := InspectNucleiTemplate(data)
	if err != nil {
		return NucleiPurposeAssessment{}, err
	}
	var doc yaml.Node
	if err = yaml.Unmarshal(data, &doc); err != nil {
		return NucleiPurposeAssessment{}, err
	}
	root := doc.Content[0]
	if err = validateOriginalYAML(root, "$"); err != nil {
		return NucleiPurposeAssessment{}, err
	}
	var info map[string]any
	_ = json.Unmarshal(meta.Info, &info)
	name, _ := info["name"].(string)
	tags := strings.ToLower(fmt.Sprint(info["tags"]))
	location := strings.ToLower(path.Clean(filePath))
	intent := strings.HasPrefix(location, "http/technologies/") || strings.HasPrefix(location, "http/exposed-panels/") || strings.Contains(tags, "tech") || strings.Contains(tags, "panel") || strings.Contains(strings.ToLower(name), "detect")
	risk := vulnerabilitySignal.MatchString(string(meta.Info)) || vulnerabilitySignal.MatchString(location)
	reasons := []string{}
	risks := []string{}
	if risk {
		reasons = append(reasons, "vulnerability intent or classification metadata")
		risks = append(risks, "vulnerability_intent")
	}
	products, _ := originalProducts(mappingNode(mappingNode(root, "info"), "metadata"))
	if len(products) == 0 {
		// A named detector still needs its product literal in every matching branch.
		product := strings.TrimSuffix(strings.TrimSuffix(meta.TemplateID, "-detect"), "-panel")
		if len(product) >= 4 {
			products = []string{product}
		}
	}
	httpNode := mappingNode(root, "http")
	if httpNode == nil {
		httpNode = mappingNode(root, "requests")
	}
	safe, identity := len(meta.Protocols) == 1 && meta.Protocols[0] == "http", true
	if httpNode == nil || httpNode.Kind != yaml.SequenceNode || len(httpNode.Content) == 0 {
		safe = false
		identity = false
	}
	if httpNode != nil {
		for _, block := range httpNode.Content {
			method := scalarValue(mappingNode(block, "method"))
			if method != "" && method != "GET" && method != "HEAD" {
				safe = false
			}
			for _, key := range []string{"body", "raw", "payloads", "fuzzing", "unsafe"} {
				if mappingNode(block, key) != nil {
					safe = false
				}
			}
			requestBytes, _ := nodeJSON(block)
			if vulnerabilitySignal.Match(requestBytes) {
				risk = true
				risks = append(risks, "exploit_or_exposure_marker")
				reasons = append(reasons, "request or matcher tests an exploit/exposure marker")
			}
			matchers := mappingNode(block, "matchers")
			anyIdentity, allIdentity := false, true
			if matchers == nil || len(matchers.Content) == 0 {
				identity = false
				continue
			}
			for _, m := range matchers.Content {
				positive := scalarValue(mappingNode(m, "negative")) != "true"
				kind := scalarValue(mappingNode(m, "type"))
				marker := false
				if positive && (kind == "word" || kind == "regex") {
					values := mappingNode(m, "words")
					if kind == "regex" {
						values = mappingNode(m, "regex")
					}
					anyValue, allValues := false, true
					if values == nil || len(values.Content) == 0 {
						allValues = false
					} else {
						for _, value := range values.Content {
							found := false
							for _, product := range products {
								token := strings.ToLower(strings.ReplaceAll(product, "-", ""))
								text := strings.ToLower(strings.ReplaceAll(value.Value, "-", ""))
								if len(token) >= 3 && strings.Contains(text, token) {
									found = true
								}
							}
							anyValue = anyValue || found
							allValues = allValues && found
						}
					}
					marker = allValues
					if scalarValue(mappingNode(m, "condition")) == "and" {
						marker = anyValue
					}
				}
				anyIdentity = anyIdentity || marker
				allIdentity = allIdentity && marker
			}
			blockIdentity := allIdentity
			if scalarValue(mappingNode(block, "matchers-condition")) == "and" {
				blockIdentity = anyIdentity
			}
			identity = identity && blockIdentity
		}
	}
	fingerprint := intent && safe && identity
	class := "unknown"
	switch {
	case fingerprint && risk:
		class = "mixed"
	case risk:
		class = "vulnerability"
	case fingerprint:
		class = "fingerprint"
	}
	if fingerprint {
		reasons = append(reasons, "read-only HTTP requests and positive product identity required in every matching branch")
	}
	if !safe {
		reasons = append(reasons, "request behavior is outside read-only static HTTP identification")
	}
	if !identity {
		reasons = append(reasons, "product identity is not required in every matching branch")
	}
	if !intent {
		reasons = append(reasons, "no explicit identification intent")
	}
	return NucleiPurposeAssessment{Class: class, Reasons: reasons, RiskFlags: risks}, nil
}

// AnalyzeNucleiFingerprint reuses the existing strict original-YAML validator.
// This profile intentionally rejects DSL, raw requests, extractors and flows;
// their original bytes and precise rejection reason remain in the catalog.
func AnalyzeNucleiFingerprint(data []byte) (NucleiOriginalAnalysis, error) {
	assessment, err := ClassifyNucleiPurpose("", data)
	if err != nil {
		return NucleiOriginalAnalysis{}, err
	}
	if assessment.Class != "fingerprint" {
		return NucleiOriginalAnalysis{}, fmt.Errorf("Nuclei purpose %s: %s", assessment.Class, strings.Join(assessment.Reasons, "; "))
	}
	analysis, err := AnalyzeNucleiOriginal(data)
	if err != nil {
		return analysis, fmt.Errorf("fingerprint compatibility: %w", err)
	}
	analysis.Metadata.ExecutionProfile = NucleiExecutionProfileFingerprint
	analysis.Metadata.PurposeClass = assessment.Class
	analysis.Metadata.PurposeReasons = assessment.Reasons
	analysis.Metadata.RiskFlags = assessment.RiskFlags
	return analysis, nil
}
