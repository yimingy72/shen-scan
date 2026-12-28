package rulelib

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"regexp/syntax"
	"strconv"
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

var vulnerabilitySignal = regexp.MustCompile(`(?i)(\bcve\b|\bcwe\b|cve-\d{4}-\d+|cwe-\d+|sql.?injection|remote.code.execution|command.injection|path.traversal|unauthori[sz]ed|default.credentials|default.login|password.spray|credential.stuff|deserializ|\bxxe\b|\bxss\b|\bssrf\b|/etc/passwd|root:.*:0:0|\.git/config|/\.env\b|aws_secret_access_key|private.key-----|interactsh)`)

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
	exposure := safe && mappingNode(root, "flow") == nil
	if httpNode == nil || httpNode.Kind != yaml.SequenceNode || len(httpNode.Content) == 0 {
		safe = false
		identity = false
		exposure = false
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
			anyExposure, allExposure := false, true
			if matchers == nil || len(matchers.Content) == 0 {
				identity = false
				exposure = false
				continue
			}
			for _, m := range matchers.Content {
				marker := matcherRequires(m, func(value, kind string) bool {
					for _, product := range products {
						token := strings.ToLower(strings.ReplaceAll(product, "-", ""))
						if len(token) >= 3 && valueRequiresToken(value, kind, token) {
							return true
						}
					}
					return false
				})
				part := scalarValue(mappingNode(m, "part"))
				proof := (part == "" || part == "body") && matcherRequires(m, exposureValue)
				anyExposure = anyExposure || proof
				allExposure = allExposure && proof
				anyIdentity = anyIdentity || marker
				allIdentity = allIdentity && marker
			}
			blockIdentity, blockExposure := allIdentity, allExposure
			if scalarValue(mappingNode(block, "matchers-condition")) == "and" {
				blockIdentity, blockExposure = anyIdentity, anyExposure
			}
			identity = identity && blockIdentity
			exposure = exposure && blockExposure
		}
	}
	fingerprint := intent && safe && identity
	tcpVulnerability := false
	sslOrDNSCheck := false
	if len(meta.Protocols) == 1 && meta.Protocols[0] == "tcp" {
		if analysis, tcpErr := AnalyzeNucleiOriginal(data); tcpErr == nil && analysis.Metadata.ExecutionProfile == NucleiExecutionProfileTCPBasicV1 {
			if risk {
				tcpVulnerability = true
			}
		}
	}
	if len(meta.Protocols) == 1 && (meta.Protocols[0] == "ssl" || meta.Protocols[0] == "dns") {
		if analysis, protoErr := AnalyzeNucleiOriginal(data); protoErr == nil &&
			(analysis.Metadata.ExecutionProfile == NucleiExecutionProfileSSLBasicV1 ||
				analysis.Metadata.ExecutionProfile == NucleiExecutionProfileDNSBasicV1) {
			sslOrDNSCheck = true
		}
	}
	class := "unknown"
	switch {
	case fingerprint && (risk || exposure):
		class = "mixed"
	case exposure || tcpVulnerability || sslOrDNSCheck:
		class = "vulnerability"
	case fingerprint:
		class = "fingerprint"
	}
	if exposure {
		reasons = append(reasons, "positive response exposure evidence required in every HTTP matching branch")
		risks = append(risks, "response_exposure_evidence")
	} else if tcpVulnerability {
		reasons = append(reasons, "read-only tcp-basic-v1 check with vulnerability intent")
	} else if sslOrDNSCheck {
		reasons = append(reasons, "read-only "+meta.Protocols[0]+"-basic-v1 security configuration check")
	} else if risk {
		reasons = append(reasons, "risk intent/markers alone do not establish vulnerability behavior")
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

// matcherRequires follows the same AND/OR rules as product identification.
// Negative/internal matchers and status-only branches cannot establish evidence.
func matcherRequires(m *yaml.Node, evidence func(value, kind string) bool) bool {
	if strings.EqualFold(scalarValue(mappingNode(m, "negative")), "true") || strings.EqualFold(scalarValue(mappingNode(m, "internal")), "true") {
		return false
	}
	kind := scalarValue(mappingNode(m, "type"))
	field := "words"
	if kind == "regex" {
		field = "regex"
	} else if kind != "word" {
		return false
	}
	values := mappingNode(m, field)
	if values == nil || values.Kind != yaml.SequenceNode || len(values.Content) == 0 {
		return false
	}
	anyValue, allValues := false, true
	for _, value := range values.Content {
		found := evidence(value.Value, kind)
		anyValue, allValues = anyValue || found, allValues && found
	}
	if scalarValue(mappingNode(m, "condition")) == "and" {
		return anyValue
	}
	return allValues
}

func valueRequiresToken(value, kind, token string) bool {
	token = strings.ToLower(strings.ReplaceAll(token, "-", ""))
	if kind == "regex" {
		return regexRequiresProduct(value, token)
	}
	return strings.Contains(strings.ToLower(strings.ReplaceAll(value, "-", "")), token)
}

func exposureValue(value, kind string) bool {
	contains := func(token string) bool { return valueRequiresToken(value, kind, token) }
	// ponytail: recognize only concrete response disclosures, not arbitrary
	// exploit DSL. Other checks retain unknown/mixed and their original bytes.
	return contains("root:") && contains(":0:0") ||
		contains("[core]") && contains("repositoryformatversion") ||
		contains("BEGIN PRIVATE KEY") || contains("BEGIN RSA PRIVATE KEY") ||
		contains("BEGIN EC PRIVATE KEY") || contains("BEGIN OPENSSH PRIVATE KEY")
}

// AnalyzeNucleiFingerprint reuses the existing strict original-YAML validator.
// This profile rejects DSL, raw requests, internal extraction and flows;
// their original bytes and precise rejection reason remain in the catalog.
func AnalyzeNucleiFingerprint(data []byte) (NucleiOriginalAnalysis, error) {
	assessment, err := ClassifyNucleiPurpose("", data)
	if err != nil {
		return NucleiOriginalAnalysis{}, err
	}
	if assessment.Class != "fingerprint" {
		return NucleiOriginalAnalysis{}, fmt.Errorf("Nuclei purpose %s: %s", assessment.Class, strings.Join(assessment.Reasons, "; "))
	}
	validationData, err := fingerprintValidationDocument(data)
	if err != nil {
		return NucleiOriginalAnalysis{}, err
	}
	analysis, err := AnalyzeNucleiOriginal(validationData)
	if err != nil {
		return analysis, fmt.Errorf("fingerprint compatibility: %w", err)
	}
	// Reject shape extensions the shared validator accepts but the selected
	// Neutron executor cannot represent; never advertise unusable templates.
	var doc yaml.Node
	_ = yaml.Unmarshal(data, &doc)
	root := doc.Content[0]
	requests := mappingNode(root, "http")
	if requests == nil {
		requests = mappingNode(root, "requests")
	}
	for _, r := range requests.Content {
		for _, m := range mappingNode(r, "matchers").Content {
			kind := scalarValue(mappingNode(m, "type"))
			field := "words"
			if kind == "regex" {
				field = "regex"
			}
			if kind == "status" {
				field = "status"
			}
			if values := mappingNode(m, field); values == nil || values.Kind != yaml.SequenceNode {
				return analysis, fmt.Errorf("fingerprint compatibility: %s must be a sequence", field)
			}
			if kind != "word" && scalarValue(mappingNode(m, "case-insensitive")) == "true" {
				return analysis, fmt.Errorf("fingerprint compatibility: case-insensitive is only supported on words")
			}
			c := scalarValue(mappingNode(m, "condition"))
			if c != "" && c != "and" && c != "or" {
				return analysis, fmt.Errorf("fingerprint compatibility: condition must be and/or")
			}
		}
	}
	original, err := InspectNucleiTemplate(data)
	if err != nil {
		return analysis, err
	}
	original.ExecutionProfile = NucleiExecutionProfileFingerprint
	digest := sha256.Sum256(data)
	original.ContentSHA256 = hex.EncodeToString(digest[:])
	analysis.Plan.ContentSHA256 = original.ContentSHA256
	analysis.Metadata = original
	analysis.Metadata.PurposeClass = assessment.Class
	analysis.Metadata.PurposeReasons = assessment.Reasons
	analysis.Metadata.RiskFlags = assessment.RiskFlags
	return analysis, nil
}

// ParseNucleiFingerprint imports original identification YAML into the HTTP
// library. It is disabled until explicitly enabled, like other imported rules.
func ParseNucleiFingerprint(content string) (Rule, error) {
	a, err := AnalyzeNucleiFingerprint([]byte(content))
	if err != nil {
		return Rule{}, err
	}
	r := Rule{ID: originalRuleID(a.Plan.TemplateID, a.Plan.ContentSHA256), Kind: "http", Purpose: "discovery", Name: a.Name, Description: a.Description, Engine: "nuclei", Severity: a.Severity, Revision: 1, Tags: a.Tags, Source: "Imported original Nuclei identification YAML", Template: content, Nuclei: &a.Metadata}
	return r, Validate(r)
}

// Validate native Neutron options separately, then reuse the existing basic
// request/matcher validator. Only this temporary validation document is changed;
// execution and storage always use the original source bytes.
func fingerprintValidationDocument(data []byte) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	root := doc.Content[0]
	requests := mappingNode(root, "http")
	if requests == nil {
		requests = mappingNode(root, "requests")
	}
	if requests == nil {
		return nil, fmt.Errorf("fingerprint requires HTTP requests")
	}
	for _, r := range requests.Content {
		remove := map[string]bool{}
		for _, name := range []string{"redirects", "host-redirects", "stop-at-first-match"} {
			if n := mappingNode(r, name); n != nil {
				if n.Tag != "!!bool" {
					return nil, fmt.Errorf("fingerprint %s must be boolean", name)
				}
				remove[name] = true
			}
		}
		if n := mappingNode(r, "max-redirects"); n != nil {
			count, err := strconv.Atoi(n.Value)
			if err != nil || count < 0 || count > 10 {
				return nil, fmt.Errorf("fingerprint max-redirects must be 0..10")
			}
			remove["max-redirects"] = true
		}
		if extractors := mappingNode(r, "extractors"); extractors != nil {
			if extractors.Kind != yaml.SequenceNode || len(extractors.Content) > 32 {
				return nil, fmt.Errorf("fingerprint extractors must be a bounded sequence")
			}
			for _, e := range extractors.Content {
				if e.Kind != yaml.MappingNode {
					return nil, fmt.Errorf("fingerprint extractor must be a mapping")
				}
				for i := 0; i < len(e.Content); i += 2 {
					switch e.Content[i].Value {
					case "type", "part", "name", "regex", "group", "kval":
					default:
						return nil, fmt.Errorf("unsupported fingerprint extractor field %s", e.Content[i].Value)
					}
				}
				kind := scalarValue(mappingNode(e, "type"))
				if kind != "regex" && kind != "kval" {
					return nil, fmt.Errorf("unsupported fingerprint extractor %q", kind)
				}
				values := mappingNode(e, kind)
				if values == nil || values.Kind != yaml.SequenceNode || len(values.Content) == 0 {
					return nil, fmt.Errorf("fingerprint extractor %s requires values", kind)
				}
				if group := mappingNode(e, "group"); group != nil {
					n, err := strconv.Atoi(group.Value)
					if err != nil || n < 0 {
						return nil, fmt.Errorf("invalid fingerprint extractor group")
					}
				}
				for _, v := range values.Content {
					if v.Kind != yaml.ScalarNode || v.Value == "" || strings.Contains(v.Value, "{{") {
						return nil, fmt.Errorf("invalid fingerprint extractor value")
					}
					if kind == "regex" {
						if _, err := regexp.Compile(v.Value); err != nil {
							return nil, fmt.Errorf("fingerprint extractor regex: %w", err)
						}
					}
				}
			}
			remove["extractors"] = true
		}
		kept := make([]*yaml.Node, 0, len(r.Content))
		for i := 0; i < len(r.Content); i += 2 {
			if !remove[r.Content[i].Value] {
				kept = append(kept, r.Content[i], r.Content[i+1])
			}
		}
		r.Content = kept
	}
	return yaml.Marshal(&doc)
}

// A product merely mentioned in a regex alternative/optional group is not
// identification evidence. Prove a literal is required on every accepting branch.
func regexRequiresProduct(pattern, product string) bool {
	r, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return false
	}
	var required func(*syntax.Regexp) bool
	required = func(r *syntax.Regexp) bool {
		switch r.Op {
		case syntax.OpLiteral:
			return strings.Contains(strings.ToLower(strings.ReplaceAll(string(r.Rune), "-", "")), product)
		case syntax.OpConcat:
			for _, s := range r.Sub {
				if required(s) {
					return true
				}
			}
		case syntax.OpAlternate:
			for _, s := range r.Sub {
				if !required(s) {
					return false
				}
			}
			return len(r.Sub) > 0
		case syntax.OpCapture, syntax.OpPlus:
			return required(r.Sub[0])
		case syntax.OpRepeat:
			return r.Min > 0 && required(r.Sub[0])
		}
		return false
	}
	return required(r)
}
