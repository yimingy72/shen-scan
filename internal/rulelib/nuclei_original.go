package rulelib

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	// NucleiExecutionProfileHTTPBasic marks rules executed from their original
	// YAML bytes with the narrow HTTP request subset checked below.
	NucleiExecutionProfileHTTPBasic = "http-basic-v1"
	// NucleiExecutionProfileTCPBasicV1 marks rules executed from their original
	// YAML bytes with the narrow, bounded, read-only TCP/Network subset checked below.
	NucleiExecutionProfileTCPBasicV1 = "tcp-basic-v1"
	// NucleiExecutionProfileSSLBasicV1 marks rules executed from their original
	// YAML bytes with the narrow, bounded, read-only SSL/TLS subset checked below.
	NucleiExecutionProfileSSLBasicV1 = "ssl-basic-v1"
	// NucleiExecutionProfileDNSBasicV1 marks rules executed from their original
	// YAML bytes with the narrow, bounded, read-only DNS subset checked below.
	NucleiExecutionProfileDNSBasicV1 = "dns-basic-v1"
	maxOriginalTemplateBytes         = 256 << 10
	maxSSLRequests                   = 2
	maxDNSRequests                   = 3
	maxTCPReadSize                   = 65536
	maxTCPInputSteps                 = 4
	maxTotalTCPInputSteps            = 6
	maxTCPInputDataBytes             = 2048
)

type NucleiOriginalRequest struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Root   bool   `json:"root"`
}

type NucleiOriginalTCPRequest struct {
	Hosts    []string `json:"hosts"`
	TLS      bool     `json:"tls,omitempty"`
	Inputs   int      `json:"inputs"`
	ReadSize int      `json:"read_size,omitempty"`
}

type NucleiOriginalSSLRequest struct {
	Addresses []string `json:"addresses"`
}

type NucleiOriginalDNSRequest struct {
	Names []string `json:"names"`
	Type  string   `json:"type"`
}

type NucleiOriginalPlan struct {
	TemplateID             string                     `json:"template_id"`
	ContentSHA256          string                     `json:"content_sha256"`
	Protocol               string                     `json:"protocol,omitempty"`
	Requests               []NucleiOriginalRequest    `json:"requests,omitempty"`
	TCPRequests            []NucleiOriginalTCPRequest `json:"tcp_requests,omitempty"`
	SSLRequests            []NucleiOriginalSSLRequest `json:"ssl_requests,omitempty"`
	DNSRequests            []NucleiOriginalDNSRequest `json:"dns_requests,omitempty"`
	HasNegativeBodyMatcher bool                       `json:"has_negative_body_matcher,omitempty"`
}

type NucleiOriginalAnalysis struct {
	Metadata    NucleiMetadata
	Plan        NucleiOriginalPlan
	Name        string
	Description string
	Severity    string
	Tags        []string
	Products    []string
}

var nucleiOriginalRootFields = map[string]bool{
	"id": true, "info": true, "http": true, "requests": true,
}

var nucleiOriginalTCPRootFields = map[string]bool{
	"id": true, "info": true, "tcp": true, "network": true,
}

var nucleiOriginalSSLRootFields = map[string]bool{
	"id": true, "info": true, "ssl": true,
}

var nucleiOriginalDNSRootFields = map[string]bool{
	"id": true, "info": true, "dns": true,
}

var nucleiOriginalInfoFields = map[string]bool{
	"name": true, "author": true, "severity": true, "description": true, "tags": true,
	"reference": true, "remediation": true, "metadata": true, "classification": true,
	"impact": true, "solution": true,
}

var nucleiOriginalHTTPFields = map[string]bool{
	"method": true, "path": true, "headers": true, "matchers-condition": true, "matchers": true,
}

var nucleiOriginalTCPFields = map[string]bool{
	"host": true, "inputs": true, "read-size": true, "read-all": true,
	"stop-at-first-match": true, "matchers-condition": true, "matchers": true,
}

var nucleiOriginalTCPInputFields = map[string]bool{
	"data": true, "type": true, "read": true,
}

var nucleiOriginalSSLFields = map[string]bool{
	"address": true, "min_version": true, "min-version": true, "max_version": true, "max-version": true,
	"cipher_suites": true, "cipher-suites": true, "tls_version_enum": true, "tls-version-enum": true,
	"cipher_enum": true, "cipher-enum": true, "stop-at-first-match": true,
	"matchers-condition": true, "matchers": true,
}

var nucleiOriginalDNSFields = map[string]bool{
	"name": true, "type": true, "class": true, "retries": true, "recursion": true,
	"stop-at-first-match": true, "matchers-condition": true, "matchers": true,
}

var allowedDNSRecordTypes = map[string]bool{
	"A": true, "AAAA": true, "CNAME": true, "TXT": true, "MX": true,
	"NS": true, "CAA": true, "SOA": true, "PTR": true, "SRV": true,
}

var allowedSSLMatcherParts = map[string]bool{
	"all": true, "body": true, "raw": true, "data": true,
	"tls_version": true, "cipher": true, "expired": true, "self_signed": true,
	"mismatched": true, "revoked": true, "untrusted": true, "wildcard_certificate": true,
	"subject_cn": true, "subject_an": true, "subject_dn": true, "subject_org": true,
	"issuer_cn": true, "issuer_dn": true, "issuer_org": true,
	"not_before": true, "not_after": true, "serial": true, "jarm": true, "fingerprint_hash": true,
}

var allowedDNSMatcherParts = map[string]bool{
	"all": true, "raw": true, "body": true, "header": true,
	"answer": true, "authority": true, "additional": true, "question": true, "rcode": true,
}

var nucleiOriginalMatcherFields = map[string]bool{
	"type": true, "part": true, "words": true, "regex": true, "status": true,
	"condition": true, "negative": true, "case-insensitive": true,
}

// ParseNucleiOriginal builds an executable PoC rule while retaining the exact
// uploaded YAML bytes. Nuclei, not the platform, evaluates matchers.
func ParseNucleiOriginal(content string) (Rule, error) {
	return ParseNucleiOriginalWithProducts(content, nil)
}

// ParseNucleiOriginalWithProducts builds an executable http-basic-v1 or
// tcp-basic-v1 PoC rule, using explicit product bindings when supplied or
// info.metadata.product from YAML.
func ParseNucleiOriginalWithProducts(content string, products []string) (Rule, error) {
	if len(content) == 0 || len(content) > maxOriginalTemplateBytes {
		return Rule{}, fmt.Errorf("original nuclei template must be 1..%d bytes", maxOriginalTemplateBytes)
	}
	analysis, err := AnalyzeNucleiOriginal([]byte(content))
	if err != nil {
		return Rule{}, err
	}
	appliesTo := analysis.Products
	if len(products) > 0 {
		seen := make(map[string]bool, len(products))
		appliesTo = make([]string, 0, len(products))
		for _, p := range products {
			p = strings.TrimSpace(p)
			norm := normalizeProduct(p)
			if p == "" || norm == "" || seen[norm] {
				continue
			}
			seen[norm] = true
			appliesTo = append(appliesTo, p)
		}
	}
	if len(appliesTo) == 0 && analysis.Metadata.ExecutionProfile != NucleiExecutionProfileSSLBasicV1 && analysis.Metadata.ExecutionProfile != NucleiExecutionProfileDNSBasicV1 {
		return Rule{}, fmt.Errorf("%s requires an explicit product binding (applies_to or info.metadata.product)", analysis.Metadata.ExecutionProfile)
	}
	sourceLabel := "Imported original Nuclei HTTP YAML"
	switch analysis.Metadata.ExecutionProfile {
	case NucleiExecutionProfileTCPBasicV1:
		sourceLabel = "Imported original Nuclei TCP YAML"
	case NucleiExecutionProfileSSLBasicV1:
		sourceLabel = "Imported original Nuclei SSL YAML"
	case NucleiExecutionProfileDNSBasicV1:
		sourceLabel = "Imported original Nuclei DNS YAML"
	}
	rule := Rule{
		ID: originalRuleID(analysis.Plan.TemplateID, analysis.Plan.ContentSHA256), Kind: "poc", Purpose: "check",
		Name: analysis.Name, Description: analysis.Description, Engine: "nuclei", Severity: analysis.Severity,
		Enabled: false, Builtin: false, Revision: 1, Tags: analysis.Tags, AppliesTo: appliesTo,
		Source: sourceLabel, Nuclei: &analysis.Metadata, Template: content,
	}
	if err := Validate(rule); err != nil {
		return Rule{}, err
	}
	return rule, nil
}

// AnalyzeNucleiOriginal validates the compatibility subset and extracts only
// the information needed for dispatch and proxy scope. It never re-encodes YAML.
func AnalyzeNucleiOriginal(data []byte) (NucleiOriginalAnalysis, error) {
	if len(data) == 0 || len(data) > maxOriginalTemplateBytes {
		return NucleiOriginalAnalysis{}, fmt.Errorf("original nuclei template must be 1..%d bytes", maxOriginalTemplateBytes)
	}
	if !utf8.Valid(data) {
		return NucleiOriginalAnalysis{}, fmt.Errorf("original nuclei template must be UTF-8")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var document yaml.Node
	if err := decoder.Decode(&document); err != nil {
		return NucleiOriginalAnalysis{}, fmt.Errorf("decode nuclei YAML: %w", err)
	}
	var trailing yaml.Node
	if err := decoder.Decode(&trailing); err != io.EOF {
		return NucleiOriginalAnalysis{}, fmt.Errorf("nuclei template must contain exactly one YAML document")
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return NucleiOriginalAnalysis{}, fmt.Errorf("nuclei template root must be a mapping")
	}
	root := document.Content[0]
	if err := validateOriginalYAML(root, "$"); err != nil {
		return NucleiOriginalAnalysis{}, err
	}
	hasHTTP := mappingNode(root, "http") != nil || mappingNode(root, "requests") != nil
	hasTCP := mappingNode(root, "tcp") != nil || mappingNode(root, "network") != nil
	hasSSL := mappingNode(root, "ssl") != nil
	hasDNS := mappingNode(root, "dns") != nil
	protocolCount := 0
	for _, present := range []bool{hasHTTP, hasTCP, hasSSL, hasDNS} {
		if present {
			protocolCount++
		}
	}
	if hasHTTP && hasTCP && protocolCount == 2 {
		return NucleiOriginalAnalysis{}, fmt.Errorf("nuclei template cannot mix http and tcp/network protocols")
	}
	if protocolCount > 1 {
		return NucleiOriginalAnalysis{}, fmt.Errorf("nuclei template cannot mix protocols (http, tcp/network, ssl, dns)")
	}
	allowedRoot := nucleiOriginalRootFields
	profileName := NucleiExecutionProfileHTTPBasic
	switch {
	case hasTCP:
		allowedRoot = nucleiOriginalTCPRootFields
		profileName = NucleiExecutionProfileTCPBasicV1
	case hasSSL:
		allowedRoot = nucleiOriginalSSLRootFields
		profileName = NucleiExecutionProfileSSLBasicV1
	case hasDNS:
		allowedRoot = nucleiOriginalDNSRootFields
		profileName = NucleiExecutionProfileDNSBasicV1
	}
	for index := 0; index+1 < len(root.Content); index += 2 {
		key := root.Content[index].Value
		if !allowedRoot[key] {
			return NucleiOriginalAnalysis{}, unsupportedNucleiFieldForProfile(profileName, "$."+key)
		}
	}
	templateID := strings.TrimSpace(scalarValue(mappingNode(root, "id")))
	if templateID == "" || len(templateID) > 512 {
		return NucleiOriginalAnalysis{}, fmt.Errorf("nuclei template has no bounded id")
	}
	infoNode := mappingNode(root, "info")
	if infoNode == nil || infoNode.Kind != yaml.MappingNode {
		return NucleiOriginalAnalysis{}, fmt.Errorf("nuclei template has no info mapping")
	}
	if err := validateOriginalInfo(infoNode); err != nil {
		return NucleiOriginalAnalysis{}, err
	}
	name := strings.TrimSpace(scalarValue(mappingNode(infoNode, "name")))
	if name == "" || len(name) > 200 {
		return NucleiOriginalAnalysis{}, fmt.Errorf("info.name must be 1..200 bytes")
	}
	severity := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(infoNode, "severity"))))
	if severity == "" || severity == "unknown" {
		severity = "info"
	}
	if !oneOf(severity, "info", "low", "medium", "high", "critical") {
		return NucleiOriginalAnalysis{}, fmt.Errorf("unsupported info.severity %q", severity)
	}
	author, err := scalarList(mappingNode(infoNode, "author"), 32, 128)
	if err != nil {
		return NucleiOriginalAnalysis{}, fmt.Errorf("info.author: %w", err)
	}
	if len(author) == 0 {
		return NucleiOriginalAnalysis{}, fmt.Errorf("info.author is required by nuclei strict syntax")
	}
	description := scalarValue(mappingNode(infoNode, "description"))
	if len(description) > 4096 {
		return NucleiOriginalAnalysis{}, fmt.Errorf("info.description exceeds 4096 bytes")
	}
	tags, err := scalarList(mappingNode(infoNode, "tags"), 32, 64)
	if err != nil {
		return NucleiOriginalAnalysis{}, fmt.Errorf("info.tags: %w", err)
	}
	infoJSON, err := nodeJSON(infoNode)
	if err != nil {
		return NucleiOriginalAnalysis{}, fmt.Errorf("index nuclei info: %w", err)
	}
	classificationNode := mappingNode(infoNode, "classification")
	var classificationJSON json.RawMessage
	if classificationNode != nil {
		classificationJSON, err = nodeJSON(classificationNode)
		if err != nil {
			return NucleiOriginalAnalysis{}, fmt.Errorf("index nuclei classification: %w", err)
		}
	}
	products, err := originalProducts(mappingNode(infoNode, "metadata"))
	if err != nil {
		return NucleiOriginalAnalysis{}, err
	}

	digest := sha256.Sum256(data)
	contentSHA := hex.EncodeToString(digest[:])

	if hasTCP {
		tcpRequests, totalRequests, negativeBody, tcpErr := analyzeNucleiTCPBlocks(root)
		if tcpErr != nil {
			return NucleiOriginalAnalysis{}, tcpErr
		}
		metadata := NucleiMetadata{
			TemplateID: templateID, ExecutionProfile: NucleiExecutionProfileTCPBasicV1, ContentSHA256: contentSHA,
			Protocols: []string{"tcp"}, Capabilities: []string{}, Info: infoJSON, Classification: classificationJSON,
			RequestCount: &totalRequests,
		}
		return NucleiOriginalAnalysis{
			Metadata: metadata, Plan: NucleiOriginalPlan{TemplateID: templateID, ContentSHA256: contentSHA,
				Protocol: "tcp", TCPRequests: tcpRequests, HasNegativeBodyMatcher: negativeBody},
			Name: name, Description: description, Severity: severity, Tags: tags, Products: products,
		}, nil
	}

	if hasSSL {
		sslRequests, totalRequests, negativeBody, sslErr := analyzeNucleiSSLBlocks(root)
		if sslErr != nil {
			return NucleiOriginalAnalysis{}, sslErr
		}
		metadata := NucleiMetadata{
			TemplateID: templateID, ExecutionProfile: NucleiExecutionProfileSSLBasicV1, ContentSHA256: contentSHA,
			Protocols: []string{"ssl"}, Capabilities: []string{}, Info: infoJSON, Classification: classificationJSON,
			RequestCount: &totalRequests,
		}
		return NucleiOriginalAnalysis{
			Metadata: metadata, Plan: NucleiOriginalPlan{TemplateID: templateID, ContentSHA256: contentSHA,
				Protocol: "ssl", SSLRequests: sslRequests, HasNegativeBodyMatcher: negativeBody},
			Name: name, Description: description, Severity: severity, Tags: tags, Products: products,
		}, nil
	}

	if hasDNS {
		dnsRequests, totalRequests, negativeBody, dnsErr := analyzeNucleiDNSBlocks(root)
		if dnsErr != nil {
			return NucleiOriginalAnalysis{}, dnsErr
		}
		metadata := NucleiMetadata{
			TemplateID: templateID, ExecutionProfile: NucleiExecutionProfileDNSBasicV1, ContentSHA256: contentSHA,
			Protocols: []string{"dns"}, Capabilities: []string{}, Info: infoJSON, Classification: classificationJSON,
			RequestCount: &totalRequests,
		}
		return NucleiOriginalAnalysis{
			Metadata: metadata, Plan: NucleiOriginalPlan{TemplateID: templateID, ContentSHA256: contentSHA,
				Protocol: "dns", DNSRequests: dnsRequests, HasNegativeBodyMatcher: negativeBody},
			Name: name, Description: description, Severity: severity, Tags: tags, Products: products,
		}, nil
	}

	httpNode := mappingNode(root, "http")
	if requestsNode := mappingNode(root, "requests"); requestsNode != nil {
		if httpNode != nil {
			return NucleiOriginalAnalysis{}, fmt.Errorf("nuclei template cannot contain both http and requests")
		}
		httpNode = requestsNode
	}
	if httpNode == nil || httpNode.Kind != yaml.SequenceNode || len(httpNode.Content) == 0 {
		return NucleiOriginalAnalysis{}, fmt.Errorf("nuclei template must contain a non-empty http sequence")
	}
	requests := make([]NucleiOriginalRequest, 0, maxRequests)
	negativeBody := false
	for blockIndex, block := range httpNode.Content {
		if block.Kind != yaml.MappingNode {
			return NucleiOriginalAnalysis{}, fmt.Errorf("$.http[%d] must be a mapping", blockIndex+1)
		}
		base := fmt.Sprintf("$.http[%d]", blockIndex+1)
		for index := 0; index+1 < len(block.Content); index += 2 {
			key := block.Content[index].Value
			if !nucleiOriginalHTTPFields[key] {
				return NucleiOriginalAnalysis{}, unsupportedNucleiField(base + "." + key)
			}
		}
		method := strings.ToUpper(strings.TrimSpace(scalarValue(mappingNode(block, "method"))))
		if method == "" {
			method = "GET"
		}
		if method != "GET" && method != "HEAD" {
			return NucleiOriginalAnalysis{}, fmt.Errorf("%s.method must be GET or HEAD", base)
		}
		if headers := mappingNode(block, "headers"); headers != nil {
			var values map[string]string
			if headers.Kind != yaml.MappingNode || headers.Decode(&values) != nil {
				return NucleiOriginalAnalysis{}, fmt.Errorf("%s.headers must be a string mapping", base)
			}
			if err := validateImportedHeaders(values); err != nil {
				return NucleiOriginalAnalysis{}, fmt.Errorf("%s.headers: %w", base, err)
			}
		}
		if condition := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(block, "matchers-condition")))); condition != "" && condition != "and" && condition != "or" {
			return NucleiOriginalAnalysis{}, fmt.Errorf("%s.matchers-condition must be and or or", base)
		}
		matchers := mappingNode(block, "matchers")
		if matchers == nil || matchers.Kind != yaml.SequenceNode || len(matchers.Content) == 0 {
			return NucleiOriginalAnalysis{}, fmt.Errorf("%s.matchers must contain at least one matcher", base)
		}
		for matcherIndex, matcher := range matchers.Content {
			path := fmt.Sprintf("%s.matchers[%d]", base, matcherIndex+1)
			negative, err := validateOriginalMatcher(matcher, path)
			if err != nil {
				return NucleiOriginalAnalysis{}, err
			}
			negativeBody = negativeBody || negative
		}
		paths := mappingNode(block, "path")
		if paths == nil {
			return NucleiOriginalAnalysis{}, fmt.Errorf("%s.path is required", base)
		}
		items := []*yaml.Node{paths}
		if paths.Kind == yaml.SequenceNode {
			items = paths.Content
		} else if paths.Kind != yaml.ScalarNode {
			return NucleiOriginalAnalysis{}, fmt.Errorf("%s.path must be a string or string list", base)
		}
		if len(items) == 0 {
			return NucleiOriginalAnalysis{}, fmt.Errorf("%s.path must not be empty", base)
		}
		for pathIndex, item := range items {
			request, err := originalRequestPath(item, method)
			if err != nil {
				return NucleiOriginalAnalysis{}, fmt.Errorf("%s.path[%d]: %w", base, pathIndex+1, err)
			}
			requests = append(requests, request)
			if len(requests) > maxRequests {
				return NucleiOriginalAnalysis{}, fmt.Errorf("template exceeds %d HTTP requests/paths", maxRequests)
			}
		}
	}
	requestCount := len(requests)
	metadata := NucleiMetadata{
		TemplateID: templateID, ExecutionProfile: NucleiExecutionProfileHTTPBasic, ContentSHA256: contentSHA,
		Protocols: []string{"http"}, Capabilities: []string{}, Info: infoJSON, Classification: classificationJSON,
		RequestCount: &requestCount,
	}
	return NucleiOriginalAnalysis{
		Metadata: metadata, Plan: NucleiOriginalPlan{TemplateID: templateID, ContentSHA256: contentSHA,
			Protocol: "http", Requests: requests, HasNegativeBodyMatcher: negativeBody},
		Name: name, Description: description, Severity: severity, Tags: tags, Products: products,
	}, nil
}

// ResolveNucleiOriginalRequests maps BaseURL/RootURL path expressions to the
// concrete origin-relative paths the scope proxy must allow.
func ResolveNucleiOriginalRequests(plan NucleiOriginalPlan, base *url.URL) ([]Request, error) {
	if base == nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" || base.User != nil {
		return nil, fmt.Errorf("invalid nuclei base URL")
	}
	prefix := strings.TrimSuffix(base.EscapedPath(), "/")
	result := make([]Request, 0, len(plan.Requests))
	for _, item := range plan.Requests {
		path := item.Path
		if item.Root {
			if path == "" {
				path = "/"
			}
		} else if path == "" {
			path = prefix
			if path == "" {
				path = "/"
			}
		} else {
			path = prefix + path
		}
		if err := validateStaticPath(path); err != nil {
			return nil, fmt.Errorf("resolved request path: %w", err)
		}
		result = append(result, Request{Method: item.Method, Path: path})
	}
	return result, nil
}

func originalRuleID(templateID, digest string) string {
	var builder strings.Builder
	lastDash := false
	for _, value := range templateID {
		allowed := value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
			value >= '0' && value <= '9' || strings.ContainsRune("._:-", value)
		if !allowed {
			if !lastDash && builder.Len() > 0 {
				builder.WriteByte('-')
				lastDash = true
			}
			continue
		}
		builder.WriteRune(value)
		lastDash = value == '-'
	}
	safe := strings.Trim(builder.String(), ".-_:")
	if safe == "" {
		safe = "template"
	}
	if len(safe) > 96 {
		safe = strings.TrimRight(safe[:96], ".-_:")
	}
	if len(digest) < 8 {
		digest = digest + strings.Repeat("0", 8-len(digest))
	}
	return "nuclei-" + safe + "-" + strings.ToLower(digest[:8])
}

func validateOriginalYAML(node *yaml.Node, path string) error {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.AliasNode || node.Anchor != "" {
		return fmt.Errorf("%s: YAML anchors and aliases are not allowed", path)
	}
	if node.Kind == yaml.ScalarNode && len(node.Value) > 8192 {
		return fmt.Errorf("%s: scalar exceeds 8192 bytes", path)
	}
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]bool, len(node.Content)/2)
		for index := 0; index+1 < len(node.Content); index += 2 {
			key := node.Content[index]
			if key.Kind != yaml.ScalarNode || key.Value == "" || seen[key.Value] {
				return fmt.Errorf("%s: YAML mapping keys must be unique non-empty strings", path)
			}
			seen[key.Value] = true
		}
	}
	if len(path) > 512 {
		return fmt.Errorf("%s: YAML nesting path is too long", path)
	}
	for index, child := range node.Content {
		childPath := path
		if node.Kind == yaml.MappingNode && index%2 == 1 {
			childPath = path + "." + node.Content[index-1].Value
		} else if node.Kind == yaml.SequenceNode {
			childPath = path + "[" + strconv.Itoa(index+1) + "]"
		}
		if err := validateOriginalYAML(child, childPath); err != nil {
			return err
		}
	}
	return nil
}

func validateOriginalInfo(info *yaml.Node) error {
	for index := 0; index+1 < len(info.Content); index += 2 {
		key := info.Content[index].Value
		if !nucleiOriginalInfoFields[key] {
			return unsupportedNucleiField("$.info." + key)
		}
	}
	for _, name := range []string{"metadata", "classification"} {
		value := mappingNode(info, name)
		if value == nil {
			continue
		}
		if value.Kind != yaml.MappingNode {
			return fmt.Errorf("$.info.%s must be a mapping", name)
		}
		if err := validateNucleiMetadataValue(value, "$.info."+name, 0); err != nil {
			return err
		}
	}
	return nil
}

func validateNucleiMetadataValue(node *yaml.Node, path string, depth int) error {
	if depth > 6 {
		return fmt.Errorf("%s: metadata nesting is too deep", path)
	}
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			if err := validateNucleiMetadataValue(node.Content[index+1], path+"."+node.Content[index].Value, depth+1); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		if len(node.Content) > 64 {
			return fmt.Errorf("%s: metadata list exceeds 64 items", path)
		}
		for index, child := range node.Content {
			if err := validateNucleiMetadataValue(child, path+"["+strconv.Itoa(index+1)+"]", depth+1); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if len(node.Value) > 4096 {
			return fmt.Errorf("%s: metadata value exceeds 4096 bytes", path)
		}
	default:
		return fmt.Errorf("%s: unsupported metadata value", path)
	}
	return nil
}

func originalProducts(metadata *yaml.Node) ([]string, error) {
	if metadata == nil {
		return nil, nil
	}
	if metadata.Kind == yaml.ScalarNode && metadata.Tag == "!!null" {
		return nil, nil
	}
	if metadata.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("info.metadata must be a mapping")
	}
	productNode := mappingNode(metadata, "product")
	if productNode == nil {
		return nil, nil
	}
	values, err := scalarList(productNode, 32, 128)
	if err != nil {
		return nil, fmt.Errorf("info.metadata.product: %w", err)
	}
	seen := make(map[string]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if strings.HasPrefix(strings.ToLower(value), "cpe:") {
			continue
		}
		normalized := normalizeProduct(value)
		if normalized == "" || prohibitedProductBinding(normalized) || seen[normalized] {
			continue
		}
		seen[normalized] = true
		result = append(result, value)
	}
	return result, nil
}

func validateOriginalMatcher(node *yaml.Node, path string) (bool, error) {
	return validateOriginalMatcherForProtocol(node, path, "http")
}

func validateOriginalMatcherForProtocol(node *yaml.Node, path, protocol string) (bool, error) {
	if node == nil || node.Kind != yaml.MappingNode {
		return false, fmt.Errorf("%s must be a mapping", path)
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		if !nucleiOriginalMatcherFields[key] {
			return false, unsupportedNucleiField(path + "." + key)
		}
	}
	typeName := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(node, "type"))))
	if typeName == "" {
		return false, fmt.Errorf("%s.type is required", path)
	}
	if protocol == "tcp" || protocol == "ssl" || protocol == "dns" {
		if typeName != "word" && typeName != "regex" {
			return false, fmt.Errorf("%s.type %q is outside the supported static word/regex subset", path, typeName)
		}
	} else if typeName != "word" && typeName != "regex" && typeName != "status" {
		return false, fmt.Errorf("%s.type %q is outside the supported word/regex/status subset", path, typeName)
	}
	part := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(node, "part"))))
	if part == "" {
		if protocol == "tcp" || protocol == "ssl" || protocol == "dns" {
			part = "all"
		} else {
			part = "body"
			if typeName == "status" {
				part = "status"
			}
		}
	}
	if typeName == "status" {
		if part != "status" {
			return false, fmt.Errorf("%s.part must be status for a status matcher", path)
		}
		statuses, err := integerList(mappingNode(node, "status"), 32)
		if err != nil {
			return false, fmt.Errorf("%s.status: %w", path, err)
		}
		if len(statuses) == 0 {
			return false, fmt.Errorf("%s.status must not be empty", path)
		}
		for _, status := range statuses {
			if status < 100 || status > 599 {
				return false, fmt.Errorf("%s.status contains invalid HTTP status %d", path, status)
			}
		}
	} else {
		switch protocol {
		case "tcp":
			if part != "body" && part != "all" && part != "data" && part != "raw" {
				return false, fmt.Errorf("%s.part %q is outside the supported tcp body/data/raw/all subset", path, part)
			}
		case "ssl":
			if !allowedSSLMatcherParts[part] {
				return false, fmt.Errorf("%s.part %q is outside the supported ssl matcher subset", path, part)
			}
		case "dns":
			if !allowedDNSMatcherParts[part] {
				return false, fmt.Errorf("%s.part %q is outside the supported dns matcher subset", path, part)
			}
		default:
			if part != "body" && part != "header" && part != "all" {
				return false, fmt.Errorf("%s.part %q is outside the supported body/header/all subset", path, part)
			}
		}
		valueField := "words"
		if typeName == "regex" {
			valueField = "regex"
		}
		values, err := scalarList(mappingNode(node, valueField), 32, 4096)
		if err != nil {
			return false, fmt.Errorf("%s.%s: %w", path, valueField, err)
		}
		if len(values) == 0 {
			return false, fmt.Errorf("%s.%s must not be empty", path, valueField)
		}
		for _, value := range values {
			if strings.Contains(value, "{{") || strings.Contains(strings.ToLower(value), "interactsh") {
				return false, fmt.Errorf("%s.%s contains a dynamic or external-callback value", path, valueField)
			}
			if typeName == "regex" {
				if _, err := compilePattern(matcherPattern(value, false)); err != nil {
					return false, fmt.Errorf("%s.regex: %w", path, err)
				}
			}
		}
	}
	if condition := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(node, "condition")))); condition != "" && condition != "and" && condition != "or" {
		return false, fmt.Errorf("%s.condition must be and or or", path)
	}
	negative := false
	if value := mappingNode(node, "negative"); value != nil {
		if value.Kind != yaml.ScalarNode || (value.Value != "true" && value.Value != "false") {
			return false, fmt.Errorf("%s.negative must be a boolean", path)
		}
		negative = value.Value == "true"
	}
	if value := mappingNode(node, "case-insensitive"); value != nil {
		if value.Kind != yaml.ScalarNode || (value.Value != "true" && value.Value != "false") {
			return false, fmt.Errorf("%s.case-insensitive must be a boolean", path)
		}
	}
	return negative && (part == "body" || part == "all" || part == "data" || part == "raw"), nil
}

func originalRequestPath(node *yaml.Node, method string) (NucleiOriginalRequest, error) {
	if node == nil || node.Kind != yaml.ScalarNode {
		return NucleiOriginalRequest{}, fmt.Errorf("path must be a string")
	}
	value := strings.TrimSpace(node.Value)
	root := false
	suffix := ""
	switch {
	case value == "{{BaseURL}}":
		suffix = ""
	case strings.HasPrefix(value, "{{BaseURL}}/"):
		suffix = strings.TrimPrefix(value, "{{BaseURL}}")
	case value == "{{RootURL}}":
		root, suffix = true, ""
	case strings.HasPrefix(value, "{{RootURL}}/"):
		root, suffix = true, strings.TrimPrefix(value, "{{RootURL}}")
	default:
		return NucleiOriginalRequest{}, fmt.Errorf("path must be static and rooted at {{BaseURL}} or {{RootURL}}")
	}
	if len(value) > 1024 || strings.Contains(suffix, "{{") || strings.ContainsAny(suffix, "\\#?\r\n\x00") {
		return NucleiOriginalRequest{}, fmt.Errorf("path must be a static request path without query, fragment, dynamic values, or control characters")
	}
	if suffix != "" {
		if err := validateStaticPath(suffix); err != nil {
			return NucleiOriginalRequest{}, err
		}
	}
	return NucleiOriginalRequest{Method: method, Path: suffix, Root: root}, nil
}

func scalarList(node *yaml.Node, maxItems, maxBytes int) ([]string, error) {
	if node == nil {
		return nil, nil
	}
	values := make([]string, 0, 4)
	add := func(value string) error {
		value = strings.TrimSpace(value)
		if value == "" {
			return nil
		}
		if len(value) > maxBytes {
			return fmt.Errorf("value exceeds %d bytes", maxBytes)
		}
		values = append(values, value)
		if len(values) > maxItems {
			return fmt.Errorf("list exceeds %d items", maxItems)
		}
		return nil
	}
	switch node.Kind {
	case yaml.ScalarNode:
		for _, value := range strings.Split(node.Value, ",") {
			if err := add(value); err != nil {
				return nil, err
			}
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			if child.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("list items must be scalar values")
			}
			if err := add(child.Value); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("must be a string or string list")
	}
	return values, nil
}

func integerList(node *yaml.Node, maxItems int) ([]int, error) {
	if node == nil {
		return nil, nil
	}
	values := make([]int, 0, 4)
	add := func(value string) error {
		parsed, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil {
			return fmt.Errorf("status must be an integer")
		}
		values = append(values, parsed)
		if len(values) > maxItems {
			return fmt.Errorf("list exceeds %d items", maxItems)
		}
		return nil
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if err := add(node.Value); err != nil {
			return nil, err
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			if child.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("status values must be integers")
			}
			if err := add(child.Value); err != nil {
				return nil, err
			}
		}
	default:
		return nil, fmt.Errorf("status must be an integer or integer list")
	}
	return values, nil
}

func unsupportedNucleiField(path string) error {
	return unsupportedNucleiFieldForProfile(NucleiExecutionProfileHTTPBasic, path)
}

func unsupportedNucleiFieldForProfile(profile, path string) error {
	return fmt.Errorf("unsupported %s field %s", profile, path)
}

func analyzeNucleiTCPBlocks(root *yaml.Node) ([]NucleiOriginalTCPRequest, int, bool, error) {
	tcpNode := mappingNode(root, "tcp")
	keyName := "tcp"
	if networkNode := mappingNode(root, "network"); networkNode != nil {
		if tcpNode != nil {
			return nil, 0, false, fmt.Errorf("nuclei template cannot contain both tcp and network")
		}
		tcpNode = networkNode
		keyName = "network"
	}
	if tcpNode == nil || tcpNode.Kind != yaml.SequenceNode || len(tcpNode.Content) == 0 {
		return nil, 0, false, fmt.Errorf("nuclei template must contain a non-empty %s sequence", keyName)
	}
	if len(tcpNode.Content) > maxRequests {
		return nil, 0, false, fmt.Errorf("template exceeds %d TCP request blocks", maxRequests)
	}
	requests := make([]NucleiOriginalTCPRequest, 0, len(tcpNode.Content))
	totalSteps := 0
	totalEstimatedRequests := 0
	negativeBody := false
	for blockIndex, block := range tcpNode.Content {
		base := fmt.Sprintf("$.%s[%d]", keyName, blockIndex+1)
		if block.Kind != yaml.MappingNode {
			return nil, 0, false, fmt.Errorf("%s must be a mapping", base)
		}
		for index := 0; index+1 < len(block.Content); index += 2 {
			key := block.Content[index].Value
			if !nucleiOriginalTCPFields[key] {
				return nil, 0, false, unsupportedNucleiFieldForProfile(NucleiExecutionProfileTCPBasicV1, base+"."+key)
			}
		}
		hostsNode := mappingNode(block, "host")
		if hostsNode == nil {
			return nil, 0, false, fmt.Errorf("%s.host is required", base)
		}
		hosts, tlsWrapped, err := validateTCPHosts(hostsNode, base+".host")
		if err != nil {
			return nil, 0, false, err
		}
		readSize := 0
		if readSizeNode := mappingNode(block, "read-size"); readSizeNode != nil {
			if readSizeNode.Kind != yaml.ScalarNode {
				return nil, 0, false, fmt.Errorf("%s.read-size must be an integer", base)
			}
			parsed, convErr := strconv.Atoi(strings.TrimSpace(readSizeNode.Value))
			if convErr != nil || parsed < 1 || parsed > maxTCPReadSize {
				return nil, 0, false, fmt.Errorf("%s.read-size must be 1..%d", base, maxTCPReadSize)
			}
			readSize = parsed
		}
		for _, boolField := range []string{"read-all", "stop-at-first-match"} {
			if node := mappingNode(block, boolField); node != nil {
				if node.Kind != yaml.ScalarNode || (node.Value != "true" && node.Value != "false") {
					return nil, 0, false, fmt.Errorf("%s.%s must be a boolean", base, boolField)
				}
			}
		}
		if condition := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(block, "matchers-condition")))); condition != "" && condition != "and" && condition != "or" {
			return nil, 0, false, fmt.Errorf("%s.matchers-condition must be and or or", base)
		}
		matchers := mappingNode(block, "matchers")
		if matchers == nil || matchers.Kind != yaml.SequenceNode || len(matchers.Content) == 0 {
			return nil, 0, false, fmt.Errorf("%s.matchers must contain at least one matcher", base)
		}
		for matcherIndex, matcher := range matchers.Content {
			path := fmt.Sprintf("%s.matchers[%d]", base, matcherIndex+1)
			negative, err := validateOriginalMatcherForProtocol(matcher, path, "tcp")
			if err != nil {
				return nil, 0, false, err
			}
			negativeBody = negativeBody || negative
		}
		inputSteps := 0
		if inputsNode := mappingNode(block, "inputs"); inputsNode != nil {
			if inputsNode.Kind != yaml.SequenceNode {
				return nil, 0, false, fmt.Errorf("%s.inputs must be a sequence", base)
			}
			if len(inputsNode.Content) > maxTCPInputSteps {
				return nil, 0, false, fmt.Errorf("%s.inputs exceeds %d steps", base, maxTCPInputSteps)
			}
			for stepIdx, step := range inputsNode.Content {
				stepPath := fmt.Sprintf("%s.inputs[%d]", base, stepIdx+1)
				if err := validateTCPInputStep(step, stepPath); err != nil {
					return nil, 0, false, err
				}
			}
			inputSteps = len(inputsNode.Content)
			totalSteps += inputSteps
			if totalSteps > maxTotalTCPInputSteps {
				return nil, 0, false, fmt.Errorf("template exceeds %d total TCP input steps", maxTotalTCPInputSteps)
			}
		}
		est := 1
		if inputSteps > est {
			est = inputSteps
		}
		totalEstimatedRequests += est
		requests = append(requests, NucleiOriginalTCPRequest{
			Hosts:    hosts,
			TLS:      tlsWrapped,
			Inputs:   inputSteps,
			ReadSize: readSize,
		})
	}
	return requests, totalEstimatedRequests, negativeBody, nil
}

func validateTCPHosts(node *yaml.Node, path string) ([]string, bool, error) {
	items := []*yaml.Node{node}
	if node.Kind == yaml.SequenceNode {
		items = node.Content
	} else if node.Kind != yaml.ScalarNode {
		return nil, false, fmt.Errorf("%s must be a string or string list", path)
	}
	if len(items) == 0 || len(items) > 4 {
		return nil, false, fmt.Errorf("%s must contain 1..4 host entries", path)
	}
	hosts := make([]string, 0, len(items))
	tlsWrapped := false
	for idx, item := range items {
		if item.Kind != yaml.ScalarNode {
			return nil, false, fmt.Errorf("%s[%d] must be a string", path, idx+1)
		}
		raw := strings.TrimSpace(item.Value)
		trimmed := raw
		if strings.HasPrefix(strings.ToLower(trimmed), "tls://") {
			tlsWrapped = true
			trimmed = trimmed[len("tls://"):]
		}
		switch trimmed {
		case "{{Hostname}}", "{{Host}}:{{Port}}":
		default:
			return nil, false, fmt.Errorf("%s[%d] must point only to the current target placeholder ({{Hostname}}, {{Host}}:{{Port}}, tls://{{Hostname}}, or tls://{{Host}}:{{Port}})", path, idx+1)
		}
		hosts = append(hosts, raw)
	}
	return hosts, tlsWrapped, nil
}

func validateTCPInputStep(node *yaml.Node, path string) error {
	if node == nil || node.Kind != yaml.MappingNode {
		return fmt.Errorf("%s must be a mapping", path)
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		if !nucleiOriginalTCPInputFields[key] {
			return unsupportedNucleiFieldForProfile(NucleiExecutionProfileTCPBasicV1, path+"."+key)
		}
	}
	inputType := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(node, "type"))))
	if inputType != "" && inputType != "text" && inputType != "hex" {
		return fmt.Errorf("%s.type %q must be text or hex", path, inputType)
	}
	if readNode := mappingNode(node, "read"); readNode != nil {
		if readNode.Kind != yaml.ScalarNode {
			return fmt.Errorf("%s.read must be an integer", path)
		}
		parsed, err := strconv.Atoi(strings.TrimSpace(readNode.Value))
		if err != nil || parsed < 0 || parsed > maxTCPReadSize {
			return fmt.Errorf("%s.read must be 0..%d", path, maxTCPReadSize)
		}
	}
	if dataNode := mappingNode(node, "data"); dataNode != nil {
		if dataNode.Kind != yaml.ScalarNode {
			return fmt.Errorf("%s.data must be a string", path)
		}
		raw := dataNode.Value
		lower := strings.ToLower(raw)
		if strings.Contains(raw, "{{") || strings.Contains(lower, "interactsh") || strings.Contains(lower, "oast") {
			return fmt.Errorf("%s.data contains dynamic or external-callback expressions", path)
		}
		payloadText := raw
		if inputType == "hex" {
			cleaned := strings.ReplaceAll(strings.TrimSpace(raw), " ", "")
			if len(cleaned) > maxTCPInputDataBytes*2 {
				return fmt.Errorf("%s.data exceeds %d hex characters", path, maxTCPInputDataBytes*2)
			}
			decoded, err := hex.DecodeString(cleaned)
			if err != nil {
				return fmt.Errorf("%s.data is invalid hex: %w", path, err)
			}
			if len(decoded) > maxTCPInputDataBytes {
				return fmt.Errorf("%s.data exceeds %d bytes", path, maxTCPInputDataBytes)
			}
			payloadText = string(decoded)
		} else if len(raw) > maxTCPInputDataBytes {
			return fmt.Errorf("%s.data exceeds %d bytes", path, maxTCPInputDataBytes)
		}
		if hasDestructiveTCPCommand(payloadText) {
			return fmt.Errorf("%s.data contains a disallowed state-changing or destructive command", path)
		}
	}
	return nil
}

func hasDestructiveTCPCommand(payload string) bool {
	lower := strings.ToLower(payload)
	for _, token := range []string{
		"flushall", "flushdb", "flush_all", "shutdown", "bgrewriteaof", "bgsave",
		"config set", "slaveof", "replicaof", "module load", "evalsha",
		"drop table", "drop database", "truncate ", "delete from", "insert into",
		"rm -rf", "mkfs", "dd if=",
	} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	for _, line := range strings.Split(strings.ReplaceAll(lower, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		for _, prefix := range []string{"eval ", "set ", "del ", "rename ", "migrate ", "restore ", "stor ", "dele ", "rmd ", "mkd ", "appe ", "post ", "put ", "delete ", "patch ", "update "} {
			if strings.HasPrefix(trimmed, prefix) {
				return true
			}
		}
	}
	return false
}

func analyzeNucleiSSLBlocks(root *yaml.Node) ([]NucleiOriginalSSLRequest, int, bool, error) {
	sslNode := mappingNode(root, "ssl")
	if sslNode == nil || sslNode.Kind != yaml.SequenceNode || len(sslNode.Content) == 0 {
		return nil, 0, false, fmt.Errorf("nuclei template must contain a non-empty ssl sequence")
	}
	if len(sslNode.Content) > maxSSLRequests {
		return nil, 0, false, fmt.Errorf("template exceeds %d SSL request blocks", maxSSLRequests)
	}
	requests := make([]NucleiOriginalSSLRequest, 0, len(sslNode.Content))
	totalRequests := 0
	negativeBody := false
	for blockIndex, block := range sslNode.Content {
		base := fmt.Sprintf("$.ssl[%d]", blockIndex+1)
		if block.Kind != yaml.MappingNode {
			return nil, 0, false, fmt.Errorf("%s must be a mapping", base)
		}
		for index := 0; index+1 < len(block.Content); index += 2 {
			key := block.Content[index].Value
			if !nucleiOriginalSSLFields[key] {
				return nil, 0, false, unsupportedNucleiFieldForProfile(NucleiExecutionProfileSSLBasicV1, base+"."+key)
			}
		}
		addrNode := mappingNode(block, "address")
		if addrNode == nil {
			return nil, 0, false, fmt.Errorf("%s.address is required", base)
		}
		addresses, err := validateSSLAddresses(addrNode, base+".address")
		if err != nil {
			return nil, 0, false, err
		}
		totalRequests += len(addresses)
		if totalRequests > maxSSLRequests {
			return nil, 0, false, fmt.Errorf("template exceeds %d SSL requests", maxSSLRequests)
		}
		for _, verField := range []string{"min_version", "min-version", "max_version", "max-version"} {
			if node := mappingNode(block, verField); node != nil {
				if node.Kind != yaml.ScalarNode {
					return nil, 0, false, fmt.Errorf("%s.%s must be a string", base, verField)
				}
				v := strings.ToLower(strings.TrimSpace(node.Value))
				if !oneOf(v, "ssl30", "tls10", "tls11", "tls12", "tls13") {
					return nil, 0, false, fmt.Errorf("%s.%s %q must be one of ssl30, tls10, tls11, tls12, tls13", base, verField, node.Value)
				}
			}
		}
		for _, cipherField := range []string{"cipher_suites", "cipher-suites"} {
			if node := mappingNode(block, cipherField); node != nil {
				ciphers, err := scalarList(node, 32, 128)
				if err != nil {
					return nil, 0, false, fmt.Errorf("%s.%s: %w", base, cipherField, err)
				}
				for _, cipher := range ciphers {
					lower := strings.ToLower(cipher)
					if strings.Contains(cipher, "{{") || strings.Contains(lower, "interactsh") || strings.Contains(lower, "oast") {
						return nil, 0, false, fmt.Errorf("%s.%s contains dynamic or external-callback value", base, cipherField)
					}
				}
			}
		}
		for _, boolField := range []string{"tls_version_enum", "tls-version-enum", "cipher_enum", "cipher-enum", "stop-at-first-match"} {
			if node := mappingNode(block, boolField); node != nil {
				if node.Kind != yaml.ScalarNode || (node.Value != "true" && node.Value != "false") {
					return nil, 0, false, fmt.Errorf("%s.%s must be a boolean", base, boolField)
				}
			}
		}
		if condition := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(block, "matchers-condition")))); condition != "" && condition != "and" && condition != "or" {
			return nil, 0, false, fmt.Errorf("%s.matchers-condition must be and or or", base)
		}
		matchers := mappingNode(block, "matchers")
		if matchers == nil || matchers.Kind != yaml.SequenceNode || len(matchers.Content) == 0 {
			return nil, 0, false, fmt.Errorf("%s.matchers must contain at least one matcher", base)
		}
		for matcherIndex, matcher := range matchers.Content {
			path := fmt.Sprintf("%s.matchers[%d]", base, matcherIndex+1)
			negative, err := validateOriginalMatcherForProtocol(matcher, path, "ssl")
			if err != nil {
				return nil, 0, false, err
			}
			negativeBody = negativeBody || negative
		}
		requests = append(requests, NucleiOriginalSSLRequest{Addresses: addresses})
	}
	return requests, totalRequests, negativeBody, nil
}

func validateSSLAddresses(node *yaml.Node, path string) ([]string, error) {
	items := []*yaml.Node{node}
	if node.Kind == yaml.SequenceNode {
		items = node.Content
	} else if node.Kind != yaml.ScalarNode {
		return nil, fmt.Errorf("%s must be a string or string list", path)
	}
	if len(items) == 0 || len(items) > maxSSLRequests {
		return nil, fmt.Errorf("%s must contain 1..%d address entries", path, maxSSLRequests)
	}
	addresses := make([]string, 0, len(items))
	for idx, item := range items {
		if item.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%s[%d] must be a string", path, idx+1)
		}
		raw := strings.TrimSpace(item.Value)
		switch raw {
		case "{{Hostname}}", "{{Host}}:{{Port}}":
		default:
			return nil, fmt.Errorf("%s[%d] must point only to the current target placeholder ({{Hostname}} or {{Host}}:{{Port}})", path, idx+1)
		}
		addresses = append(addresses, raw)
	}
	return addresses, nil
}

func analyzeNucleiDNSBlocks(root *yaml.Node) ([]NucleiOriginalDNSRequest, int, bool, error) {
	dnsNode := mappingNode(root, "dns")
	if dnsNode == nil || dnsNode.Kind != yaml.SequenceNode || len(dnsNode.Content) == 0 {
		return nil, 0, false, fmt.Errorf("nuclei template must contain a non-empty dns sequence")
	}
	if len(dnsNode.Content) > maxDNSRequests {
		return nil, 0, false, fmt.Errorf("template exceeds %d DNS request blocks", maxDNSRequests)
	}
	requests := make([]NucleiOriginalDNSRequest, 0, len(dnsNode.Content))
	totalRequests := 0
	negativeBody := false
	for blockIndex, block := range dnsNode.Content {
		base := fmt.Sprintf("$.dns[%d]", blockIndex+1)
		if block.Kind != yaml.MappingNode {
			return nil, 0, false, fmt.Errorf("%s must be a mapping", base)
		}
		for index := 0; index+1 < len(block.Content); index += 2 {
			key := block.Content[index].Value
			if !nucleiOriginalDNSFields[key] {
				return nil, 0, false, unsupportedNucleiFieldForProfile(NucleiExecutionProfileDNSBasicV1, base+"."+key)
			}
		}
		nameNode := mappingNode(block, "name")
		if nameNode == nil {
			return nil, 0, false, fmt.Errorf("%s.name is required", base)
		}
		names, err := validateDNSRecordNames(nameNode, base+".name")
		if err != nil {
			return nil, 0, false, err
		}
		totalRequests += len(names)
		if totalRequests > maxDNSRequests {
			return nil, 0, false, fmt.Errorf("template exceeds %d DNS requests", maxDNSRequests)
		}
		typeNode := mappingNode(block, "type")
		if typeNode == nil || typeNode.Kind != yaml.ScalarNode {
			return nil, 0, false, fmt.Errorf("%s.type is required and must be a string", base)
		}
		recType := strings.ToUpper(strings.TrimSpace(typeNode.Value))
		if !allowedDNSRecordTypes[recType] {
			return nil, 0, false, fmt.Errorf("%s.type %q is not an allowed read-only DNS record type (allowed: A, AAAA, CNAME, TXT, MX, NS, CAA, SOA, PTR, SRV)", base, typeNode.Value)
		}
		if classNode := mappingNode(block, "class"); classNode != nil {
			if classNode.Kind != yaml.ScalarNode {
				return nil, 0, false, fmt.Errorf("%s.class must be a string", base)
			}
			cls := strings.ToUpper(strings.TrimSpace(classNode.Value))
			if cls != "IN" && cls != "INET" {
				return nil, 0, false, fmt.Errorf("%s.class %q must be IN or INET", base, classNode.Value)
			}
		}
		if retriesNode := mappingNode(block, "retries"); retriesNode != nil {
			if retriesNode.Kind != yaml.ScalarNode {
				return nil, 0, false, fmt.Errorf("%s.retries must be an integer", base)
			}
			parsed, convErr := strconv.Atoi(strings.TrimSpace(retriesNode.Value))
			if convErr != nil || parsed < 0 || parsed > 2 {
				return nil, 0, false, fmt.Errorf("%s.retries must be 0..2", base)
			}
		}
		for _, boolField := range []string{"recursion", "stop-at-first-match"} {
			if node := mappingNode(block, boolField); node != nil {
				if node.Kind != yaml.ScalarNode || (node.Value != "true" && node.Value != "false") {
					return nil, 0, false, fmt.Errorf("%s.%s must be a boolean", base, boolField)
				}
			}
		}
		if condition := strings.ToLower(strings.TrimSpace(scalarValue(mappingNode(block, "matchers-condition")))); condition != "" && condition != "and" && condition != "or" {
			return nil, 0, false, fmt.Errorf("%s.matchers-condition must be and or or", base)
		}
		matchers := mappingNode(block, "matchers")
		if matchers == nil || matchers.Kind != yaml.SequenceNode || len(matchers.Content) == 0 {
			return nil, 0, false, fmt.Errorf("%s.matchers must contain at least one matcher", base)
		}
		for matcherIndex, matcher := range matchers.Content {
			path := fmt.Sprintf("%s.matchers[%d]", base, matcherIndex+1)
			negative, err := validateOriginalMatcherForProtocol(matcher, path, "dns")
			if err != nil {
				return nil, 0, false, err
			}
			negativeBody = negativeBody || negative
		}
		requests = append(requests, NucleiOriginalDNSRequest{Names: names, Type: recType})
	}
	return requests, totalRequests, negativeBody, nil
}

func validateDNSRecordNames(node *yaml.Node, path string) ([]string, error) {
	items := []*yaml.Node{node}
	if node.Kind == yaml.SequenceNode {
		items = node.Content
	} else if node.Kind != yaml.ScalarNode {
		return nil, fmt.Errorf("%s must be a string or string list", path)
	}
	if len(items) == 0 || len(items) > maxDNSRequests {
		return nil, fmt.Errorf("%s must contain 1..%d name entries", path, maxDNSRequests)
	}
	names := make([]string, 0, len(items))
	for idx, item := range items {
		if item.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("%s[%d] must be a string", path, idx+1)
		}
		raw := strings.TrimSpace(item.Value)
		if !isAllowedDNSRecordName(raw) {
			return nil, fmt.Errorf("%s[%d] %q must be {{FQDN}}, {{Host}}, or a static safe prefix followed by .{{FQDN}}", path, idx+1, raw)
		}
		names = append(names, raw)
	}
	return names, nil
}

func isAllowedDNSRecordName(raw string) bool {
	if raw == "{{FQDN}}" || raw == "{{Host}}" {
		return true
	}
	if !strings.HasSuffix(raw, ".{{FQDN}}") {
		return false
	}
	prefix := strings.TrimSuffix(raw, ".{{FQDN}}")
	if prefix == "" || len(prefix) > 128 {
		return false
	}
	lower := strings.ToLower(prefix)
	if strings.Contains(prefix, "{{") || strings.Contains(prefix, "}}") || strings.Contains(lower, "interactsh") || strings.Contains(lower, "oast") {
		return false
	}
	labels := strings.Split(prefix, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < 'A' || ch > 'Z') && (ch < '0' || ch > '9') && ch != '-' && ch != '_' {
				return false
			}
		}
	}
	return true
}
