package fingerprinthub

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/chainreactors/fingers/common"
	"github.com/chainreactors/neutron/operators"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/utils/httputils"
	"gopkg.in/yaml.v3"
)

type passiveTemplate struct {
	sourceIndex int
	id          string
	sourceHash  string
	name        string
	metadata    map[string]interface{}
	requests    []*passiveRequest
}

type passiveRequest struct {
	Method      string   `yaml:"method"`
	Path        []string `yaml:"path"`
	independent bool

	Matchers          []*operators.Matcher   `yaml:"matchers"`
	MatchersCondition string                 `yaml:"matchers-condition"`
	Extractors        []*operators.Extractor `yaml:"extractors"`
	compiledOperators *operators.Operators
}

func parsePassiveTemplate(raw map[string]interface{}) (*passiveTemplate, error) {
	for field := range raw {
		switch strings.ToLower(field) {
		case "network", "tcp", "udp", "ssl", "tls":
			return nil, fmt.Errorf("non-HTTP protocol field %q in HTTP template", field)
		}
	}
	canonical, _ := json.Marshal(raw)
	pt := &passiveTemplate{sourceHash: common.SourceRecordHash(canonical)}

	if id, ok := raw["id"].(string); ok {
		pt.id = id
	}

	if info, ok := raw["info"].(map[string]interface{}); ok {
		if name, ok := info["name"].(string); ok {
			pt.name = name
		}
		if meta, ok := info["metadata"].(map[string]interface{}); ok {
			pt.metadata = meta
		}
	}

	httpReqs, _ := raw["http"].([]interface{})
	if httpReqs == nil {
		httpReqs, _ = raw["requests"].([]interface{})
	}

	for _, reqRaw := range httpReqs {
		reqMap, ok := reqRaw.(map[string]interface{})
		if !ok {
			continue
		}

		yamlBytes, err := yaml.Marshal(reqMap)
		if err != nil {
			continue
		}

		pr := &passiveRequest{independent: true}
		for key := range reqMap {
			switch key {
			case "method", "path", "matchers", "matchers-condition":
			default:
				pr.independent = false
			}
		}
		if err := yaml.Unmarshal(yamlBytes, pr); err != nil {
			continue
		}

		ops := &operators.Operators{
			Matchers:          pr.Matchers,
			MatchersCondition: pr.MatchersCondition,
			Extractors:        pr.Extractors,
		}
		if err := ops.Compile(); err != nil {
			return nil, fmt.Errorf("compile operators for %s: %w", pt.id, err)
		}
		pr.compiledOperators = ops
		pt.requests = append(pt.requests, pr)
	}

	return pt, nil
}

func parseRawHTTPEvent(content []byte, caseInsensitive bool, activeProfile ...bool) (protocols.InternalEvent, bool) {
	idx := bytes.Index(content, []byte("\r\n\r\n"))
	if idx < 0 {
		idx = bytes.Index(content, []byte("\n\n"))
		if idx < 0 {
			return nil, false
		}
	}

	headerSection := content[:idx]
	body := content[idx:]
	if bytes.HasPrefix(body, []byte("\r\n\r\n")) {
		body = body[4:]
	} else if bytes.HasPrefix(body, []byte("\n\n")) {
		body = body[2:]
	}

	lines := bytes.Split(headerSection, []byte("\n"))
	if len(lines) == 0 {
		return nil, false
	}

	// Parse status line
	firstLine := string(bytes.TrimRight(lines[0], "\r"))
	statusCode := 0
	if parts := strings.SplitN(firstLine, " ", 3); len(parts) >= 2 {
		statusCode, _ = strconv.Atoi(parts[1])
	}

	// Parse headers
	headers := make(map[string][]string)
	var contentType, contentEncoding, contentLength string
	for _, line := range lines[1:] {
		lineStr := string(bytes.TrimRight(line, "\r"))
		if lineStr == "" {
			continue
		}
		colonIdx := strings.IndexByte(lineStr, ':')
		if colonIdx < 0 {
			continue
		}
		key := strings.TrimSpace(lineStr[:colonIdx])
		value := strings.TrimSpace(lineStr[colonIdx+1:])
		switch strings.ToLower(key) {
		case "content-type":
			contentType = value
		case "content-encoding":
			contentEncoding = value
		case "content-length":
			contentLength = value
		}
		if caseInsensitive {
			key = strings.ToLower(key)
			value = strings.ToLower(value)
		}
		headers[key] = append(headers[key], value)
	}
	headerBlock := protocols.HTTPHeaderBlock(headers)
	if caseInsensitive {
		headerBlock = strings.ReplaceAll(headerBlock, "\r\n", "\n")
	}

	active := len(activeProfile) > 0 && activeProfile[0]
	if active {
		body = httputils.DecodeCharset(body, contentType)
	}
	bodyStr := string(body)
	if caseInsensitive {
		bodyStr = strings.ToLower(bodyStr)
	}

	event := make(protocols.InternalEvent)
	event["body"] = bodyStr
	event["status_code"] = statusCode
	event["content_length"] = len(body)
	event["raw"] = string(content)
	event["response"] = string(content)
	event["all_headers"] = headerBlock
	event["header"] = headerBlock
	if active {
		// Neutron's event uses decoded charset bytes and canonical headers for
		// raw/response parts, while retaining the original header fields.
		event["raw"] = firstLine + "\r\n" + headerBlock + "\r\n" + bodyStr
		event["response"] = event["raw"]
		for k, v := range headers {
			event[strings.ToLower(strings.ReplaceAll(k, "-", "_"))] = strings.Join(v, " ")
		}
		event["content_length"] = len(body)
		if contentEncoding == "" {
			if n, err := strconv.Atoi(contentLength); err == nil && n >= 0 {
				event["content_length"] = n
			}
		}
	}

	return event, true
}

func matchPassiveRequest(req *passiveRequest, event protocols.InternalEvent) bool {
	matched, _ := matchPassiveRequestDetail(req, event)
	return matched
}

// matchPassiveRequestDetail also returns the first snippet a positive matcher
// matched.
func matchPassiveRequestDetail(req *passiveRequest, event protocols.InternalEvent) (bool, *common.MatchDetail) {
	if len(req.Matchers) == 0 {
		return false, nil
	}

	matchersCondition := req.MatchersCondition
	if matchersCondition == "" {
		matchersCondition = "or"
	}

	matchedCount := 0
	var detail *common.MatchDetail
	for i, matcher := range req.Matchers {
		matched, hits := protocols.HTTPMatch(event, matcher)
		if matched {
			matchedCount++
			for _, hit := range hits {
				if detail == nil && hit.Value != "" {
					detail = &common.MatchDetail{MatcherType: matcher.Type, MatcherIndex: i, MatcherValue: hit.Value}
				}
			}
			if matchersCondition == "or" {
				return true, detail
			}
		} else {
			if matchersCondition == "and" {
				return false, nil
			}
		}
	}

	if matchersCondition == "and" && matchedCount == len(req.Matchers) {
		return true, detail
	}

	return false, nil
}

func (r *passiveRequest) matchesURL(entry, response string) bool {
	if !r.independent || (r.Method != "" && !strings.EqualFold(r.Method, "GET")) {
		return false
	}
	if entry == "" || response == "" {
		return len(r.Path) == 1 && r.Path[0] == "{{BaseURL}}/"
	}
	base, err := url.Parse(entry)
	if err != nil || base.Host == "" {
		return false
	}
	root := base.Scheme + "://" + base.Host
	for _, p := range r.Path {
		p = strings.ReplaceAll(p, "{{RootURL}}", root)
		p = strings.ReplaceAll(p, "{{BaseURL}}", strings.TrimRight(entry, "/"))
		if strings.Contains(p, "{{") {
			continue
		}
		wanted, e := url.Parse(p)
		actual, a := url.Parse(response)
		if e == nil && a == nil {
			if wanted.Path == "" {
				wanted.Path = "/"
			}
			if actual.Path == "" {
				actual.Path = "/"
			}
			if wanted.String() == actual.String() {
				return true
			}
		}
	}
	return false
}
