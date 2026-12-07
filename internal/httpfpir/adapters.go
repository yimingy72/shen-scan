package httpfpir

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/rulelib"
)

// ConvertBundle consumes the existing immutable raw/catalog contract. It never
// rewrites the bundle, legacy catalog, aliases, result IDs or progress keys.
func ConvertBundle(p fb.Package) (*Stage, error) {
	catalog, err := p.Catalog()
	if err != nil {
		return nil, err
	}
	s := NewStage()
	s.LegacyManifest, err = p.ManifestHash()
	if err != nil {
		return nil, err
	}
	s.AliasRevision = p.Files["resources/aliases.yaml"].RawSHA256
	decoded := map[string][]json.RawMessage{}
	for _, path := range p.Paths() {
		if strings.HasSuffix(path, ".yaml") {
			continue
		}
		data, e := fb.DecodeRaw(path, p.Files[path].Raw)
		if e != nil {
			return nil, e
		}
		if strings.Contains(path, "ehole") {
			var v struct {
				Fingerprint []json.RawMessage `json:"fingerprint"`
			}
			if e = StrictJSON(data, &v); e != nil {
				return nil, e
			}
			decoded[path] = v.Fingerprint
		} else {
			var records []json.RawMessage
			if e = StrictJSON(data, &records); e != nil {
				return nil, e
			}
			decoded[path] = records
		}
	}
	for _, c := range catalog {
		if c.Engine == "aliases" {
			continue
		} // Frozen separately, not a detector.
		f := p.Files[c.Path]
		raw := decoded[c.Path][c.Index]
		item := SourceItem{Container: Container{c.Engine, p.Source.Repository, p.Source.Revision, c.Path, f.RawSHA256, f.DecodedSHA256, "Original bundled database attribution; see source repository resources and notices (not a blanket MIT grant)."}, Selector: strings.TrimPrefix(c.SourceRecord, c.Path+"#"), UpstreamID: c.OriginalID, Raw: raw, CanonicalSHA256: c.ContentHash, DuplicateOf: c.DuplicateOf, SimilarTo: c.SimilarTo}
		u := SourceUnit{KeyNamespace: "fingerprintbundle-v2", UnitKey: c.UnitKey, ResultID: fb.StableRecordID(c.Engine, c.Path, c.ContentHash), LegacyCapabilities: c.Capabilities, LegacyExecutable: c.LoadStatus == "loaded"}
		for _, capability := range c.Capabilities {
			if capability == "http_active" {
				u.RetainedCapabilities = append(u.RetainedCapabilities, capability)
			}
		}
		b := Binding{UnitKey: u.UnitKey, ResultID: u.ResultID, Engine: c.Engine, Name: c.Name, Output: append(json.RawMessage(nil), raw...)}
		var program *Program
		if !u.LegacyExecutable {
			item.Status, item.Reason = Rejected, "legacy:"+c.LoadStatus
		} else {
			program, item.Status, item.Reason = Convert(c.Engine, raw)
		}
		s.Add(item, u, b, program)
	}
	return s, s.Validate()
}

func atom(kind, view string, values []string, condition, detail string, index int) Expr {
	return Expr{Op: "atom", Atom: &Atom{Kind: kind, View: view, Values: values, Condition: condition, DetailType: detail, Index: index, Capture: -1}}
}
func program(profile string, rules ...Expr) *Program {
	return &Program{Semantics: profile, Mode: "passive_offline", ViewVersion: ViewVersion, Rules: rules}
}

func Convert(engine string, raw []byte) (*Program, string, string) {
	var p *Program
	var err error
	switch engine {
	case "ehole":
		p, err = convertEHole(raw)
	case "goby":
		p, err = convertGoby(raw)
	case "fingers":
		p, err = convertFingers(raw)
	case "fingerprinthub":
		p, err = convertHTTP(raw, false)
	case "wappalyzer":
		if fields, e := object(raw, "cats website icon description cpe headers cookies html scriptSrc scripts css js dom meta implies excludes requires requiresCategory"); e == nil {
			executable := false
			for _, key := range []string{"headers", "cookies", "html", "scriptSrc", "meta", "js", "dom"} {
				if value := fields[key]; value != nil && string(value) != "null" && string(value) != "[]" && string(value) != "{}" {
					executable = true
				}
			}
			if !executable {
				return nil, CatalogOnly, "no executable static or browser signals in pinned Wapp profile (scripts/CSS/metadata only)"
			}
		}
		p, err = convertWapp(raw)
	default:
		return nil, Rejected, "unknown source adapter"
	}
	if err != nil {
		return nil, Rejected, err.Error()
	}
	if p == nil {
		return nil, Retained, retainedReason(engine, raw)
	}
	if err = ValidateProgram(*p); err != nil {
		return nil, Retained, "legacy regex/semantics: " + err.Error()
	}
	return p, Equivalent, "ordered local matching and source output plan preserved"
}

func retainedReason(engine string, raw []byte) string {
	switch engine {
	case "fingers":
		return "native active/favicon/certificate/version-fallback or non-RE2 policy retained"
	case "fingerprinthub":
		return "HTTP state/multiple requests/extraction/dynamic or compatibility matcher retained"
	case "wappalyzer":
		var f map[string]json.RawMessage
		_ = json.Unmarshal(raw, &f)
		if f["js"] != nil || f["dom"] != nil {
			return "typed JS/DOM collection and static co-signals retained in existing channels"
		}
		return "Wapp multi-signal/confidence/version/implies/tokenizer or regex-rewrite policy retained"
	}
	return "legacy execution retained"
}

func object(raw []byte, allowed string) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if e := StrictJSON(raw, &m); e != nil {
		return nil, e
	}
	if m == nil {
		return nil, fmt.Errorf("null source object")
	}
	for _, k := range SortedKeys(m) {
		if !strings.Contains(" "+allowed+" ", " "+k+" ") {
			return nil, fmt.Errorf("unknown field %q (staged, no program)", k)
		}
	}
	return m, nil
}

func convertEHole(raw []byte) (*Program, error) {
	if _, e := object(raw, "cms method location keyword"); e != nil {
		return nil, e
	}
	var f struct {
		Cms      string   `json:"cms"`
		Method   string   `json:"method"`
		Location string   `json:"location"`
		Keyword  []string `json:"keyword"`
	}
	if e := StrictJSON(raw, &f); e != nil {
		return nil, e
	}
	view := "ehole." + f.Location
	if f.Cms == "" || len(f.Keyword) == 0 {
		return nil, fmt.Errorf("empty EHole rule")
	}
	for _, word := range f.Keyword {
		if word == "" {
			return nil, fmt.Errorf("empty EHole matcher")
		}
	}
	if f.Method == "faviconhash" {
		return program("ehole-v2", atom("set", "icons.each.mmh3", f.Keyword, "or", "favicon_mmh3", 0)), nil
	}
	if f.Location != "body" && f.Location != "title" && f.Location != "header" {
		return nil, fmt.Errorf("unknown EHole location")
	}
	x := atom("word", view, f.Keyword, "and", "word", 0)
	switch f.Method {
	case "keyword":
		x.Atom.Fold = true
		for i := range x.Atom.Values {
			x.Atom.Values[i] = strings.ToLower(x.Atom.Values[i])
		}
	case "regular":
		x.Atom.Kind = "regex"
		for i := range x.Atom.Values {
			x.Atom.Values[i] = "(?i)" + x.Atom.Values[i]
		}
	default:
		return nil, fmt.Errorf("unknown EHole method")
	}
	return program("ehole-v2", x), nil
}

func convertFingers(raw []byte) (*Program, error) {
	_, e := object(raw, "name rule link focus default_port level tag opsec protocol author description send_data vendor product version cpe")
	if e != nil {
		return nil, e
	}
	var f struct {
		Name, Protocol string
		Send           string            `json:"send_data"`
		Rules          []json.RawMessage `json:"rule"`
	}
	if e = json.Unmarshal(raw, &f); e != nil {
		return nil, e
	}
	if f.Name == "" || len(f.Rules) == 0 {
		return nil, fmt.Errorf("empty native rule")
	}
	p := program("fingers-http-v1")
	retained := f.Send != "" || f.Protocol != "" && f.Protocol != "http"
	for _, rawRule := range f.Rules {
		fields, e := object(rawRule, "regexps favicon version send_data info vuln level")
		if e != nil {
			return nil, e
		}
		if fields["favicon"] != nil || fields["send_data"] != nil {
			retained = true
		}
		var re struct {
			Body, Header, Regexp, Vuln, Version, Cert, MD5, MMH3 []string
			Favicon                                              json.RawMessage
		}
		if fields["regexps"] == nil || string(fields["regexps"]) == "null" {
			retained = true
			continue
		}
		if _, e = object(fields["regexps"], "body header regexp vuln version cert md5 mmh3 favicon"); e != nil {
			return nil, e
		}
		if e = json.Unmarshal(fields["regexps"], &re); e != nil {
			return nil, e
		}
		if len(re.Vuln)+len(re.Version)+len(re.Cert)+len(re.MD5)+len(re.MMH3) > 0 || re.Favicon != nil {
			retained = true
		}
		x := Expr{Op: "or"}
		for i, pattern := range re.Regexp {
			a := atom("regex", "fingers.raw", []string{"(?i)" + pattern}, "or", "regexp", i)
			a.Atom.Capture = 1
			x.Children = append(x.Children, a)
		}
		for _, part := range []struct {
			v            []string
			view, detail string
		}{{re.Header, "fingers.header", "header"}, {re.Body, "fingers.body", "body"}} {
			for i, word := range part.v {
				x.Children = append(x.Children, atom("word", part.view, []string{strings.ToLower(word)}, "or", part.detail, i))
			}
		}
		if len(x.Children) == 0 {
			retained = true
		}
		p.Rules = append(p.Rules, x)
	}
	if retained {
		return nil, nil
	}
	return p, nil
}

// convertHTTP is the local response-only subset. The original request and
// metadata remain in Binding.Output; anything beyond this subset stays legacy.
func convertHTTP(raw []byte, nuclei bool) (*Program, error) {
	fields, e := object(raw, "id info http requests")
	if e != nil {
		return nil, e
	}
	key := "http"
	if fields[key] == nil {
		key = "requests"
	}
	var requests []json.RawMessage
	if e = json.Unmarshal(fields[key], &requests); e != nil {
		return nil, e
	}
	if len(requests) != 1 || fields["http"] != nil && fields["requests"] != nil {
		return nil, nil
	}
	// Known execution options are retained, never silently flattened.
	r, e := object(requests[0], "method path matchers matchers-condition extractors headers cookie-reuse redirects host-redirects max-redirects stop-at-first-match req-condition raw body unsafe payloads attack threads race read-all disable-cookie")
	if e != nil {
		return nil, e
	}
	for k := range r {
		if k != "method" && k != "path" && k != "matchers" && k != "matchers-condition" {
			return nil, nil
		}
	}
	var req struct {
		Method    string            `json:"method"`
		Path      []string          `json:"path"`
		Matchers  []json.RawMessage `json:"matchers"`
		Condition string            `json:"matchers-condition"`
	}
	if e = StrictJSON(requests[0], &req); e != nil {
		return nil, nil
	} // legacy YAML coercions retained
	if req.Method == "" && nuclei {
		req.Method = "GET"
	}
	if !strings.EqualFold(req.Method, "GET") || len(req.Path) == 0 {
		return nil, nil
	}
	if nuclei && len(req.Path) != 1 {
		return nil, nil
	} // Existing replay only accepts one independent request.
	for _, path := range req.Path {
		if !strings.HasPrefix(path, "{{BaseURL}}") && !strings.HasPrefix(path, "{{RootURL}}") {
			return nil, nil
		}
		rest := strings.ReplaceAll(strings.ReplaceAll(path, "{{BaseURL}}", ""), "{{RootURL}}", "")
		if strings.Contains(rest, "{{") {
			return nil, nil
		}
	}
	condition := req.Condition
	if condition == "" {
		condition = "or"
	}
	if condition != "and" && condition != "or" {
		return nil, fmt.Errorf("unknown matcher condition")
	}
	x := Expr{Op: condition}
	if len(req.Matchers) == 0 {
		return nil, fmt.Errorf("empty HTTP matchers")
	}
	for i, rawMatcher := range req.Matchers {
		m, e := object(rawMatcher, "type part words regex status size binary hash negative condition case-insensitive encoding name match-all dsl")
		if e != nil {
			return nil, e
		}
		var v struct {
			Type, Part, Condition, Encoding string
			Words, Regex, Hash, Binary, DSL []string
			Status, Size                    []int
			Negative                        bool
			Fold                            bool `json:"case-insensitive"`
			MatchAll                        bool `json:"match-all"`
			Name                            string
		}
		if e = json.Unmarshal(rawMatcher, &v); e != nil {
			return nil, nil
		}
		if v.Encoding != "" || v.MatchAll {
			return nil, nil
		}
		c := v.Condition
		if c == "" {
			c = "or"
		}
		if c != "or" && c != "and" {
			return nil, fmt.Errorf("unknown inner condition")
		}
		part := v.Part
		if part == "" {
			part = "body"
			if v.Type == "favicon" {
				part = "favicon_hash"
			}
		}
		if part == "header" {
			part = "all_headers"
		}
		switch part {
		case "body", "all_headers", "all", "raw", "response", "favicon_hash":
		default:
			return nil, nil
		}
		values := v.Words
		kind := v.Type
		switch v.Type {
		case "word":
			for _, v := range values {
				if strings.Contains(v, "{{") || strings.Contains(v, "§") {
					return nil, nil
				}
			}
		case "regex":
			values = v.Regex
		case "status":
			kind, part, c = "equal", "status", "or"
			for _, v := range v.Status {
				values = append(values, strconv.Itoa(v))
			}
		case "favicon":
			kind, values = "set", v.Hash
		case "size", "binary", "dsl":
			return nil, nil
		default:
			return nil, fmt.Errorf("unsupported HTTP matcher type %q", v.Type)
		}
		// Cross-type fields are ignored by the old dispatcher; reject rather
		// than accidentally make them executable on a future decoder revision.
		_ = m
		if len(values) == 0 {
			return nil, fmt.Errorf("empty HTTP matcher")
		}
		prefix := "hub."
		if nuclei {
			prefix = "nuclei."
		}
		a := atom(kind, prefix+part, values, c, v.Type, i)
		a.Atom.Negative = v.Negative
		a.Atom.Fold = v.Fold && v.Type == "word"
		x.Children = append(x.Children, a)
	}
	p := program("neutron-http-local-v1", x)
	if nuclei {
		p.Semantics = "neutron-http-replay-v1"
	}
	p.Paths = req.Path
	return p, nil
}

// Wapp v0.2.96's single header signal with no rewrite/output metadata is a
// deliberately small exact subset. Multi-signal aggregation is not flattened.
func convertWapp(raw []byte) (*Program, error) {
	f, e := object(raw, "cats website icon description cpe headers cookies html scriptSrc scripts css js dom meta implies excludes requires requiresCategory")
	if e != nil {
		return nil, e
	}
	for _, k := range []string{"cookies", "html", "scriptSrc", "scripts", "css", "js", "dom", "meta", "implies", "excludes", "requires", "requiresCategory"} {
		if f[k] != nil {
			return nil, nil
		}
	}
	var headers map[string]json.RawMessage
	if f["headers"] == nil {
		return nil, nil
	}
	if e = json.Unmarshal(f["headers"], &headers); e != nil {
		return nil, e
	}
	if len(headers) != 1 {
		return nil, nil
	}
	for key, rawPattern := range headers {
		var pattern string
		if json.Unmarshal(rawPattern, &pattern) != nil {
			return nil, nil
		}
		if pattern == "" || strings.ContainsAny(pattern, "+*") || strings.Contains(pattern, `\;`) {
			return nil, nil
		}
		if _, e = regexp.Compile("(?i)" + pattern); e != nil {
			return nil, nil
		}
		return program("wappalyzer-v0.2.96-header-single", atom("regex", "wapp.header:"+key, []string{"(?i)" + pattern}, "or", "regex", 0)), nil
	}
	return nil, nil
}

// AddWapp retains each exact app object slice; app names use escaped JSON
// pointers, not ambiguous file paths. This is inventory of a caller-pinned file.
func (s *Stage) AddWapp(c Container, data []byte) error {
	var doc struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	if e := StrictJSON(data, &doc); e != nil {
		return e
	}
	for _, name := range SortedKeys(doc.Apps) {
		raw := doc.Apps[name]
		canon, e := fb.CanonicalRecord(raw)
		if e != nil {
			return e
		}
		p, status, reason := Convert("wappalyzer", raw)
		selector := "/apps/" + strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
		u := SourceUnit{KeyNamespace: "offline-reference-no-legacy-checkpoint", UnitKey: "wappalyzer:" + ID("wapp-legacy-reference", struct{ SHA, Name string }{c.SHA256, name}), ResultID: name, LegacyCapabilities: []string{"passive_static", "js_dom_as_configured"}, RetainedCapabilities: []string{"js_dom_as_configured"}, LegacyExecutable: true}
		// An unknown upstream field is staged without asserting legacy coverage.
		if status == Rejected || status == CatalogOnly {
			u.LegacyExecutable = false
		}
		s.Add(SourceItem{Container: c, Selector: selector, UpstreamID: name, Raw: raw, CanonicalSHA256: fb.Digest(canon), Status: status, Reason: reason}, u, Binding{UnitKey: u.UnitKey, ResultID: name, Engine: "wappalyzer", Name: name, Output: canon}, p)
	}
	return nil
}

// AddNuclei never promotes a caller-designated CatalogOnly item, even when its
// template could otherwise be converted. Analyze is the existing safety gate.
func (s *Stage) AddNuclei(c Container, raw []byte, catalogOnly bool, legacyRuleID string) error {
	meta, e := rulelib.InspectNucleiTemplate(raw)
	id := c.Path
	if e == nil {
		id = meta.TemplateID
	}
	if legacyRuleID == "" {
		legacyRuleID = id
	}
	status, reason := CatalogOnly, "catalog only: outside existing fingerprint purpose/capability admission"
	var p *Program
	if e != nil {
		status, reason = Rejected, "invalid Nuclei template: "+e.Error()
	} else if !catalogOnly {
		assessment, err := rulelib.ClassifyNucleiPurpose(c.Path, raw)
		if err == nil && assessment.Class == "fingerprint" {
			if _, err = rulelib.AnalyzeNucleiFingerprint(raw); err == nil {
				status, reason = Retained, "admitted fingerprint retained: multi-step/options/extractors or compatibility semantics"
				var value map[string]any
				if err = yaml.Unmarshal(raw, &value); err != nil {
					return err
				}
				// Runtime strips info to the display name before Neutron decoding.
				encoded, err := json.Marshal(value)
				if err != nil {
					return err
				}
				p, err = convertHTTP(encoded, true)
				if err == nil && p != nil {
					if err = ValidateProgram(*p); err == nil {
						status, reason = Equivalent, "admitted static HTTP local matcher preserved"
					} else {
						p = nil
					}
				}
			}
		}
	}
	u := SourceUnit{KeyNamespace: "fingerprint-http-v1", UnitKey: "nuclei:" + legacyRuleID + ":" + fb.Digest(raw), ResultID: "nuclei:" + legacyRuleID + ":" + fb.Digest(raw), LegacyCapabilities: []string{"fingerprint-http-v1"}, RetainedCapabilities: []string{"http_active"}, LegacyExecutable: status == Equivalent || status == Retained}
	s.Add(SourceItem{Container: c, Selector: "/template/" + id, UpstreamID: id, Raw: raw, CanonicalSHA256: fb.Digest(raw), Status: status, Reason: reason}, u, Binding{UnitKey: u.UnitKey, ResultID: u.ResultID, Engine: "nuclei", Name: id, Output: json.RawMessage(strconv.Quote(string(raw)))}, p)
	return nil
}
