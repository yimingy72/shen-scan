package httpfpir

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	Matched     = "matched"
	NotMatched  = "not_matched"
	Unknown     = "unknown"
	Unsupported = "unsupported"
	Error       = "error"
)

// Evidence contains explicit source views, NOT a wire response. Missing map
// keys mean absent parts; present empty strings are real empty observations.
// Native UTF8 conversion, HTML parsing and icon hashing are performed by the
// offline caller using the pinned SDK, never by a network collector here.
type Evidence struct {
	Version   string            `json:"evidence_view_version"`
	Kind      string            `json:"sample_kind"` // synthetic, local_complete, real_export_gap
	Reference string            `json:"reference"`
	Complete  bool              `json:"complete"`
	EntryURL  string            `json:"entry_url"`
	FinalURL  string            `json:"final_url"`
	Parts     map[string][]byte `json:"parts"` // base64 in JSON, including invalid UTF-8
	// Each entry is one associated, complete, successful icon. No observations
	// must not be inferred as proof of absence or trigger a fetch.
	Icons []Icon `json:"icons"`
}
type Icon struct {
	URL  string `json:"url"`
	MMH3 string `json:"mmh3"`
	MD5  string `json:"md5"`
}
type Detail struct {
	Type  string `json:"type"`
	Index int    `json:"index"`
	Value string `json:"value"`
}
type Outcome struct {
	State      string  `json:"state"`
	RuleIndex  int     `json:"rule_index"`
	Version    string  `json:"version,omitempty"`
	Detail     *Detail `json:"detail,omitempty"`
	Diagnostic string  `json:"diagnostic,omitempty"`
}

func ValidateProgram(p Program) error {
	return validateProgram(p, regexp.Compile)
}

func validateProgram(p Program, compile func(string) (*regexp.Regexp, error)) error {
	if p.Mode != "passive_offline" || p.ViewVersion != ViewVersion || len(p.Rules) == 0 || len(p.Rules) > 1024 {
		return fmt.Errorf("unsupported program boundary")
	}
	switch p.Semantics {
	case "ehole-v2", "goby-bool-v1", "fingers-http-v1", "neutron-http-local-v1", "neutron-http-replay-v1", "wappalyzer-v0.2.96-header-single":
	default:
		return fmt.Errorf("unknown semantics")
	}
	nodes := 0
	var check func(Expr, int) error
	check = func(x Expr, depth int) error {
		nodes++
		if depth > 64 || nodes > 16384 {
			return fmt.Errorf("expression limits")
		}
		switch x.Op {
		case "const":
			if x.Atom != nil || len(x.Children) != 0 {
				return fmt.Errorf("malformed constant")
			}
		case "not":
			if len(x.Children) != 1 || x.Atom != nil {
				return fmt.Errorf("invalid not")
			}
		case "and", "or":
			if len(x.Children) == 0 || x.Atom != nil {
				return fmt.Errorf("empty logic")
			}
		case "atom":
			a := x.Atom
			if a == nil || len(x.Children) > 0 || len(a.Values) == 0 || len(a.Values) > 4096 || a.View == "" || (a.Condition != "and" && a.Condition != "or") {
				return fmt.Errorf("invalid atom")
			}
			switch a.View {
			case "fingers.raw", "fingers.header", "fingers.body", "goby.raw", "ehole.header", "ehole.body", "ehole.title", "icons.each.mmh3", "hub.body", "hub.all_headers", "hub.all", "hub.raw", "hub.response", "hub.status", "hub.favicon_hash", "nuclei.body", "nuclei.all_headers", "nuclei.all", "nuclei.raw", "nuclei.response", "nuclei.status", "nuclei.favicon_hash":
			default:
				if !strings.HasPrefix(a.View, "wapp.header:") || len(a.View) == len("wapp.header:") {
					return fmt.Errorf("unknown evidence view")
				}
			}
			switch a.Kind {
			case "word", "equal", "set":
			case "regex":
				for _, v := range a.Values {
					if _, e := compile(v); e != nil {
						return e
					}
				}
			default:
				return fmt.Errorf("unknown atom kind")
			}
		default:
			return fmt.Errorf("unknown expression")
		}
		for _, c := range x.Children {
			if e := check(c, depth+1); e != nil {
				return e
			}
		}
		return nil
	}
	for _, x := range p.Rules {
		if e := check(x, 0); e != nil {
			return e
		}
	}
	return nil
}

// Evaluate has no transport argument or network side effects. The mode is
// permanently offline; this API cannot activate a CatalogOnly/retained item.
func Evaluate(p Program, e Evidence) Outcome {
	if err := ValidateProgram(p); err != nil {
		return Outcome{State: Unsupported, Diagnostic: err.Error()}
	}
	if r, stop := programBoundary(p, e); stop {
		return r
	}
	return evaluateRules(p, e, regexp.Compile, nil)
}

// The reference and compiled paths share eligibility and expression semantics.
// Boundary checks precede candidate filtering, including missing views in
// branches which the boolean evaluator would otherwise short circuit.
func programBoundary(p Program, e Evidence) (Outcome, bool) {
	if e.Version != ViewVersion {
		return Outcome{State: Unsupported, Diagnostic: "evidence view version mismatch"}, true
	}
	if !e.Complete {
		return Outcome{State: Unknown, Diagnostic: "incomplete response evidence"}, true
	}
	if p.Semantics == "goby-bool-v1" {
		if _, present := e.Parts["goby.raw"]; !present {
			return Outcome{State: Unknown, Diagnostic: "missing reconstructed raw view"}, true
		}
	}
	if len(p.Paths) > 0 && !matchesURL(p.Paths, e.EntryURL, e.FinalURL) {
		return Outcome{State: NotMatched, Diagnostic: "request URL not reusable"}, true
	}
	var required func(Expr) string
	required = func(x Expr) string {
		if x.Atom != nil && !optionalView(x.Atom.View) {
			if _, present := e.Parts[x.Atom.View]; !present {
				return x.Atom.View
			}
		}
		for _, child := range x.Children {
			if missing := required(child); missing != "" {
				return missing
			}
		}
		return ""
	}
	for _, x := range p.Rules {
		if missing := required(x); missing != "" {
			return Outcome{State: Unknown, Diagnostic: "missing required evidence view: " + missing}, true
		}
	}
	return Outcome{}, false
}

func evaluateRules(p Program, e Evidence, compile func(string) (*regexp.Regexp, error), searches *int) Outcome {
	// Hub's passive profile evaluates no-icon, then each icon separately. The
	// active aggregation profile is explicitly outside this program contract.
	events := []Evidence{e}
	if p.Semantics == "neutron-http-local-v1" {
		e.Parts = cloneParts(e.Parts)
		delete(e.Parts, "hub.favicon_hash") // A supplied aggregate cannot impersonate a passive event.
		events = []Evidence{e}
		for _, icon := range e.Icons {
			c := e
			c.Parts = cloneParts(e.Parts)
			c.Parts["hub.favicon_hash"] = []byte(icon.MMH3 + " " + icon.MD5)
			events = append(events, c)
		}
	}
	for ri, x := range p.Rules {
		for _, event := range events {
			r := evalWithRegex(x, event, compile, searches)
			r.RuleIndex = ri
			if r.State == Matched {
				if p.Semantics == "ehole-v2" && r.Detail != nil {
					r.Detail.Index = 0
				}
				return r
			}
			if r.State == Error || r.State == Unknown || r.State == Unsupported {
				return r
			}
		}
	}
	return Outcome{State: NotMatched}
}

func eval(x Expr, e Evidence) Outcome {
	return evalWithRegex(x, e, regexp.Compile, nil)
}

func evalWithRegex(x Expr, e Evidence, compile func(string) (*regexp.Regexp, error), searches *int) Outcome {
	miss := Outcome{State: NotMatched}
	hit := Outcome{State: Matched}
	switch x.Op {
	case "const":
		if x.Value {
			return hit
		}
		return miss
	case "not":
		r := evalWithRegex(x.Children[0], e, compile, searches)
		if r.State == Matched {
			return miss
		}
		if r.State == NotMatched {
			return hit
		}
		return r
	case "and", "or":
		var first *Detail
		version := ""
		for _, c := range x.Children {
			r := evalWithRegex(c, e, compile, searches)
			if r.State != Matched && r.State != NotMatched {
				return r
			}
			if r.State == Matched {
				if first == nil {
					first = r.Detail
					version = r.Version
				}
				if x.Op == "or" {
					return r
				}
			} else if x.Op == "and" {
				return miss
			}
		}
		if x.Op == "and" {
			hit.Detail = first
			hit.Version = version
			return hit
		}
		return miss
	case "atom":
		a := x.Atom
		if a.View == "icons.each.mmh3" {
			for _, icon := range e.Icons {
				for _, v := range a.Values {
					if icon.MMH3 == v {
						return Outcome{State: Matched, Detail: &Detail{Type: a.DetailType, Index: a.Index, Value: v}}
					}
				}
			}
			return miss
		}
		rawValue, present := e.Parts[a.View]
		value := string(rawValue)
		// Source part resolvers return false BEFORE applying negative.
		if !present {
			if optionalView(a.View) {
				return miss
			}
			return Outcome{State: Unknown, Diagnostic: "missing required evidence view: " + a.View}
		}
		if a.Fold {
			value = strings.ToLower(value)
		}
		count := 0
		var detail *Detail
		version := ""
		for _, v := range a.Values {
			match := false
			snippet := v
			switch a.Kind {
			case "word":
				target := v
				if a.Fold {
					target = strings.ToLower(v)
					snippet = target
				}
				match = strings.Contains(value, target)
			case "equal":
				match = value == v
				snippet = value
			case "set":
				for _, observed := range strings.Fields(value) {
					if observed == v {
						match = true
						break
					}
				}
			case "regex":
				re, err := compile(v)
				if err != nil {
					return Outcome{State: Error, Diagnostic: err.Error()}
				}
				if searches != nil {
					*searches++
				}
				groups := re.FindStringSubmatch(value)
				match = groups != nil
				if match {
					snippet = groups[0]
					if a.Capture >= 0 {
						snippet = v
						if a.Capture < len(groups) {
							version = strings.TrimSpace(groups[a.Capture])
						}
					} else if strings.HasPrefix(a.View, "hub.") || strings.HasPrefix(a.View, "nuclei.") {
						// Neutron emits all occurrences; Hub's output projection
						// chooses its first nonempty hit, not the first match.
						snippet = ""
						if searches != nil {
							*searches++
						}
						for _, hit := range re.FindAllString(value, -1) {
							if hit != "" {
								snippet = hit
								break
							}
						}
					}
				}
			}
			if match {
				count++
				if detail == nil && snippet != "" {
					detail = &Detail{Type: a.DetailType, Index: a.Index, Value: snippet}
				}
				if a.Condition == "or" {
					break
				}
			} else if a.Condition == "and" {
				break
			}
		}
		matched := count > 0
		if a.Condition == "and" {
			matched = count == len(a.Values)
		}
		if a.Negative {
			matched = !matched
			detail = nil
		}
		// Neutron's status dispatcher returns its observed code as a snippet
		// even for a successful negative matcher; word/regex/hash do not.
		if matched && a.DetailType == "status" && a.Kind == "equal" {
			detail = &Detail{Type: a.DetailType, Index: a.Index, Value: value}
		}
		if matched {
			return Outcome{State: Matched, Detail: detail, Version: version}
		}
		return miss
	}
	return Outcome{State: Unsupported}
}

func optionalView(view string) bool {
	return strings.HasPrefix(view, "wapp.header:") || view == "hub.favicon_hash" || view == "nuclei.favicon_hash" || view == "icons.each.mmh3"
}

func cloneParts(m map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(m)+1)
	for k, v := range m {
		out[k] = v
	}
	return out
}
func matchesURL(paths []string, entry, response string) bool {
	base, err := url.Parse(entry)
	if err != nil || base.Host == "" || response == "" {
		return false
	}
	for _, path := range paths {
		path = strings.ReplaceAll(path, "{{RootURL}}", base.Scheme+"://"+base.Host)
		path = strings.ReplaceAll(path, "{{BaseURL}}", strings.TrimRight(entry, "/"))
		want, w := url.Parse(path)
		got, g := url.Parse(response)
		if w != nil || g != nil {
			continue
		}
		if want.Path == "" {
			want.Path = "/"
		}
		if got.Path == "" {
			got.Path = "/"
		}
		if want.String() == got.String() {
			return true
		}
	}
	return false
}
