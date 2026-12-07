package httpfpir

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
)

type GobyFeature struct {
	Label   string `json:"label"`
	Feature string `json:"feature"`
	Equal   bool   `json:"is_equal"`
}
type GobyRule struct {
	Name  string        `json:"name"`
	Logic string        `json:"logic"`
	Rules []GobyFeature `json:"rule"`
}

func convertGoby(raw []byte) (*Program, error) {
	if _, e := object(raw, "name logic rule"); e != nil {
		return nil, e
	}
	var f GobyRule
	if e := StrictJSON(raw, &f); e != nil {
		return nil, e
	}
	var source struct {
		Rules []json.RawMessage `json:"rule"`
	}
	_ = json.Unmarshal(raw, &source)
	for _, r := range source.Rules {
		if _, e := object(r, "label feature is_equal"); e != nil {
			return nil, e
		}
	}
	if f.Name == "" || len(f.Rules) == 0 {
		return nil, fmt.Errorf("empty Goby rule")
	}
	labels := map[string]Expr{}
	for i, r := range f.Rules {
		if r.Label == "" || r.Feature == "" || labels[r.Label].Op != "" {
			return nil, fmt.Errorf("invalid Goby feature/label")
		}
		x := atom("word", "goby.raw", []string{strings.ToLower(r.Feature)}, "or", "word", i)
		x.Atom.Negative = !r.Equal
		labels[r.Label] = x
	}
	parser := boolParser{s: f.Logic, labels: labels}
	x, e := parser.expr(0)
	if e != nil {
		return nil, e
	}
	parser.space()
	if parser.pos != len(parser.s) {
		return nil, fmt.Errorf("trailing Goby logic at %d", parser.pos)
	}
	return program("goby-bool-v1", x), nil
}

// The source's &&/||/! grammar is small; the offline parser validates full
// consumption and label references instead of accepting a partial expression.
type boolParser struct {
	s      string
	pos    int
	labels map[string]Expr
}

func (p *boolParser) space() {
	for p.pos < len(p.s) && unicode.IsSpace(rune(p.s[p.pos])) {
		p.pos++
	}
}
func (p *boolParser) take(s string) bool {
	p.space()
	if strings.HasPrefix(p.s[p.pos:], s) {
		p.pos += len(s)
		return true
	}
	return false
}
func (p *boolParser) expr(depth int) (Expr, error) {
	x, e := p.and(depth + 1)
	if e != nil {
		return x, e
	}
	for p.take("||") {
		y, e := p.and(depth + 1)
		if e != nil {
			return x, e
		}
		x = Expr{Op: "or", Children: []Expr{x, y}}
	}
	return x, nil
}
func (p *boolParser) and(depth int) (Expr, error) {
	x, e := p.unary(depth + 1)
	if e != nil {
		return x, e
	}
	for p.take("&&") {
		y, e := p.unary(depth + 1)
		if e != nil {
			return x, e
		}
		x = Expr{Op: "and", Children: []Expr{x, y}}
	}
	return x, nil
}
func (p *boolParser) unary(depth int) (Expr, error) {
	if depth > 64 {
		return Expr{}, fmt.Errorf("Goby expression depth limit")
	}
	if p.take("!") {
		x, e := p.unary(depth + 1)
		return Expr{Op: "not", Children: []Expr{x}}, e
	}
	if p.take("(") {
		x, e := p.expr(depth + 1)
		if e != nil {
			return x, e
		}
		if !p.take(")") {
			return x, fmt.Errorf("unclosed Goby group")
		}
		return x, nil
	}
	p.space()
	start := p.pos
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c >= '0' && c <= '9' {
			p.pos++
		} else {
			break
		}
	}
	name := p.s[start:p.pos]
	if name == "true" || name == "false" {
		return Expr{Op: "const", Value: name == "true"}, nil
	}
	if x, ok := p.labels[name]; ok {
		return x, nil
	}
	return Expr{}, fmt.Errorf("invalid/undefined Goby label %q", name)
}

// GobyCandidate preserves the baseline rdp-inside-word assessment. The caller
// must suppress this reason if another hit independently supports the product.
func GobyCandidate(p Program, raw string) string {
	raw = strings.ToLower(raw)
	if !strings.Contains(raw, "rdp") {
		return ""
	}
	word := func(b byte) bool { return b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '_' || b >= 128 }
	for offset := 0; offset < len(raw); {
		i := strings.Index(raw[offset:], "rdp")
		if i < 0 {
			break
		}
		i += offset
		if (i == 0 || !word(raw[i-1])) && (i+3 == len(raw) || !word(raw[i+3])) {
			return ""
		}
		offset = i + 3
	}
	var remove func(Expr) Expr
	remove = func(x Expr) Expr {
		if x.Atom != nil && x.Atom.Kind == "word" && !x.Atom.Negative && len(x.Atom.Values) == 1 && x.Atom.Values[0] == "rdp" {
			return Expr{Op: "const", Value: false}
		}
		x.Children = append([]Expr(nil), x.Children...)
		for i, c := range x.Children {
			x.Children[i] = remove(c)
		}
		return x
	}
	for _, x := range p.Rules {
		r := eval(remove(x), Evidence{Complete: true, Parts: map[string][]byte{"goby.raw": []byte(raw)}})
		if r.State == NotMatched {
			return "goby_rdp_inside_word_required"
		}
	}
	return ""
}

// GobyDetail is selected by original feature order, independently of boolean
// short-circuit order (which is not an output policy).
func GobyDetail(rawPlan []byte, raw string) *Detail {
	var f GobyRule
	_ = json.Unmarshal(rawPlan, &f)
	for i, r := range f.Rules {
		v := strings.ToLower(r.Feature)
		if r.Equal && strings.Contains(raw, v) {
			return &Detail{Type: "word", Index: i, Value: v}
		}
	}
	return nil
}
