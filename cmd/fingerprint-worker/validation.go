package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/chainreactors/fingers/ehole"
	native "github.com/chainreactors/fingers/fingers"
	"github.com/chainreactors/fingers/goby"
	"github.com/chainreactors/neutron/templates"
	"github.com/chainreactors/words/logic"
)

// SDK unmarshalling ignores unknown JSON fields. Preflight must reject such an
// update rather than claim complete coverage of semantics it never executed.
func validateResource(path string, data []byte) error {
	if strings.HasSuffix(path, "aliases.yaml") {
		return nil
	}
	var records []json.RawMessage
	if strings.HasSuffix(path, "ehole.json.gz") {
		var wrapper struct {
			Fingerprint []json.RawMessage `json:"fingerprint"`
		}
		if err := strictJSON(data, &wrapper); err != nil {
			return err
		}
		records = wrapper.Fingerprint
	} else if err := json.Unmarshal(data, &records); err != nil {
		return err
	}
	if records == nil {
		return fmt.Errorf("null resource collection")
	}
	var rejected []string
	for i, raw := range records {
		err := validateRecord(path, raw)
		if err != nil {
			rejected = append(rejected, fmt.Sprintf("record[%d]: %v", i, err))
		}
	}
	if len(rejected) > 0 {
		return fmt.Errorf("%s: imported=%d rejected=%d; %s", path, len(records), len(rejected), strings.Join(rejected, "; "))
	}
	return nil
}
func strictJSON(raw []byte, value any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(value)
}
func validateRecord(path string, raw []byte) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("invalid record: %v", v)
		}
	}()
	switch {
	case strings.HasSuffix(path, "fingers_http.json.gz"):
		var f native.Finger
		if err = strictJSON(raw, &f); err != nil {
			return err
		}
		if f.Name == "" || len(f.Rules) == 0 {
			return fmt.Errorf("unnamed or empty native fingerprint")
		}
		for _, r := range f.Rules {
			if r == nil || r.Regexps == nil && r.Favicon == nil {
				return fmt.Errorf("native rule has no supported matcher")
			}
		}
		for _, r := range f.Rules {
			if r.Favicon != nil && r.Regexps != nil && r.Regexps.Favicon != nil {
				return fmt.Errorf("ambiguous nested and top-level favicon")
			}
		}
		return f.Compile(false)
	case strings.HasSuffix(path, "ehole.json.gz"):
		var f ehole.Fingerprint
		if err = strictJSON(raw, &f); err != nil {
			return err
		}
		for _, v := range f.Keyword {
			if v == "" {
				return fmt.Errorf("empty EHole matcher")
			}
		}
	case strings.HasSuffix(path, "goby.json.gz"):
		var f goby.GobyFinger
		if err = strictJSON(raw, &f); err != nil {
			return err
		}
		if f.Name == "" || len(f.Rule) == 0 {
			return fmt.Errorf("unnamed or empty Goby fingerprint")
		}
		labels := map[string]bool{}
		for _, r := range f.Rule {
			if r.Label == "" || r.Feature == "" || labels[r.Label] {
				return fmt.Errorf("invalid Goby feature/label")
			}
			labels[r.Label] = true
		}
		parser := logic.NewParser(logic.NewLexer(f.Logic))
		program := parser.ParseProgram()
		if len(parser.Errors()) > 0 {
			return fmt.Errorf("Goby logic: %v", parser.Errors())
		}
		return validateGobyExpression(program.Expression, labels)
	case strings.HasSuffix(path, "fingerprinthub_web.json.gz"):
		var fields map[string]json.RawMessage
		if err = json.Unmarshal(raw, &fields); err != nil {
			return err
		}
		for field := range fields {
			switch strings.ToLower(field) {
			case "network", "tcp", "udp", "ssl", "tls":
				return fmt.Errorf("non-HTTP protocol field %q is forbidden in HTTP resources", field)
			}
		}
		var t templates.Template
		if err = strictJSON(raw, &t); err != nil {
			return err
		}
		if err = t.ValidateHTTPOnly(); err != nil {
			return err
		}
		if t.Id == "" || len(t.RequestsHTTP) > 0 && len(t.Requests) > 0 || len(t.GetRequests()) == 0 {
			return fmt.Errorf("ambiguous or missing HTTP template")
		}
		for _, r := range t.GetRequests() {
			if r == nil || len(r.Path) == 0 || len(r.Raw) > 0 || r.Unsafe || len(r.Payloads) > 0 {
				return fmt.Errorf("unsupported request generation")
			}
			if r.MatchersCondition != "" && r.MatchersCondition != "and" && r.MatchersCondition != "or" {
				return fmt.Errorf("unknown matcher condition")
			}
			for _, m := range r.Matchers {
				if m == nil {
					return fmt.Errorf("null matcher")
				}
				switch m.Type {
				case "word", "regex", "status", "size", "binary", "favicon", "dsl":
				default:
					return fmt.Errorf("unsupported matcher type %q", m.Type)
				}
				if len(m.Words)+len(m.Regex)+len(m.Status)+len(m.Size)+len(m.Binary)+len(m.Hash)+len(m.DSL) == 0 {
					return fmt.Errorf("empty matcher")
				}
				if m.Encoding != "" && m.Encoding != "hex" {
					return fmt.Errorf("unsupported matcher encoding %q", m.Encoding)
				}
			}
		}
	}
	return nil
}
func validateGobyExpression(e logic.Expression, labels map[string]bool) error {
	switch n := e.(type) {
	case *logic.Identifier:
		if !labels[n.Value] {
			return fmt.Errorf("undefined Goby label %q", n.Value)
		}
	case *logic.InfixExpression:
		if n.Operator != "&&" && n.Operator != "||" {
			return fmt.Errorf("unsupported Goby operator")
		}
		if e := validateGobyExpression(n.Left, labels); e != nil {
			return e
		}
		return validateGobyExpression(n.Right, labels)
	case *logic.PrefixExpression:
		if n.Operator != "!" {
			return fmt.Errorf("unsupported Goby prefix")
		}
		return validateGobyExpression(n.Right, labels)
	case *logic.BooleanLiteral:
	default:
		return fmt.Errorf("invalid Goby expression")
	}
	return nil
}

func checkGoby(raw json.RawMessage) (string, string, string) {
	var record struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(raw, &record)
	if err := validateRecord("resources/goby.json.gz", raw); err != nil {
		return record.Name, "unsupported", err.Error()
	}
	return record.Name, "", ""
}
