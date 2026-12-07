// Package httpfpir is an offline, versioned HTTP fingerprint staging contract.
// It is deliberately not imported by Agent, Control or either helper runtime.
package httpfpir

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"
	"unicode/utf8"

	fb "scanplatform/internal/fingerprintbundle"
)

const (
	Schema           = "shen-http-fp-ir-v1"
	Canonicalization = "json-struct-framed-v1"
	AdapterVersion   = "offline-adapters-v2"
	ViewVersion      = "http-offline-views-v2"
	Profile          = "offline-baseline-9338281-v2"
	Equivalent       = "equivalent"
	Retained         = "retained_legacy"
	CatalogOnly      = "catalog_only"
	Rejected         = "rejected"
	MaxBytes         = 96 << 20
)

// Container references the exact input bytes, including gzip framing. The CLI
// stores these in blobs/<sha256>; Raw below is the exact decoded item slice.
type Container struct {
	Source        string `json:"source"`
	Repository    string `json:"repository"`
	Revision      string `json:"revision"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	DecodedSHA256 string `json:"decoded_sha256"`
	Notice        string `json:"notice"`
}

type SourceItem struct {
	ID              string    `json:"source_item_id"`
	Container       Container `json:"container"`
	Selector        string    `json:"selector"`
	UpstreamID      string    `json:"upstream_id"`
	Raw             []byte    `json:"raw"`
	RawSHA256       string    `json:"raw_sha256"`
	CanonicalSHA256 string    `json:"canonical_sha256"`
	Status          string    `json:"status"`
	Reason          string    `json:"reason"`
	DuplicateOf     string    `json:"duplicate_of,omitempty"`
	SimilarTo       string    `json:"similar_to,omitempty"`
}

// Expr is an ordered, typed boolean tree. Not is logical negation; Atom.Negative
// is source matcher negation AFTER resolving a present evidence part.
type Expr struct {
	Op       string `json:"op"`
	Children []Expr `json:"children,omitempty"`
	Atom     *Atom  `json:"atom,omitempty"`
	Value    bool   `json:"value,omitempty"`
}

type Atom struct {
	Kind       string   `json:"kind"`
	View       string   `json:"view"`
	Values     []string `json:"values"`
	Condition  string   `json:"condition"`
	Negative   bool     `json:"negative"`
	Fold       bool     `json:"fold"`
	DetailType string   `json:"detail_type"`
	Index      int      `json:"index"`
	Capture    int      `json:"capture"`
}

type Program struct {
	Semantics   string `json:"semantics"`
	Mode        string `json:"mode"`
	ViewVersion string `json:"evidence_view_version"`
	// Nonempty Paths require exact reuse of an existing GET response. No network
	// transport, scheduling, redirects, or active compatibility are provided.
	Paths []string `json:"paths,omitempty"`
	Rules []Expr   `json:"ordered_rules"`
}

type Binding struct {
	ID        string `json:"binding_id"`
	ProgramID string `json:"program_id"`
	ItemID    string `json:"source_item_id"`
	UnitKey   string `json:"legacy_unit_key"`
	ResultID  string `json:"legacy_result_id"`
	Engine    string `json:"engine"`
	Name      string `json:"name"`
	// This is the unchanged source-specific output plan (including focus,
	// confidence/version policies, tags and metadata), not part of shared truth.
	Output json.RawMessage `json:"output_plan"`
}

type SourceUnit struct {
	KeyNamespace       string   `json:"key_namespace"`
	ItemID             string   `json:"source_item_id"`
	UnitKey            string   `json:"legacy_unit_key"`
	ResultID           string   `json:"legacy_result_id"`
	LegacyCapabilities []string `json:"legacy_capabilities"`
	// A converted local matcher does not convert its old active/browser plan.
	RetainedCapabilities []string `json:"retained_capabilities,omitempty"`
	LegacyExecutable     bool     `json:"legacy_executable"`
	BindingIDs           []string `json:"binding_ids"`
}

// Stage is never a production publication or an execution profile. Rejections
// and retained units remain here; no API promotes them to runnable programs.
type Stage struct {
	Schema           string             `json:"schema"`
	Canonicalization string             `json:"canonicalization"`
	AdapterVersion   string             `json:"adapter_version"`
	SemanticsProfile string             `json:"semantics_profile"`
	ViewVersion      string             `json:"evidence_view_version"`
	AliasRevision    string             `json:"alias_revision"`
	LegacyManifest   string             `json:"legacy_manifest"`
	Items            []SourceItem       `json:"items"`
	Programs         map[string]Program `json:"programs"`
	Bindings         []Binding          `json:"bindings"`
	Units            []SourceUnit       `json:"source_units"`
}

func NewStage() *Stage {
	return &Stage{Schema: Schema, Canonicalization: Canonicalization, AdapterVersion: AdapterVersion, SemanticsProfile: Profile, ViewVersion: ViewVersion, Programs: map[string]Program{}}
}

// ID domain separates object kinds and length frames canonical JSON. Struct
// fields have fixed order, map keys use encoding/json's lexical ordering,
// arrays retain source order, defaults are explicit, binary uses base64.
// No regex, boolean, name or alias normalization is used to infer equivalence.
func ID(domain string, value any) string {
	b, err := json.Marshal(value)
	if err != nil {
		panic(err)
	} // Only validated, closed Go contract types enter.
	h := sha256.New()
	for _, part := range [][]byte{[]byte(Schema), []byte(Canonicalization), []byte(domain), b} {
		_ = binary.Write(h, binary.BigEndian, uint64(len(part)))
		_, _ = h.Write(part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// StrictJSON rejects unknown fields, duplicate keys, invalid UTF-8, excess
// nesting and trailing input before decoding any source or portable artifact.
func StrictJSON(data []byte, out any) error {
	if len(data) == 0 || len(data) > MaxBytes || !utf8.Valid(data) {
		return fmt.Errorf("invalid JSON size/UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	// encoding/json accepts case-folded struct aliases even with
	// DisallowUnknownFields. Check the declared exact names while walking;
	// map keys and RawMessage source payloads remain open, but not duplicate.
	fields := map[reflect.Type]map[string]reflect.Type{}
	var walk func(int, reflect.Type) error
	walk = func(depth int, typ reflect.Type) error {
		if depth > 256 {
			return fmt.Errorf("JSON nesting limit")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		for typ != nil && typ.Kind() == reflect.Pointer {
			typ = typ.Elem()
		}
		if typ == reflect.TypeFor[json.RawMessage]() {
			typ = nil
		}
		switch delim {
		case '{':
			var keys map[string]reflect.Type
			if typ != nil && typ.Kind() == reflect.Struct {
				keys = fields[typ]
				if keys == nil {
					keys = map[string]reflect.Type{}
					for i := 0; i < typ.NumField(); i++ {
						f := typ.Field(i)
						if f.PkgPath != "" {
							continue
						}
						key := strings.Split(f.Tag.Get("json"), ",")[0]
						if key == "-" {
							continue
						}
						if key == "" {
							key = f.Name
						}
						keys[key] = f.Type
					}
					fields[typ] = keys
				}
			}
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return e
				}
				key := k.(string)
				if seen[key] {
					return fmt.Errorf("duplicate JSON key %q", key)
				}
				seen[key] = true
				var child reflect.Type
				if keys != nil {
					var exists bool
					child, exists = keys[key]
					if !exists {
						return fmt.Errorf("unknown/noncanonical JSON field %q in %s", key, typ)
					}
				} else if typ != nil && typ.Kind() == reflect.Map {
					child = typ.Elem()
				}
				if e = walk(depth+1, child); e != nil {
					return e
				}
			}
		case '[':
			var child reflect.Type
			if typ != nil && (typ.Kind() == reflect.Array || typ.Kind() == reflect.Slice) {
				child = typ.Elem()
			}
			for d.More() {
				if e := walk(depth+1, child); e != nil {
					return e
				}
			}
		default:
			return fmt.Errorf("unexpected JSON delimiter")
		}
		_, err = d.Token()
		return err
	}
	if err := walk(0, reflect.TypeOf(out)); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("trailing JSON")
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(out)
}

func (s *Stage) Add(item SourceItem, unit SourceUnit, binding Binding, p *Program) {
	item.RawSHA256 = fb.Digest(item.Raw)
	item.ID = ID("source-item", struct {
		Container        Container
		Selector, RawSHA string
	}{item.Container, item.Selector, item.RawSHA256})
	unit.ItemID = item.ID
	if p != nil && item.Status == Equivalent {
		binding.Output, _ = fb.CanonicalRecord(binding.Output)
		binding.ProgramID = ID("program", p)
		binding.ItemID = item.ID
		binding.ID = ""
		binding.ID = ID("binding", binding)
		s.Programs[binding.ProgramID] = *p
		s.Bindings = append(s.Bindings, binding)
		unit.BindingIDs = []string{binding.ID}
	}
	s.Items = append(s.Items, item)
	s.Units = append(s.Units, unit)
}

type Coverage struct {
	Items                 int            `json:"source_items"`
	Statuses              map[string]int `json:"statuses"`
	Reasons               map[string]int `json:"reasons"`
	LegacyExecutableUnits int            `json:"legacy_executable_units"`
	ConvertedUnits        int            `json:"converted_units"`
	RetainedUnits         int            `json:"retained_units"`
	Bindings              int            `json:"bindings"`
}

func (s *Stage) Coverage() map[string]*Coverage {
	out := map[string]*Coverage{}
	for i, item := range s.Items {
		key := item.Container.Source
		c := out[key]
		if c == nil {
			c = &Coverage{Statuses: map[string]int{}, Reasons: map[string]int{}}
			out[key] = c
		}
		c.Items++
		c.Statuses[item.Status]++
		c.Reasons[item.Reason]++
		u := s.Units[i]
		c.Bindings += len(u.BindingIDs)
		if u.LegacyExecutable {
			c.LegacyExecutableUnits++
			if item.Status == Equivalent {
				c.ConvertedUnits++
			}
			if item.Status == Retained {
				c.RetainedUnits++
			}
		}
	}
	return out
}

func (s *Stage) Validate() error {
	return s.validate(ValidateProgram)
}

// validate keeps every source/binding/unit check in one place. A runtime
// compiler may retain validated programs; public Validate remains stateless.
func (s *Stage) validate(validateProgram func(Program) error) error {
	if s.Schema != Schema || s.Canonicalization != Canonicalization || s.AdapterVersion != AdapterVersion || s.SemanticsProfile != Profile || s.ViewVersion != ViewVersion {
		return fmt.Errorf("unsupported contract versions")
	}
	if len(s.Items) != len(s.Units) || len(s.Items) > fb.MaxRecords {
		return fmt.Errorf("invalid item/unit count")
	}
	items := map[string]SourceItem{}
	byItem := map[string]SourceUnit{}
	units := map[string]bool{}
	bindings := map[string]bool{}
	used := map[string]bool{}
	for i, item := range s.Items {
		if item.ID == "" || items[item.ID].ID != "" || item.RawSHA256 != fb.Digest(item.Raw) || item.ID != ID("source-item", struct {
			Container        Container
			Selector, RawSHA string
		}{item.Container, item.Selector, item.RawSHA256}) || item.Reason == "" || item.Container.SHA256 == "" || item.Selector == "" {
			return fmt.Errorf("invalid source item %d", i)
		}
		switch item.Status {
		case Equivalent, Retained, CatalogOnly, Rejected:
		default:
			return fmt.Errorf("unknown conversion status")
		}
		u := s.Units[i]
		if u.ItemID != item.ID || u.UnitKey == "" || units[u.UnitKey] || (item.Status == Equivalent) != (len(u.BindingIDs) == 1) || u.LegacyExecutable && item.Status != Equivalent && item.Status != Retained {
			return fmt.Errorf("lost source unit %d: status=%s reason=%s key=%s", i, item.Status, item.Reason, u.UnitKey)
		}
		units[u.UnitKey] = true
		items[item.ID] = item
		byItem[item.ID] = u
		canonical := item.Raw
		if item.Container.Source != "nuclei" {
			var err error
			canonical, err = fb.CanonicalRecord(item.Raw)
			if err != nil {
				return fmt.Errorf("invalid source JSON: %w", err)
			}
		}
		if item.CanonicalSHA256 != fb.Digest(canonical) {
			return fmt.Errorf("source canonical digest mismatch")
		}
		for _, b := range u.BindingIDs {
			if bindings[b] {
				return fmt.Errorf("reused binding obligation")
			}
			bindings[b] = true
		}
	}
	for _, b := range s.Bindings {
		test := b
		test.ID = ""
		if b.ID != ID("binding", test) || !bindings[b.ID] || items[b.ItemID].Status != Equivalent || b.UnitKey == "" || b.Engine == "" || len(b.Output) == 0 {
			return fmt.Errorf("invalid binding")
		}
		u := byItem[b.ItemID]
		if b.UnitKey != u.UnitKey || b.ResultID != u.ResultID || b.Engine != items[b.ItemID].Container.Source || len(u.BindingIDs) != 1 || u.BindingIDs[0] != b.ID {
			return fmt.Errorf("binding changed legacy identity/source")
		}
		original := items[b.ItemID].Raw
		if b.Engine == "nuclei" {
			var text string
			if json.Unmarshal(b.Output, &text) != nil || text != string(original) {
				return fmt.Errorf("Nuclei output plan lost source bytes")
			}
		} else {
			expected, err := fb.CanonicalRecord(original)
			if err != nil || !bytes.Equal(expected, b.Output) {
				return fmt.Errorf("output plan changed source metadata")
			}
		}
		delete(bindings, b.ID)
		p, ok := s.Programs[b.ProgramID]
		if !ok || b.ProgramID != ID("program", p) {
			return fmt.Errorf("missing/corrupt program")
		}
		if err := validateProgram(p); err != nil {
			return err
		}
		used[b.ProgramID] = true
	}
	if len(bindings) != 0 || len(used) != len(s.Programs) {
		return fmt.Errorf("dangling binding/program")
	}
	return nil
}

func Encode(s *Stage) ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if len(b) > MaxBytes {
		return nil, fmt.Errorf("artifact too large")
	}
	return b, err
}

func Decode(data []byte) (*Stage, error) {
	var s Stage
	if err := StrictJSON(data, &s); err != nil {
		return nil, err
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

func SortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
