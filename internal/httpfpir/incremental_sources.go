package httpfpir

import (
	"encoding/json"
	"fmt"
	"strings"

	fb "scanplatform/internal/fingerprintbundle"
)

// PassiveInput is an original source occurrence, before calling Convert. Unit
// keys stay in the legacy namespace; LineageID below never replaces them.
type PassiveInput struct {
	Item       SourceItem `json:"item"`
	Unit       SourceUnit `json:"unit"`
	Name       string     `json:"name"`
	LoadStatus string     `json:"load_status"`
}

// PassiveBundleInputs uses the same saved package/catalog as ConvertBundle,
// without running any adapter. Active capabilities remain inventory metadata.
func PassiveBundleInputs(p fb.Package) ([]PassiveInput, error) {
	catalog, err := p.Catalog()
	if err != nil {
		return nil, err
	}
	decoded := map[string][]json.RawMessage{}
	for _, path := range p.Paths() {
		if strings.HasSuffix(path, ".yaml") {
			continue
		}
		data, err := fb.DecodeRaw(path, p.Files[path].Raw)
		if err != nil {
			return nil, err
		}
		if strings.Contains(path, "ehole") {
			var doc struct {
				Fingerprint []json.RawMessage `json:"fingerprint"`
			}
			if err = StrictJSON(data, &doc); err != nil {
				return nil, err
			}
			decoded[path] = doc.Fingerprint
		} else {
			var records []json.RawMessage
			if err = StrictJSON(data, &records); err != nil {
				return nil, err
			}
			decoded[path] = records
		}
	}
	var inputs []PassiveInput
	for _, c := range catalog {
		if c.Engine == "aliases" {
			continue
		}
		f := p.Files[c.Path]
		item := SourceItem{Container: Container{c.Engine, p.Source.Repository, p.Source.Revision, c.Path, f.RawSHA256, f.DecodedSHA256, "Original bundled database attribution; see source repository resources and notices (not a blanket MIT grant)."}, Selector: strings.TrimPrefix(c.SourceRecord, c.Path+"#"), UpstreamID: c.OriginalID, Raw: decoded[c.Path][c.Index], CanonicalSHA256: c.ContentHash, DuplicateOf: c.DuplicateOf, SimilarTo: c.SimilarTo}
		u := SourceUnit{KeyNamespace: "fingerprintbundle-v2", UnitKey: c.UnitKey, ResultID: fb.StableRecordID(c.Engine, c.Path, c.ContentHash), LegacyCapabilities: c.Capabilities, LegacyExecutable: c.LoadStatus == "loaded"}
		for _, capability := range c.Capabilities {
			if capability == "http_active" {
				u.RetainedCapabilities = append(u.RetainedCapabilities, capability)
			}
		}
		inputs = append(inputs, PassiveInput{Item: item, Unit: u, Name: c.Name, LoadStatus: c.LoadStatus})
	}
	return inputs, nil
}

// PassiveWappInputs accepts a caller-pinned local file, without invoking the
// adapter or a browser. The caller must preserve the exact container and notice.
func PassiveWappInputs(c Container, data []byte) ([]PassiveInput, error) {
	if c.Source != "wappalyzer" || c.SHA256 != fb.Digest(data) || c.DecodedSHA256 != c.SHA256 {
		return nil, fmt.Errorf("Wapp container digest/source mismatch")
	}
	var doc struct {
		Apps map[string]json.RawMessage `json:"apps"`
	}
	if err := StrictJSON(data, &doc); err != nil {
		return nil, err
	}
	var inputs []PassiveInput
	for _, name := range SortedKeys(doc.Apps) {
		raw := doc.Apps[name]
		canon, err := fb.CanonicalRecord(raw)
		if err != nil {
			return nil, err
		}
		selector := "/apps/" + strings.ReplaceAll(strings.ReplaceAll(name, "~", "~0"), "/", "~1")
		u := SourceUnit{KeyNamespace: "offline-reference-no-legacy-checkpoint", UnitKey: "wappalyzer:" + ID("wapp-legacy-reference", struct{ SHA, Name string }{c.SHA256, name}), ResultID: name, LegacyCapabilities: []string{"passive_static", "js_dom_as_configured"}, RetainedCapabilities: []string{"js_dom_as_configured"}, LegacyExecutable: true}
		inputs = append(inputs, PassiveInput{Item: SourceItem{Container: c, Selector: selector, UpstreamID: name, Raw: raw, CanonicalSHA256: fb.Digest(canon)}, Unit: u, Name: name, LoadStatus: "loaded"})
	}
	return inputs, nil
}

func validatePassiveInput(in *PassiveInput) error {
	c := in.Item.Container
	switch c.Source {
	case "fingers", "fingerprinthub", "ehole", "goby", "wappalyzer":
	default:
		return fmt.Errorf("not a passive source: %q", c.Source)
	}
	if c.Repository == "" || c.Revision == "" || c.Path == "" || c.Notice == "" || len(c.SHA256) != 64 || len(c.DecodedSHA256) != 64 || in.Item.Selector == "" || in.Unit.UnitKey == "" || in.LoadStatus == "" || in.Item.UpstreamID == "" {
		return fmt.Errorf("incomplete passive source identity")
	}
	var fields map[string]any
	if err := StrictJSON(in.Item.Raw, &fields); err != nil || fields == nil {
		return fmt.Errorf("invalid passive item JSON: %v", err)
	}
	// StrictJSON already decoded the object. Its default number/string/map
	// representation is the same one CanonicalRecord marshals; don't parse twice.
	canonical, err := json.Marshal(fields)
	if err != nil || fb.Digest(canonical) != in.Item.CanonicalSHA256 {
		return fmt.Errorf("passive item canonical digest mismatch")
	}
	rawSHA := fb.Digest(in.Item.Raw)
	itemID := ID("source-item", struct {
		Container        Container
		Selector, RawSHA string
	}{c, in.Item.Selector, rawSHA})
	if in.Item.RawSHA256 != "" && in.Item.RawSHA256 != rawSHA || in.Item.ID != "" && in.Item.ID != itemID || in.Unit.ItemID != "" && in.Unit.ItemID != itemID {
		return fmt.Errorf("passive source occurrence identity mismatch")
	}
	in.Item.RawSHA256, in.Item.ID, in.Unit.ItemID = rawSHA, itemID, itemID
	return nil
}

func lineageBase(in PassiveInput) string {
	identity := in.Item.UpstreamID
	if in.Item.Container.Source != "wappalyzer" {
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(in.Item.Raw, &fields)
		key := "name"
		if in.Item.Container.Source == "ehole" {
			key = "cms"
		} else if in.Item.Container.Source == "fingerprinthub" {
			key = "id"
		}
		var named string
		_ = json.Unmarshal(fields[key], &named)
		if named == "" {
			// An array index invented by Catalog is not an upstream identity.
			// Anonymous edits are removal+addition, never guessed identity.
			identity = "anonymous-content:" + in.Item.CanonicalSHA256
		}
	}
	return ID("incremental-lineage-base", struct{ Source, Repository, Path, Identity string }{in.Item.Container.Source, in.Item.Container.Repository, in.Item.Container.Path, identity})
}
