package fingerprintbundle

import (
	"encoding/json"
)

// StableRecordID survives source-array reordering. UnitKey remains the frozen
// progress identity for compatibility with already-running tasks.
func StableRecordID(engine, resource, hash string) string {
	return engine + ":" + Digest([]byte(engine+"\x00"+resource+"\x00"+hash))
}

// SimilarityHash only groups possible semantic equivalents for review. It is
// never sufficient to delete a record or to share an execution result.
func SimilarityHash(engine string, raw []byte) string {
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	for _, key := range []string{"id", "name", "cms", "info", "author", "description", "link", "_source_file"} {
		delete(value, key)
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return Digest(append([]byte(engine+"\x00"), canonical...))
}

func annotateDuplicates(records []CatalogRecord, originals map[string][]byte) {
	exact, similar := map[string]string{}, map[string]string{}
	for i := range records {
		r := &records[i]
		r.StableID = StableRecordID(r.Engine, r.Path, r.ContentHash)
		key := r.Engine + "\x00" + r.ContentHash
		if first := exact[key]; first != "" {
			r.DuplicateOf = first
		} else {
			exact[key] = r.UnitKey
		}
		r.SimilarityHash = SimilarityHash(r.Engine, originals[r.UnitKey])
		nearKey := r.Engine + "\x00" + r.SimilarityHash
		if first := similar[nearKey]; first != "" && r.DuplicateOf == "" {
			r.SimilarTo = first
		} else if first == "" {
			similar[nearKey] = r.UnitKey
		}
	}
}

func (p *Package) CountDuplicates() error {
	records, err := p.Catalog()
	if err != nil {
		return err
	}
	for key, stats := range p.Validation {
		stats.ExactDuplicates = 0
		stats.SimilarRecords = 0
		p.Validation[key] = stats
	}
	for _, r := range records {
		if r.LoadStatus != "loaded" {
			continue
		}
		s := p.Validation[r.Engine]
		if r.DuplicateOf != "" {
			s.ExactDuplicates++
		}
		if r.SimilarTo != "" {
			s.SimilarRecords++
		}
		p.Validation[r.Engine] = s
	}
	return nil
}
