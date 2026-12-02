package fingerprintbundle

import "testing"

func TestDuplicateIdentitySurvivesOrderingAndNamesDoNotDeleteRules(t *testing.T) {
	raws := []string{`{"name":"same","logic":"a","rule":[{"label":"a","feature":"alpha","is_equal":true}]}`, `{"rule":[{"is_equal":true,"feature":"alpha","label":"a"}],"logic":"a","name":"same"}`, `{"name":"other","logic":"a","rule":[{"label":"a","feature":"alpha","is_equal":true}]}`, `{"name":"same","logic":"a","rule":[{"label":"a","feature":"beta","is_equal":true}]}`}
	makeRecords := func(order []int) []CatalogRecord {
		records := []CatalogRecord{}
		originals := map[string][]byte{}
		for pos, index := range order {
			canonical, _ := CanonicalRecord([]byte(raws[index]))
			hash := Digest(canonical)
			key := string(rune('a' + pos))
			records = append(records, CatalogRecord{Engine: "goby", Path: "resources/goby.json.gz", ContentHash: hash, UnitKey: key})
			originals[key] = canonical
		}
		annotateDuplicates(records, originals)
		return records
	}
	a := makeRecords([]int{0, 1, 2, 3})
	b := makeRecords([]int{3, 2, 1, 0})
	if a[1].DuplicateOf != "a" || a[2].DuplicateOf != "" || a[2].SimilarTo == "" || a[3].DuplicateOf != "" || a[3].SimilarTo != "" {
		t.Fatalf("unsafe dedup: %+v", a)
	}
	if a[0].StableID != b[3].StableID || a[3].StableID != b[0].StableID || a[0].StableID == a[3].StableID {
		t.Fatal("identity depends on index or product name")
	}
}
