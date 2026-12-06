package control

import (
	"encoding/json"
	"testing"

	"scanplatform/internal/productcatalog"
	"scanplatform/internal/rulelib"
)

func TestFrozenProductIndexAndVersionPruning(t *testing.T) {
	rules := []rulelib.Rule{
		{ID: "tomcat-cve", AppliesTo: []string{"Apache Tomcat"}, Nuclei: &rulelib.NucleiMetadata{Info: json.RawMessage(`{"metadata":{"affected-versions":[">=9.0, <9.1"]}}`)}},
		{ID: "nginx-cve", AppliesTo: []string{"nginx"}},
		{ID: "manual"},
	}
	index := compileNucleiProductIndex(rules)
	selected := index.candidates([]string{"tomcat", "Apache Tomcat"})
	if len(selected) != 2 || selected[0].ID != "tomcat-cve" || selected[1].ID != "manual" {
		t.Fatalf("wrong candidates: %+v", selected)
	}
	versions := map[string][]string{productcatalog.ID("tomcat"): {"9.2"}}
	if !index.safeVersion(rules[0], []string{"tomcat"}, versions) {
		t.Fatal("safe release was not pruned")
	}
	for _, uncertain := range []string{"", "9.0.8", "9.2-vendor"} {
		versions[productcatalog.ID("tomcat")] = []string{"9.2", uncertain}
		if index.safeVersion(rules[0], []string{"tomcat"}, versions) {
			t.Fatalf("pruned uncertainty %q", uncertain)
		}
	}
	if index.safeVersion(rules[1], []string{"nginx"}, versions) {
		t.Fatal("inferred an undeclared version range")
	}
	if index.safeVersion(rules[0], nil, versions) {
		t.Fatal("pruned an unbound explicit rule")
	}
	if !nucleiMatchesProduct(rules[0], "tomcat") || nucleiMatchesProduct(rules[0], "tomcat-plus") {
		t.Fatal("canonical binding failed")
	}
}

func TestClusterProfileBoundedAndHistorical(t *testing.T) {
	if rulelib.NucleiBatchLimit(rulelib.NucleiSingleResponseBatchProfile) != 4 || rulelib.NucleiBatchLimit(rulelib.NucleiClusteredBatchProfile) != 32 || rulelib.NucleiBatchLimit("future") != 0 {
		t.Fatal("batch profile limits changed")
	}
	p := pocBatchPayload{Profile: "future"}
	if validPOCBatch(p) {
		t.Fatal("accepted unknown profile")
	}
}
