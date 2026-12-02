package main

import (
	"encoding/json"
	"io"
	"strings"

	"github.com/chainreactors/fingers/resources"
	fb "scanplatform/internal/fingerprintbundle"
)

func embeddedInput() fb.RawInput {
	return fb.RawInput{SourceRevision: fb.EngineRevision, Files: map[string][]byte{
		"resources/aliases.yaml":               resources.AliasesData,
		"resources/ehole.json.gz":              resources.EholeData,
		"resources/fingerprinthub_web.json.gz": resources.FingerprinthubWebData,
		"resources/fingers_http.json.gz":       resources.FingersHTTPData,
		"resources/goby.json.gz":               resources.GobyData,
	}}
}
func writeInventory(out io.Writer) error {
	bundle := bundleID()
	p, err := prepareBundle(embeddedInput())
	if err != nil {
		return err
	}
	manifest, err := p.ManifestHash()
	if err != nil {
		return err
	}
	engine, err := loadSnapshotEngine(p)
	if err != nil {
		return err
	}
	active, unique := map[string]int{}, map[string]int{}
	seen := map[string]bool{}
	for _, u := range activeUnits(engine) {
		kind := strings.SplitN(u.id, ":", 2)[0]
		active[kind]++
		if !seen[kind+u.hash] {
			unique[kind]++
			seen[kind+u.hash] = true
		}
	}
	type resource struct{ Path, RawSHA256, DecodedSHA256, Reference string }
	files := []resource{}
	for _, path := range p.Paths() {
		f := p.Files[path]
		files = append(files, resource{path, f.RawSHA256, f.DecodedSHA256, fb.Repository + "/blob/" + p.Source.Revision + "/" + path})
	}
	return json.NewEncoder(out).Encode(struct {
		Active    map[string]int      `json:"active_units"`
		Unique    map[string]int      `json:"unique_active_units"`
		Source    fb.Source           `json:"source"`
		Bundle    string              `json:"bundle"`
		Manifest  string              `json:"manifest"`
		Stats     map[string]fb.Stats `json:"stats"`
		Resources []resource          `json:"resources"`
	}{active, unique, p.Source, bundle, manifest, p.Validation, files})
}
