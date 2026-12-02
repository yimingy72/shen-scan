package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

// Optional read-only corpus audit. No template is sent to a network target.
func TestNucleiCorpusInventory(t *testing.T) {
	dir := os.Getenv("NUCLEI_FINGERPRINT_CORPUS")
	if dir == "" {
		t.Skip("set NUCLEI_FINGERPRINT_CORPUS to a pinned original source tree")
	}
	type item struct {
		Path   string `json:"path"`
		ID     string `json:"id"`
		SHA256 string `json:"sha256"`
		Class  string `json:"class"`
		Reason string `json:"reason,omitempty"`
	}
	report := struct {
		Revision        string         `json:"revision"`
		Total           int            `json:"total"`
		Classes         map[string]int `json:"classes"`
		Compatible      int            `json:"compatible"`
		Rejected        int            `json:"rejected_fingerprints"`
		ExactDuplicates int            `json:"exact_duplicates"`
		Records         []item         `json:"fingerprint_records"`
	}{Revision: os.Getenv("NUCLEI_FINGERPRINT_REVISION"), Classes: map[string]int{}}
	seen := map[string]bool{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() || (!strings.HasSuffix(path, ".yaml") && !strings.HasSuffix(path, ".yml")) {
			return nil
		}
		data, e := os.ReadFile(path)
		if e != nil {
			return e
		}
		relative, _ := filepath.Rel(dir, path)
		report.Total++
		a, e := rulelib.ClassifyNucleiPurpose(filepath.ToSlash(relative), data)
		if e != nil {
			report.Classes["invalid"]++
			return nil
		}
		report.Classes[a.Class]++
		if a.Class != "fingerprint" {
			return nil
		}
		meta, _ := rulelib.InspectNucleiTemplate(data)
		r := item{Path: filepath.ToSlash(relative), ID: meta.TemplateID, SHA256: webevidence.SHA256(data), Class: a.Class}
		if seen[r.SHA256] {
			report.ExactDuplicates++
		}
		seen[r.SHA256] = true
		_, e = nucleiUnits(webevidence.MatchRequest{Templates: []webevidence.FingerprintTemplate{{ID: meta.TemplateID, SHA256: r.SHA256, Template: string(data)}}})
		if e != nil {
			report.Rejected++
			r.Reason = e.Error()
		} else {
			report.Compatible++
		}
		report.Records = append(report.Records, r)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("revision=%s YAML=%d classes=%v compatible=%d rejected_fingerprints=%d duplicates=%d", report.Revision, report.Total, report.Classes, report.Compatible, report.Rejected, report.ExactDuplicates)
	if report.Total == 0 || report.Compatible == 0 {
		t.Fatal("empty identification corpus")
	}
	if output := os.Getenv("NUCLEI_FINGERPRINT_REPORT"); output != "" {
		data, e := json.MarshalIndent(report, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(output, append(data, '\n'), 0644); e != nil {
			t.Fatal(e)
		}
	}
}
