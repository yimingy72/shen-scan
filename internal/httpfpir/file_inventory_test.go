package httpfpir

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	fb "scanplatform/internal/fingerprintbundle"
)

func TestNucleiFileInventoryChangesAndProvenance(t *testing.T) {
	dir := t.TempDir()
	put := func(p, value string) {
		t.Helper()
		p = filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// Non-YAML, invalid YAML and empty contents demonstrate file-only handling.
	put("LICENSE.md", "fixture notice")
	put("http/technologies/a.yaml", "invalid YAML: [\x00")
	put("http/exposed-panels/b.YML", "")
	put("http/exposed-panels/README.md", "not a template")
	put("http/cves/outside.yaml", "out of scope; never inventoried")
	first, err := ImportNucleiFileInventory(dir, "fixture-v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Stats.Files != 2 || first.Stats.Added != 2 || first.Stats.RecordsGenerated != 2 || first.Stats.FilesHashed != 2 || first.Stats.BytesHashed != 16 {
		t.Fatalf("wrong file denominator/work: %+v", first.Stats)
	}
	firstBytes, err := EncodeFileInventory(first)
	if err != nil {
		t.Fatal(err)
	}
	prior, err := DecodeFileInventory(firstBytes)
	if err != nil {
		t.Fatal(err)
	}
	repeat, err := ImportNucleiFileInventory(dir, "fixture-v1", prior)
	if err != nil || repeat.Stats.Unchanged != 2 || repeat.Stats.RecordsReused != 2 || repeat.Stats.RecordsGenerated != 0 || repeat.Stats.FilesRead != 2 || repeat.Stats.LicenseFilesRead != 1 || !reflect.DeepEqual(repeat.Records, first.Records) {
		t.Fatalf("unchanged records not reused or rehash hidden: %+v %v", repeat, err)
	}
	put("http/technologies/a.yaml", "changed bytes")
	modified, err := ImportNucleiFileInventory(dir, "fixture-v1", repeat)
	if err != nil || modified.Stats.Modified != 1 || modified.Stats.Unchanged != 1 || modified.Stats.RecordsGenerated != 1 || modified.Stats.RecordsReused != 1 {
		t.Fatalf("single edit rebuilt other files: %+v %v", modified, err)
	}
	for _, c := range modified.Changes {
		if c.Change == "modified" && (c.Before == nil || c.Before.ID != first.Records[c.Path].ID || c.AfterID == c.Before.ID || c.LineageID != fileLineage(c.Path) || c.ReviewStatus != pendingFileReview) {
			t.Fatal("edit lost old/new identity or review state")
		}
	}
	put("http/technologies/new.yaml", "same opaque bytes")
	added, err := ImportNucleiFileInventory(dir, "fixture-v1", modified)
	if err != nil || added.Stats.Added != 1 || added.Stats.Unchanged != 2 || added.Stats.RecordsGenerated != 1 {
		t.Fatalf("add counts: %+v %v", added, err)
	}
	if err := os.Remove(filepath.Join(dir, "http/technologies/a.yaml")); err != nil {
		t.Fatal(err)
	}
	deleted, err := ImportNucleiFileInventory(dir, "fixture-v1", added)
	if err != nil || deleted.Stats.Deleted != 1 || deleted.Stats.Unchanged != 2 || deleted.Stats.RecordsGenerated != 0 || deleted.Stats.FilesRead != 2 {
		t.Fatalf("delete counts: %+v %v", deleted, err)
	}
	revision, err := ImportNucleiFileInventory(dir, "fixture-v2", deleted)
	if err != nil || revision.Stats.Modified != 2 || revision.Stats.Deleted != 0 || revision.Stats.RecordsGenerated != 2 {
		t.Fatalf("source revision did not change identity: %+v %v", revision, err)
	}
	put("LICENSE.md", "changed fixture notice")
	license, err := ImportNucleiFileInventory(dir, "fixture-v2", revision)
	if err != nil || license.Stats.Modified != 2 || license.Stats.RecordsGenerated != 2 {
		t.Fatalf("license revision did not change identity: %+v %v", license, err)
	}
	for p, r := range license.Records {
		if r.Status != CatalogOnly || r.ReviewStatus != pendingFileReview || r.Container.Notice != "LICENSE.md#sha256:"+fb.Digest([]byte("changed fixture notice")) || r.Container.SHA256 != revision.Records[p].Container.SHA256 || r.ID == revision.Records[p].ID {
			t.Fatal("license change changed bytes/admission or lost provenance")
		}
	}
	// Nothing, including failed later imports, may edit the original snapshot.
	if err := os.Remove(filepath.Join(dir, "LICENSE.md")); err != nil {
		t.Fatal(err)
	}
	if result, err := ImportNucleiFileInventory(dir, "fixture-v2", first); result != nil || err == nil {
		t.Fatal("missing license produced a replacement manifest")
	}
	after, _ := EncodeFileInventory(first)
	if !bytes.Equal(firstBytes, after) {
		t.Fatal("old snapshot modified")
	}
}

func TestNucleiFileInventoryRejectsUnsafeOrCorruptInputs(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"http/technologies", "http/exposed-panels"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE.md"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	prior, err := ImportNucleiFileInventory(dir, "v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "http/technologies/a.yaml")
	if err := os.Symlink(filepath.Join(dir, "LICENSE.md"), p); err != nil {
		t.Fatal(err)
	}
	if s, err := ImportNucleiFileInventory(dir, "v1", prior); s != nil || err == nil {
		t.Fatal("symlink accepted")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(p, fb.MaxDecodedFileBytes+1); err != nil {
		t.Fatal(err)
	}
	if s, err := ImportNucleiFileInventory(dir, "v1", prior); s != nil || err == nil {
		t.Fatal("oversized file accepted")
	}
	prior.Stats.RecordsGenerated++
	prior.ID = prior.snapshotID()
	if s, err := ImportNucleiFileInventory(dir, "v1", prior); s != nil || err == nil {
		t.Fatal("self-consistent ID bypassed denominator validation")
	}
	if _, err := DecodeFileInventory([]byte(`{"Schema":"shen-http-fp-file-inventory-v1"}`)); err == nil {
		t.Fatal("inexact JSON field accepted")
	}
}
