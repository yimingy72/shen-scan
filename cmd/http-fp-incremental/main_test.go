package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
)

func TestTwoLocalImportsAndImmutableOutputs(t *testing.T) {
	root := t.TempDir()
	wapp := filepath.Join(root, "fingerprints_data.json")
	for path, b := range map[string][]byte{wapp: []byte(`{"apps":{"A/~B":{"headers":{"server":"acme"}},"Metadata":{"website":"https://example.invalid"}}}`), filepath.Join(root, "LICENSE.md"): []byte("local fixture notice")} {
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	bundle, err := filepath.Abs("../../internal/fingerprintbundle/testdata/baseline-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--bundle", bundle, "--cache", filepath.Join(root, "cache"), "--wapp", wapp, "--wapp-revision", "local-fixture-v1", "--verify-full", "--write-stage"}
	var stdout bytes.Buffer
	firstOut := filepath.Join(root, "first")
	if err := run(append(append([]string(nil), args...), "--out", firstOut), &stdout); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(firstOut, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	first, err := ir.DecodeIncremental(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Records) != 3 || first.Stats.AdapterCalls != 3 {
		t.Fatalf("unexpected fixture count: %+v", first.Stats)
	}
	if _, err = os.Stat(filepath.Join(firstOut, "blobs", fb.Digest([]byte("local fixture notice")))); err != nil {
		t.Fatal("source notice not preserved", err)
	}
	stageBytes, err := os.ReadFile(filepath.Join(firstOut, "stage.json"))
	if err != nil {
		t.Fatal(err)
	}
	stage, err := ir.Decode(stageBytes)
	if err != nil || len(stage.Items) != 3 || stage.AdapterVersion != ir.AdapterVersion || stage.ViewVersion != ir.ViewVersion {
		t.Fatalf("missing or incompatible candidate stage: %v", err)
	}
	secondOut := filepath.Join(root, "second")
	secondArgs := append(append([]string(nil), args...), "--previous", filepath.Join(firstOut, "snapshot.json"), "--out", secondOut)
	if err = run(secondArgs, &stdout); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(filepath.Join(secondOut, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := ir.DecodeIncremental(b)
	if err != nil || second.Stats.AdapterCalls != 0 || second.Stats.Reused != 3 {
		t.Fatalf("CLI second import did not reuse: %+v %v", second, err)
	}
	if err := run(secondArgs, &stdout); err == nil {
		t.Fatal("immutable output overwritten")
	}
	if err := run([]string{"--bundle", bundle, "--cache", root, "--out", filepath.Join(root, "invalid"), "--wapp", wapp}, &stdout); err == nil {
		t.Fatal("unversioned optional source accepted")
	}
	// The new optional sidecar must leave the old ledger and Stage byte-exact.
	nuclei := filepath.Join(root, "nuclei")
	for _, dir := range []string{"http/technologies", "http/exposed-panels"} {
		if err := os.MkdirAll(filepath.Join(nuclei, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(nuclei, "LICENSE.md"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nuclei, "http/technologies/a.yaml"), []byte("opaque; not parsed"), 0600); err != nil {
		t.Fatal(err)
	}
	combinedOut := filepath.Join(root, "combined")
	combinedArgs := append(append([]string(nil), args...), "--previous", filepath.Join(firstOut, "snapshot.json"), "--out", combinedOut, "--nuclei-root", nuclei, "--nuclei-revision", "fixture-v1")
	if err := run(combinedArgs, &stdout); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"snapshot.json", "stage.json"} {
		before, err := os.ReadFile(filepath.Join(secondOut, name))
		if err != nil {
			t.Fatal(err)
		}
		after, err := os.ReadFile(filepath.Join(combinedOut, name))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("optional inventory changed old %s: %v", name, err)
		}
	}
	fileOnly := []string{"--nuclei-root", nuclei, "--nuclei-revision", "fixture-v1", "--out", filepath.Join(root, "files")}
	if err := run(fileOnly, &stdout); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "files", "snapshot.json")); !os.IsNotExist(err) {
		t.Fatal("file-only mode produced a conversion ledger")
	}
	if err := run(append(fileOnly, "--write-stage"), &stdout); err == nil {
		t.Fatal("file-only mode accepted executable projection flags")
	}
}
