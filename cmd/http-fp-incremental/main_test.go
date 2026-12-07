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
}
