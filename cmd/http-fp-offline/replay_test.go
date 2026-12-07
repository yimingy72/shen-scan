package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
)

func TestSavedPassiveReplay(t *testing.T) {
	root := t.TempDir()
	b, err := os.ReadFile("../../internal/fingerprintbundle/testdata/baseline-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := fb.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ir.ConvertBundle(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err = ir.Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	stagePath := filepath.Join(root, "stage.json")
	if err := os.WriteFile(stagePath, b, 0600); err != nil {
		t.Fatal(err)
	}
	evidencePath := filepath.Join(root, "evidence.json")
	inputs := []ir.Evidence{{Version: ir.ViewVersion, Kind: "synthetic", Reference: "missing", Complete: true}, {Version: ir.ViewVersion, Kind: "synthetic", Reference: "partial"}}
	b, _ = json.Marshal(inputs)
	if err := os.WriteFile(evidencePath, b, 0600); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(root, "replay")
	var stdout bytes.Buffer
	if err := replay(stagePath, evidencePath, output, true, &stdout); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(output, "replay.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	for _, input := range inputs {
		var row replayRow
		if err := decoder.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if !row.Compared || !row.Equal || row.Input.Reference != input.Reference || len(row.Compiled.Results) != 1 || len(row.Reference) != 1 || row.Compiled.Results[0].Outcome.State != ir.Unknown {
			t.Fatal("replay did not persist complete paired results")
		}
	}
	if err := replay(stagePath, evidencePath, output, true, &stdout); err == nil {
		t.Fatal("old replay output overwritten")
	}
	// Same public Stage identity checks still apply at the normal replay entry.
	for id, program := range s.Programs {
		program.Rules[0] = ir.Expr{Op: "const", Value: false}
		s.Programs[id] = program
	}
	b, _ = json.Marshal(s)
	if err := os.WriteFile(stagePath, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := replay(stagePath, evidencePath, filepath.Join(root, "invalid"), true, &stdout); err == nil {
		t.Fatal("corrupt program identity admitted by replay")
	}
}
