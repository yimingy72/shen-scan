package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
)

type replayRow struct {
	Input                ir.Evidence          `json:"input"`
	Compiled             ir.PassiveEvaluation `json:"compiled"`
	Reference            []ir.BoundOutcome    `json:"reference,omitempty"`
	Compared             bool                 `json:"compared"`
	Equal                bool                 `json:"equal"`
	MatchNanoseconds     int64                `json:"match_nanoseconds"`
	ReferenceNanoseconds int64                `json:"reference_nanoseconds,omitempty"`
}

// replay consumes saved views only. Neither the compiler nor evaluator accepts
// a transport or manufactures missing response/browser/favicon observations.
func replay(stagePath, evidencePath, out string, compare bool, stdout io.Writer) error {
	stageBytes, err := ir.ReadOfflineFile(stagePath, ir.MaxBytes)
	if err != nil {
		return err
	}
	var stage ir.Stage
	// CompilePassive performs the full Stage validation and retains regex work;
	// calling Decode first would discard a separate set of compiled regexes.
	if err := ir.StrictJSON(stageBytes, &stage); err != nil {
		return err
	}
	start := time.Now()
	index, err := ir.CompilePassive(&stage)
	if err != nil {
		return err
	}
	compileNS := time.Since(start).Nanoseconds()
	evidenceBytes, err := ir.ReadOfflineFile(evidencePath, ir.MaxBytes)
	if err != nil {
		return err
	}
	var inputs []ir.Evidence
	if err := ir.StrictJSON(evidenceBytes, &inputs); err != nil {
		return err
	}
	if len(inputs) == 0 || len(inputs) > 4096 {
		return fmt.Errorf("replay input count must be 1..4096")
	}
	if err := os.MkdirAll(filepath.Dir(out), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(out, 0700); err != nil {
		return fmt.Errorf("choose a new replay output: %w", err)
	}
	f, err := os.CreateTemp(out, ".replay-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	encoder := json.NewEncoder(f)
	type call struct {
		Reference            string               `json:"reference"`
		Stats                ir.PassiveMatchStats `json:"stats"`
		MatchNanoseconds     int64                `json:"match_nanoseconds"`
		ReferenceNanoseconds int64                `json:"reference_nanoseconds,omitempty"`
	}
	summary := struct {
		StageID            string                 `json:"stage_id"`
		StageSHA256        string                 `json:"stage_sha256"`
		EvidenceSHA256     string                 `json:"evidence_sha256"`
		Compile            ir.PassiveCompileStats `json:"compile"`
		CompileNanoseconds int64                  `json:"compile_nanoseconds"`
		Inputs             int                    `json:"inputs"`
		ComparedUnits      int                    `json:"compared_units"`
		DifferentUnits     int                    `json:"different_units"`
		Calls              []call                 `json:"calls"`
		Boundary           string                 `json:"boundary"`
	}{StageID: index.StageID(), StageSHA256: fb.Digest(stageBytes), EvidenceSHA256: fb.Digest(evidenceBytes), Compile: index.Stats(), CompileNanoseconds: compileNS, Inputs: len(inputs), Boundary: "Saved evidence only; no transport, collection or publication. Compile time includes validation/copy/regex/AC; match time includes binding fan-out, excludes reference/JSON/IO. Single calls on a shared host are execution records, not speed or memory benefit claims."}
	for _, input := range inputs {
		start := time.Now()
		result := index.Match(input)
		row := replayRow{Input: input, Compiled: result, Compared: compare, MatchNanoseconds: time.Since(start).Nanoseconds()}
		if compare {
			start := time.Now()
			row.Reference = referenceResults(&stage, input)
			row.ReferenceNanoseconds = time.Since(start).Nanoseconds()
			row.Equal = reflect.DeepEqual(row.Reference, result.Results)
			summary.ComparedUnits += len(row.Reference)
			for i := range row.Reference {
				if !reflect.DeepEqual(row.Reference[i], result.Results[i]) {
					summary.DifferentUnits++
				}
			}
		}
		if err := encoder.Encode(row); err != nil {
			return err
		}
		summary.Calls = append(summary.Calls, call{input.Reference, result.Stats, row.MatchNanoseconds, row.ReferenceNanoseconds})
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), filepath.Join(out, "replay.jsonl")); err != nil {
		return err
	}
	b, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err := ir.WriteOfflineFile(filepath.Join(out, "summary.json"), b); err != nil {
		return err
	}
	if _, err := stdout.Write(b); err != nil {
		return err
	}
	if summary.DifferentUnits != 0 {
		return fmt.Errorf("passive replay differs in %d source units", summary.DifferentUnits)
	}
	return nil
}

func referenceResults(stage *ir.Stage, evidence ir.Evidence) []ir.BoundOutcome {
	bindings := map[string]ir.Binding{}
	for _, b := range stage.Bindings {
		bindings[b.ID] = b
	}
	var rows []ir.BoundOutcome
	for i, item := range stage.Items {
		unit := stage.Units[i]
		r := ir.BoundOutcome{ItemID: item.ID, Source: item.Container, Selector: item.Selector, RawSHA256: item.RawSHA256, Status: item.Status, Reason: item.Reason, Unit: unit,
			Outcome: ir.Outcome{State: ir.Unsupported, Diagnostic: item.Status + ": " + item.Reason}}
		if item.Status == ir.Equivalent {
			b := bindings[unit.BindingIDs[0]]
			r.Binding = &b
			r.Outcome = ir.Evaluate(stage.Programs[b.ProgramID], evidence)
		}
		rows = append(rows, r)
	}
	return rows
}
