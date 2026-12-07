// http-fp-incremental imports saved passive HTTP sources into a shadow ledger.
// It has no fetch, scanner, database, publication or default-pointer operation.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
)

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("http-fp-incremental", flag.ContinueOnError)
	bundle := flags.String("bundle", "", "saved prepared fingerprint bundle JSON (required)")
	wapp := flags.String("wapp", "", "optional saved wappalyzergo fingerprints_data.json")
	wappRevision := flags.String("wapp-revision", "", "caller-verified Wapp version/commit (required with --wapp)")
	previous := flags.String("previous", "", "previous immutable snapshot.json (omit to bootstrap old saved data)")
	overlayPath := flags.String("overlays", "", "complete local overlay map keyed by lineage_id; omission inherits, {} clears")
	cache := flags.String("cache", "", "local rebuildable compilation cache directory (required)")
	out := flags.String("out", "", "new shadow output directory (required; use an ignored path)")
	epoch := flags.String("converter-epoch", "", "extra converter invalidation epoch; does not change adapter implementation")
	policyEpoch := flags.String("policy-epoch", "", "extra policy invalidation epoch; does not enable capabilities")
	selectionEpoch := flags.String("selection-epoch", "", "extra selection invalidation epoch; does not select runtime rules")
	verify := flags.Bool("verify-full", false, "also convert every item afresh and require identical artifact content")
	writeStage := flags.Bool("write-stage", false, "also write stage.json for independent full-stage comparison; requires no overlays/new failures")
	nuclei := flags.String("nuclei-root", "", "optional saved Nuclei root; file metadata only in http/technologies and http/exposed-panels")
	nucleiRevision := flags.String("nuclei-revision", "", "caller-verified source revision, or unverified-local-directory (required with --nuclei-root)")
	previousFiles := flags.String("previous-files", "", "previous immutable file-inventory.json; separate from the five-source --previous ledger")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *out == "" || flags.NArg() != 0 || (*bundle == "" && *nuclei == "") || (*bundle != "" && *cache == "") || (*wapp == "") != (*wappRevision == "") || (*nuclei == "") != (*nucleiRevision == "") || (*previousFiles != "" && *nuclei == "") {
		return fmt.Errorf("--out and either --bundle --cache or --nuclei-root --nuclei-revision required; --wapp requires --wapp-revision; --previous-files requires --nuclei-root")
	}
	if *bundle == "" && (*cache != "" || *wapp != "" || *previous != "" || *overlayPath != "" || *verify || *writeStage || *epoch != "" || *policyEpoch != "" || *selectionEpoch != "") {
		return fmt.Errorf("five-source conversion flags require --bundle; file-only inventory has no converter/cache/overlay")
	}
	// Reserve one immutable review run, also excluding concurrent writers.
	if err := os.MkdirAll(filepath.Dir(*out), 0700); err != nil {
		return err
	}
	if err := os.Mkdir(*out, 0700); err != nil {
		return fmt.Errorf("choose a new --out directory: %w", err)
	}
	var files *ir.FileInventorySnapshot
	var fileSummary *fileInventorySummary
	if *nuclei != "" {
		var prior *ir.FileInventorySnapshot
		if *previousFiles != "" {
			b, err := ir.ReadOfflineFile(*previousFiles, ir.MaxBytes)
			if err != nil {
				return err
			}
			prior, err = ir.DecodeFileInventory(b)
			if err != nil {
				return err
			}
		}
		var err error
		files, err = ir.ImportNucleiFileInventory(*nuclei, *nucleiRevision, prior)
		if err != nil {
			return err
		}
		fileSummary = &fileInventorySummary{files.ID, files.Source, []string{"http/technologies", "http/exposed-panels"}, files.Stats, "File bytes are read and hashed on every import; only changed catalog metadata is regenerated. No template decoding, rule conversion or execution; all entries catalog_only/pending_review."}
		if *bundle == "" {
			if err := writeFileInventory(*out, files); err != nil {
				return err
			}
			b, err := json.MarshalIndent(fileSummary, "", "  ")
			if err != nil {
				return err
			}
			b = append(b, '\n')
			if err = ir.WriteOfflineFile(filepath.Join(*out, "summary.json"), b); err != nil {
				return err
			}
			_, err = stdout.Write(b)
			return err
		}
	}
	b, err := ir.ReadOfflineFile(*bundle, fb.MaxPackageBytes)
	if err != nil {
		return err
	}
	p, err := fb.Decode(b)
	if err != nil {
		return err
	}
	inputs, err := ir.PassiveBundleInputs(p)
	if err != nil {
		return err
	}
	blobs := map[string][]byte{}
	for _, file := range p.Files {
		blobs[file.RawSHA256] = file.Raw
	}
	if *wapp != "" {
		b, err := ir.ReadOfflineFile(*wapp, fb.MaxDecodedFileBytes)
		if err != nil {
			return err
		}
		notice, err := ir.ReadOfflineFile(filepath.Join(filepath.Dir(*wapp), "LICENSE.md"), fb.MaxAliasBytes)
		if err != nil {
			return err
		}
		digest, noticeDigest := fb.Digest(b), fb.Digest(notice)
		blobs[digest], blobs[noticeDigest] = b, notice
		c := ir.Container{Source: "wappalyzer", Repository: "https://github.com/projectdiscovery/wappalyzergo", Revision: *wappRevision, Path: "fingerprints_data.json", SHA256: digest, DecodedSHA256: digest, Notice: "blobs/" + noticeDigest}
		wappInputs, err := ir.PassiveWappInputs(c, b)
		if err != nil {
			return err
		}
		inputs = append(inputs, wappInputs...)
	}
	var prior *ir.IncrementalSnapshot
	if *previous != "" {
		b, err := ir.ReadOfflineFile(*previous, ir.MaxBytes)
		if err != nil {
			return err
		}
		prior, err = ir.DecodeIncremental(b)
		if err != nil {
			return err
		}
	}
	var overlays map[string]ir.LocalOverlay
	if *overlayPath != "" {
		b, err := ir.ReadOfflineFile(*overlayPath, ir.MaxBytes)
		if err != nil {
			return err
		}
		if err = ir.StrictJSON(b, &overlays); err != nil {
			return err
		}
		if overlays == nil {
			return fmt.Errorf("overlays must be an object, not null")
		}
	}
	stamp := ir.CurrentCompileStamp(p.Files["resources/aliases.yaml"].RawSHA256)
	stamp.ConverterEpoch, stamp.PolicyEpoch, stamp.SelectionEpoch = *epoch, *policyEpoch, *selectionEpoch
	snapshot, err := ir.ImportPassive(inputs, prior, stamp, overlays, *cache, *verify)
	if err != nil {
		return err
	}
	b, err = ir.EncodeIncremental(snapshot)
	if err != nil {
		return err
	}
	var stageBytes []byte
	if *writeStage {
		stage, err := snapshot.CandidateStage()
		if err != nil {
			return err
		}
		stage.LegacyManifest, err = p.ManifestHash()
		if err != nil {
			return err
		}
		stageBytes, err = ir.Encode(stage)
		if err != nil {
			return err
		}
	}
	for digest, raw := range blobs {
		if err = ir.WriteOfflineFile(filepath.Join(*out, "blobs", digest), raw); err != nil {
			return err
		}
	}
	if err = ir.WriteOfflineFile(filepath.Join(*out, "snapshot.json"), b); err != nil {
		return err
	}
	if *writeStage {
		if err = ir.WriteOfflineFile(filepath.Join(*out, "stage.json"), stageBytes); err != nil {
			return err
		}
	}
	if files != nil {
		if err = writeFileInventory(*out, files); err != nil {
			return err
		}
	}
	counts := map[string]map[string]int{}
	for _, row := range snapshot.Records {
		if !row.UpstreamPresent {
			continue
		}
		source := row.Input.Item.Container.Source
		if counts[source] == nil {
			counts[source] = map[string]int{}
		}
		counts[source][snapshot.Artifacts[row.Candidate].Status]++
	}
	summary := struct {
		SnapshotID             string                    `json:"snapshot_id"`
		Schema                 string                    `json:"schema"`
		Stamp                  ir.CompileStamp           `json:"compile_stamp"`
		Stats                  ir.IncrementalStats       `json:"stats"`
		Sources                map[string]map[string]int `json:"sources"`
		BlockedByRejection     bool                      `json:"blocked_by_rejection"`
		PhysicalTargetRequests int                       `json:"physical_target_requests"`
		Boundary               string                    `json:"boundary"`
		FileInventory          *fileInventorySummary     `json:"file_inventory,omitempty"`
	}{snapshot.ID, snapshot.Schema, stamp, snapshot.Stats, counts, snapshot.Blocked, 0, "Local source decode, per-item offline conversion/cache verification, immutable shadow ledger only. No database, active templates, PoC, runtime index or publication.", fileSummary}
	b, err = json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if err = ir.WriteOfflineFile(filepath.Join(*out, "summary.json"), b); err != nil {
		return err
	}
	_, err = stdout.Write(b)
	return err
}

type fileInventorySummary struct {
	SnapshotID string                 `json:"snapshot_id"`
	Source     ir.FileInventorySource `json:"source"`
	Scope      []string               `json:"scope"`
	Stats      ir.FileInventoryStats  `json:"stats"`
	Boundary   string                 `json:"boundary"`
}

func writeFileInventory(out string, files *ir.FileInventorySnapshot) error {
	b, err := ir.EncodeFileInventory(files)
	if err != nil {
		return err
	}
	return ir.WriteOfflineFile(filepath.Join(out, "file-inventory.json"), b)
}
