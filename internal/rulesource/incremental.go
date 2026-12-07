package rulesource

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/rulelib"
)

const MaxIRCompressedBytes = 32 << 20

// These files are written by the control plane in a private temporary directory.
// The helper has no database, source-fetch, publication or execution operation.
type IRLocalRule struct {
	Rule     rulelib.Rule `json:"rule"`
	SourceID string       `json:"source_id"`
	Modified bool         `json:"modified"`
	Enabled  *bool        `json:"enabled,omitempty"`
	Deleted  bool         `json:"deleted"`
}

type IRSourceRequest struct {
	SourceID         string        `json:"source_id"`
	Revision         string        `json:"revision"`
	PreviousRevision string        `json:"previous_revision"`
	Local            []IRLocalRule `json:"local"`
}

type IRSourceResult struct {
	Revision                 string                    `json:"revision"`
	SnapshotID               string                    `json:"snapshot_id"`
	Previous                 string                    `json:"previous_snapshot_id,omitempty"`
	Schema                   string                    `json:"schema"`
	LedgerSHA256             string                    `json:"ledger_sha256"`
	Publishable              bool                      `json:"publishable"`
	Reason                   string                    `json:"reason,omitempty"`
	Stats                    *ir.IncrementalStats      `json:"stats,omitempty"`
	Files                    *ir.FileInventoryStats    `json:"files,omitempty"`
	Sources                  map[string]map[string]int `json:"sources,omitempty"`
	BootstrapAdapterCalls    int                       `json:"bootstrap_adapter_calls"`
	AcceptedLegacyRejections int                       `json:"accepted_legacy_rejections"`
	Bootstrap                *IRSourceResult           `json:"bootstrap,omitempty"`
}

func readIRLedger(path string) ([]byte, error) {
	raw, err := ir.ReadOfflineFile(path, MaxIRCompressedBytes)
	if err != nil {
		return nil, err
	}
	r, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, ir.MaxBytes+1))
	if err != nil || len(b) > ir.MaxBytes {
		return nil, fmt.Errorf("invalid/oversized source IR ledger: %v", err)
	}
	return b, nil
}

func savedPassiveInputs(dir, source, revision string) ([]ir.PassiveInput, string, error) {
	if source == FingersID {
		b, err := ir.ReadOfflineFile(filepath.Join(dir, "bundle.json"), fb.MaxPackageBytes)
		if err != nil {
			return nil, "", err
		}
		p, err := fb.Decode(b)
		if err != nil {
			return nil, "", err
		}
		if p.Source.Revision != revision {
			return nil, "", fmt.Errorf("source package revision mismatch")
		}
		inputs, err := ir.PassiveBundleInputs(p)
		return inputs, p.Files["resources/aliases.yaml"].RawSHA256, err
	}
	b, err := ir.ReadOfflineFile(filepath.Join(dir, "fingerprints_data.json"), fb.MaxDecodedFileBytes)
	if err != nil {
		return nil, "", err
	}
	notice, err := ir.ReadOfflineFile(filepath.Join(dir, "LICENSE.md"), fb.MaxAliasBytes)
	if err != nil {
		return nil, "", err
	}
	digest := fb.Digest(b)
	inputs, err := ir.PassiveWappInputs(ir.Container{Source: WappalyzerID, Repository: WappalyzerRepository,
		Revision: revision, Path: "fingerprints_data.json", SHA256: digest, DecodedSHA256: digest,
		Notice: "LICENSE.md#sha256:" + fb.Digest(notice)}, b)
	return inputs, fb.Digest(nil), err
}

// CompileSourceIR is used only by the fixed server helper mode, before server
// initialization. All public IR decoders/validators remain the trust boundary.
func CompileSourceIR(dir string) error {
	if err := restrictSourceCompiler(); err != nil {
		return err
	}
	b, err := ir.ReadOfflineFile(filepath.Join(dir, "request.json"), fb.MaxInputBytes)
	if err != nil {
		return err
	}
	var request IRSourceRequest
	if err = ir.StrictJSON(b, &request); err != nil {
		return err
	}
	if _, ok := SourceByID(request.SourceID); !ok || !validCommitSHA(request.Revision) {
		return fmt.Errorf("invalid source compiler identity")
	}
	result := IRSourceResult{Publishable: true, Revision: request.Revision}
	var ledger []byte
	if request.SourceID == NucleiID {
		var previous *ir.FileInventorySnapshot
		if _, err = os.Stat(filepath.Join(dir, "previous.gz")); err == nil {
			b, err = readIRLedger(filepath.Join(dir, "previous.gz"))
			if err != nil {
				return err
			}
			previous, err = ir.DecodeFileInventory(b)
			if err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		snapshot, err := ir.ImportNucleiFileInventory(filepath.Join(dir, "input"), request.Revision, previous)
		if err != nil {
			return err
		}
		result.SnapshotID, result.Previous, result.Schema, result.Files = snapshot.ID, snapshot.Previous, snapshot.Schema, &snapshot.Stats
		ledger, err = ir.EncodeFileInventory(snapshot)
		if err != nil {
			return err
		}
	} else {
		var previous *ir.IncrementalSnapshot
		if _, err = os.Stat(filepath.Join(dir, "previous.gz")); err == nil {
			b, err = readIRLedger(filepath.Join(dir, "previous.gz"))
			if err != nil {
				return err
			}
			previous, err = ir.DecodeIncremental(b)
			if err != nil && !errors.Is(err, ir.ErrIncompatibleIncremental) {
				return err
			}
			if errors.Is(err, ir.ErrIncompatibleIncremental) {
				previous = nil
			}
		} else if !os.IsNotExist(err) {
			return err
		}
		cache := filepath.Join(dir, "cache")
		if previous == nil && request.PreviousRevision != "" {
			inputs, aliases, err := savedPassiveInputs(filepath.Join(dir, "old"), request.SourceID, request.PreviousRevision)
			if err != nil {
				return fmt.Errorf("bootstrap trusted source: %w", err)
			}
			previous, err = ir.ImportPassive(inputs, nil, ir.CurrentCompileStamp(aliases), nil, cache, false)
			if err != nil {
				return err
			}
			result.BootstrapAdapterCalls = previous.Stats.AdapterCalls
			b, err := ir.EncodeIncremental(previous)
			if err != nil {
				return err
			}
			sha, err := writeIRLedger(filepath.Join(dir, "bootstrap.gz"), b)
			if err != nil {
				return err
			}
			stats := previous.Stats
			result.Bootstrap = &IRSourceResult{Revision: request.PreviousRevision, SnapshotID: previous.ID, Schema: previous.Schema, LedgerSHA256: sha, Stats: &stats, Reason: "trusted saved source bootstrap; not an execution publication"}
		}
		var overlays map[string]ir.LocalOverlay
		local := map[string]IRLocalRule{}
		if request.SourceID == WappalyzerID {
			for _, state := range request.Local {
				local[state.Rule.ID] = state
			}
			overlays = map[string]ir.LocalOverlay{}
			if previous != nil {
				for _, row := range previous.Records {
					state, ok := local[stableWappalyzerID(row.Input.Name)]
					if !ok {
						continue
					}
					if state.SourceID != WappalyzerID {
						return fmt.Errorf("local rule %s has a different owner; preserve it and resolve the source ID conflict", state.Rule.ID)
					}
					overlay := ir.LocalOverlay{Enabled: state.Enabled, Deleted: state.Deleted}
					if state.Modified {
						if state.Rule.Engine != "httpx-cff" || len(state.Rule.Fingerprint) == 0 {
							return fmt.Errorf("local rule %s changed source syntax; original rule is retained, resolve this rule before source publication", state.Rule.ID)
						}
						overlay.Content = state.Rule.Fingerprint
						enabled := state.Rule.Enabled
						overlay.Enabled = &enabled
					}
					overlays[row.LineageID] = overlay
				}
			}
		}
		inputs, aliases, err := savedPassiveInputs(filepath.Join(dir, "input"), request.SourceID, request.Revision)
		if err != nil {
			return err
		}
		if request.SourceID == WappalyzerID {
			for _, in := range inputs {
				state, ok := local[stableWappalyzerID(in.Name)]
				if !ok {
					continue
				}
				if state.SourceID != WappalyzerID || previous == nil && (state.Modified || state.Enabled != nil || state.Deleted) {
					return fmt.Errorf("local rule %s requires its trusted original source before identity/state inheritance", state.Rule.ID)
				}
			}
		}
		// Disk cache is rebuildable. The immutable previous ledger also carries
		// artifacts, so an ephemeral helper can restore the existing cache format.
		if previous != nil {
			for _, row := range previous.Records {
				a, ok := previous.Artifacts[row.Candidate]
				if !ok || a.Status == ir.Rejected {
					continue
				}
				raw, _ := json.Marshal(a)
				envelope, _ := json.Marshal(struct {
					SHA256 string              `json:"sha256"`
					Value  ir.CachedConversion `json:"value"`
				}{fb.Digest(raw), a})
				if err = ir.WriteOfflineFile(filepath.Join(cache, row.CacheKey+".json"), envelope); err != nil {
					return err
				}
			}
		}
		snapshot, err := ir.ImportPassive(inputs, previous, ir.CurrentCompileStamp(aliases), overlays, cache, false)
		if err != nil {
			return err
		}
		result.SnapshotID, result.Previous, result.Schema, result.Stats = snapshot.ID, snapshot.Previous, snapshot.Schema, &snapshot.Stats
		result.Sources = map[string]map[string]int{}
		for _, row := range snapshot.Records {
			if row.Candidate == "" {
				continue
			}
			a := snapshot.Artifacts[row.Candidate]
			source := row.Input.Item.Container.Source
			if result.Sources[source] == nil {
				result.Sources[source] = map[string]int{}
			}
			if row.UpstreamPresent {
				result.Sources[source][a.Status]++
			}
			if a.Status == ir.Rejected {
				// Exact exception frozen with the reviewed legacy Goby corpus. A
				// new rejection, or changed bytes of this rule, blocks publication.
				if source == "goby" && row.Input.LoadStatus == "rejected:unsupported" && row.Input.Item.CanonicalSHA256 == "275b0ad4e0bdee7f13268a0a2bb77757e94f1c45f37d1f9dd51bfead44da2fb8" {
					result.AcceptedLegacyRejections++
					continue
				}
				result.Publishable = false
				result.Reason = "rejected source candidate; active snapshot and legacy publication are unchanged; inspect the candidate ledger"
			}
		}
		ledger, err = ir.EncodeIncremental(snapshot)
		if err != nil {
			return err
		}
	}
	result.LedgerSHA256, err = writeIRLedger(filepath.Join(dir, "ledger.gz"), ledger)
	if err != nil {
		return err
	}
	b, err = json.Marshal(result)
	if err != nil {
		return err
	}
	return ir.WriteOfflineFile(filepath.Join(dir, "result.json"), b)
}

func writeIRLedger(path string, ledger []byte) (string, error) {
	var compressed bytes.Buffer
	w, _ := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
	if _, err := w.Write(ledger); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	if compressed.Len() > MaxIRCompressedBytes {
		return "", fmt.Errorf("source IR compressed size limit")
	}
	return fb.Digest(compressed.Bytes()), ir.WriteOfflineFile(path, compressed.Bytes())
}
