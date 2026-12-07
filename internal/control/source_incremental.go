package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/rulesource"
)

var errSourceGeneration = errors.New("source generation conflict; local edits or another publication changed the base; retry the update")

type sourceIRPublication struct {
	ID, SourceID, Revision, Token            string
	oldRevision, oldDigest, priorID, license string
	Generation                               int64
	Result                                   rulesource.IRSourceResult
	Ledger                                   []byte
	BootstrapLedger                          []byte
	Files                                    []storedSourceFile
}

type sourceIRUpdate struct {
	ID         string                    `json:"id"`
	Generation int64                     `json:"expected_generation"`
	Revision   string                    `json:"revision"`
	SnapshotID string                    `json:"snapshot_id"`
	Outcome    string                    `json:"outcome"`
	Error      string                    `json:"error"`
	Result     rulesource.IRSourceResult `json:"result"`
}

func (s *Server) loadLatestSourceIR(ctx context.Context, item *ruleSourceStatus) error {
	var update sourceIRUpdate
	var raw []byte
	err := s.db.QueryRow(ctx, `SELECT id,expected_generation,revision,snapshot_id,outcome,error,result FROM rule_source_ir_updates WHERE source_id=$1 ORDER BY created_at DESC,id DESC LIMIT 1`, item.ID).Scan(&update.ID, &update.Generation, &update.Revision, &update.SnapshotID, &update.Outcome, &update.Error, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = json.Unmarshal(raw, &update.Result); err != nil {
		return err
	}
	item.Incremental = &update
	return nil
}

func sourceCompilerEnvironment(dir string) []string {
	return []string{"PATH=" + os.Getenv("PATH"), "TMPDIR=" + dir, "GOMAXPROCS=2", "GOMEMLIMIT=512MiB"}
}

func (s *Server) sourceCompilerSlot(ctx context.Context) (func(), error) {
	connection, err := s.db.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	closeConnection := func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = connection.Conn().Close(closeCtx)
		connection.Release()
	}
	if _, err = connection.Exec(ctx, `SELECT pg_advisory_lock(743291069)`); err != nil {
		closeConnection()
		return nil, err
	}
	return func() {
		unlockCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := connection.Exec(unlockCtx, `SELECT pg_advisory_unlock(743291069)`); err != nil {
			closeConnection()
		} else {
			connection.Release()
		}
	}, nil
}

func (s *Server) newSourceIRPublication(ctx context.Context, sourceID string) (*sourceIRPublication, error) {
	p := &sourceIRPublication{ID: newID(), SourceID: sourceID}
	if err := s.db.QueryRow(ctx, `SELECT generation,update_token,revision,digest,COALESCE(NULLIF(ir_candidate_id,''),ir_snapshot_id),license_text
	 FROM rule_sources WHERE id=$1`, sourceID).Scan(&p.Generation, &p.Token, &p.oldRevision, &p.oldDigest, &p.priorID, &p.license); err != nil {
		return nil, err
	}
	return p, nil
}

func (s *Server) prepareSourceIR(ctx context.Context, p *sourceIRPublication, revision string, files []storedSourceFile, bundle []byte) error {
	p.Revision, p.Files = revision, files
	sourceID := p.SourceID
	dir, err := os.MkdirTemp("", "shen-source-ir-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	write := func(name string, data []byte) error { return ir.WriteOfflineFile(filepath.Join(dir, name), data) }
	for _, name := range []string{"input/http/technologies", "input/http/exposed-panels"} {
		if err = os.MkdirAll(filepath.Join(dir, name), 0700); err != nil {
			return err
		}
	}
	for _, file := range files {
		if err = validateSourceFile(file); err != nil {
			return err
		}
		selected := sourceID != rulesource.NucleiID || file.Path == "LICENSE.md" || strings.HasPrefix(file.Path, "http/technologies/") || strings.HasPrefix(file.Path, "http/exposed-panels/")
		if selected {
			if err = write("input/"+file.Path, file.Data); err != nil {
				return err
			}
		}
	}
	if bundle != nil {
		if err = write("input/bundle.json", bundle); err != nil {
			return err
		}
	}
	if p.priorID != "" {
		var ledger []byte
		var sha string
		if err = s.db.QueryRow(ctx, `SELECT ledger,sha256 FROM rule_source_ir_snapshots WHERE id=$1 AND source_id=$2`, p.priorID, sourceID).Scan(&ledger, &sha); err != nil {
			return fmt.Errorf("load trusted source IR: %w", err)
		}
		if fb.Digest(ledger) != sha {
			return errors.New("stored source IR ledger integrity failure; restore the trusted immutable snapshot")
		}
		if err = write("previous.gz", ledger); err != nil {
			return err
		}
	}
	request := rulesource.IRSourceRequest{SourceID: sourceID, Revision: revision}
	if p.oldRevision != "" && sourceID != rulesource.NucleiID {
		if sourceID == rulesource.FingersID {
			var old []byte
			if err = s.db.QueryRow(ctx, `SELECT package FROM fingerprint_bundles WHERE digest=$1`, p.oldDigest).Scan(&old); err != nil {
				return err
			}
			if fb.Digest(old) != p.oldDigest {
				return errors.New("trusted fingerprint package digest mismatch")
			}
			if err = write("old/bundle.json", old); err != nil {
				return err
			}
		} else {
			var old []byte
			var sha string
			if err = s.db.QueryRow(ctx, `SELECT data,sha256 FROM rule_source_files WHERE source_id=$1 AND revision=$2 AND path='fingerprints_data.json'`, sourceID, p.oldRevision).Scan(&old, &sha); err != nil {
				return err
			}
			if fb.Digest(old) != strings.TrimPrefix(sha, "sha256:") {
				return errors.New("trusted Wapp source file digest mismatch")
			}
			if err = write("old/fingerprints_data.json", old); err != nil {
				return err
			}
			if err = write("old/LICENSE.md", []byte(p.license)); err != nil {
				return err
			}
		}
		request.PreviousRevision = p.oldRevision
	}
	if sourceID == rulesource.WappalyzerID {
		rows, err := s.db.Query(ctx, `SELECT rule,source_id,local_modified,enabled_override,deleted_at IS NOT NULL FROM rule_library WHERE source_id=$1 OR id LIKE 'wa-%' ORDER BY id`, sourceID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var local rulesource.IRLocalRule
			var raw []byte
			if err = rows.Scan(&raw, &local.SourceID, &local.Modified, &local.Enabled, &local.Deleted); err != nil {
				rows.Close()
				return err
			}
			if err = json.Unmarshal(raw, &local.Rule); err != nil {
				rows.Close()
				return err
			}
			request.Local = append(request.Local, local)
		}
		rows.Close()
		if err = rows.Err(); err != nil {
			return err
		}
	}
	b, err := json.Marshal(request)
	if err != nil {
		return err
	}
	if err = write("request.json", b); err != nil {
		return err
	}
	binary := strings.TrimSpace(os.Getenv("SOURCE_IR_COMPILER_BINARY"))
	if binary == "" {
		binary, err = os.Executable()
		if err != nil {
			return err
		}
	}
	helperCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	command := exec.CommandContext(helperCtx, binary, "--compile-source-ir", dir)
	command.Dir, command.Env = dir, sourceCompilerEnvironment(dir)
	stderr := &fingerprintStderr{max: 16 << 10}
	command.Stderr, command.Stdout = stderr, &fingerprintOutput{max: 4096}
	command.WaitDelay = 2 * time.Second
	if err = command.Run(); err != nil {
		return fmt.Errorf("isolated source compiler: %w: %s", err, strings.TrimSpace(string(stderr.data)))
	}
	b, err = ir.ReadOfflineFile(filepath.Join(dir, "result.json"), 1<<20)
	if err != nil {
		return err
	}
	if err = ir.StrictJSON(b, &p.Result); err != nil {
		return err
	}
	p.Ledger, err = ir.ReadOfflineFile(filepath.Join(dir, "ledger.gz"), rulesource.MaxIRCompressedBytes)
	if err != nil {
		return err
	}
	if len(p.Result.SnapshotID) != 64 || p.Result.Revision != p.Revision || p.Result.LedgerSHA256 != fb.Digest(p.Ledger) || (p.Result.Schema != ir.IncrementalSchema && p.Result.Schema != ir.FileInventorySchema) {
		return errors.New("source compiler result integrity/contract mismatch")
	}
	if bootstrap := p.Result.Bootstrap; bootstrap != nil {
		p.BootstrapLedger, err = ir.ReadOfflineFile(filepath.Join(dir, "bootstrap.gz"), rulesource.MaxIRCompressedBytes)
		if err != nil {
			return err
		}
		if bootstrap.Bootstrap != nil || bootstrap.SnapshotID != p.Result.Previous || bootstrap.Revision != p.oldRevision || fb.Digest(p.BootstrapLedger) != bootstrap.LedgerSHA256 {
			return errors.New("source bootstrap integrity/parent mismatch")
		}
	}
	return nil
}

func (p *sourceIRPublication) lock(ctx context.Context, tx pgx.Tx) error {
	var generation int64
	if err := tx.QueryRow(ctx, `SELECT generation FROM rule_sources WHERE id=$1 FOR UPDATE`, p.SourceID).Scan(&generation); err != nil {
		return err
	}
	if generation != p.Generation {
		return errSourceGeneration
	}
	return nil
}

func (p *sourceIRPublication) persist(ctx context.Context, tx pgx.Tx, outcome string, cause error) error {
	raw, err := json.Marshal(p.Result)
	if err != nil {
		return err
	}
	if p.Result.Bootstrap != nil {
		if err = persistSourceIRLedger(ctx, tx, p.SourceID, *p.Result.Bootstrap, p.BootstrapLedger); err != nil {
			return err
		}
	}
	if p.Result.SnapshotID != "" {
		if err = persistSourceIRLedger(ctx, tx, p.SourceID, p.Result, p.Ledger); err != nil {
			return err
		}
	}
	message := ""
	if cause != nil {
		message = cause.Error()
		if len(message) > 2000 {
			message = message[:2000]
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO rule_source_ir_updates(id,source_id,expected_generation,revision,snapshot_id,outcome,error,result) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, p.ID, p.SourceID, p.Generation, p.Revision, p.Result.SnapshotID, outcome, message, raw)
	if err != nil {
		return err
	}
	if outcome == "published" {
		_, err = tx.Exec(ctx, `UPDATE rule_sources SET ir_snapshot_id=$2,ir_candidate_id=$2,ir_generation=generation+1,generation=generation+1,update_token='' WHERE id=$1`, p.SourceID, p.Result.SnapshotID)
	}
	return err
}

func persistSourceIRLedger(ctx context.Context, tx pgx.Tx, source string, result rulesource.IRSourceResult, ledger []byte) error {
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO rule_source_ir_snapshots(id,source_id,revision,sha256,ledger,result) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(id) DO NOTHING`, result.SnapshotID, source, result.Revision, result.LedgerSHA256, ledger, raw); err != nil {
		return err
	}
	var stored []byte
	if err = tx.QueryRow(ctx, `SELECT ledger FROM rule_source_ir_snapshots WHERE id=$1 AND source_id=$2`, result.SnapshotID, source).Scan(&stored); err != nil {
		return err
	}
	if !bytes.Equal(stored, ledger) {
		return errors.New("immutable source IR identity has different bytes")
	}
	return nil
}

// Save the rejected candidate and raw bytes without changing a usable default.
func (s *Server) failSourceIR(ctx context.Context, p *sourceIRPublication, cause error) (result error) {
	if p == nil {
		return cause
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	defer func() {
		if !errors.Is(result, cause) {
			s.failRuleSourceUpdate(p.SourceID, fmt.Errorf("%v; failed to record candidate: %w", cause, result), p.Token)
		}
	}()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	outcome := "failed"
	lockErr := p.lock(ctx, tx)
	if lockErr != nil && !errors.Is(lockErr, errSourceGeneration) {
		return lockErr
	}
	if errors.Is(lockErr, errSourceGeneration) {
		outcome = "conflict"
	} else if p.Result.SnapshotID != "" {
		outcome = "rejected"
	}
	if err = persistCatalogSourceFiles(ctx, tx, p.SourceID, p.Revision, p.Files); err != nil {
		return err
	}
	if err = p.persist(ctx, tx, outcome, cause); err != nil {
		return err
	}
	message := cause.Error()
	if len(message) > 2000 {
		message = message[:2000]
	}
	if outcome != "conflict" {
		_, err = tx.Exec(ctx, `UPDATE rule_sources SET status='failed',error=$2,ir_candidate_id=CASE WHEN $3='' THEN ir_candidate_id ELSE $3 END,update_token='',updated_at=now() WHERE id=$1`, p.SourceID, message, p.Result.SnapshotID)
	} else if p.Token != "" {
		_, err = tx.Exec(ctx, `UPDATE rule_sources SET status='failed',error=$2,update_token='',updated_at=now() WHERE id=$1 AND update_token=$3`, p.SourceID, message, p.Token)
	}
	if err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	return cause
}

func (s *Server) listSourceIRUpdates(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(r.Context(), `SELECT id,expected_generation,revision,snapshot_id,outcome,error,result FROM rule_source_ir_updates WHERE source_id=$1 ORDER BY created_at DESC,id DESC LIMIT 20`, r.PathValue("id"))
	if err != nil {
		writeError(w, 500, "load source update history failed")
		return
	}
	defer rows.Close()
	items := []sourceIRUpdate{}
	for rows.Next() {
		var item sourceIRUpdate
		var raw []byte
		if err = rows.Scan(&item.ID, &item.Generation, &item.Revision, &item.SnapshotID, &item.Outcome, &item.Error, &raw); err != nil {
			break
		}
		if err = json.Unmarshal(raw, &item.Result); err != nil {
			break
		}
		items = append(items, item)
	}
	if err != nil || rows.Err() != nil {
		writeError(w, 500, "decode source update history failed")
		return
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) getSourceIRSnapshot(w http.ResponseWriter, r *http.Request) {
	var data []byte
	var sha string
	err := s.db.QueryRow(r.Context(), `SELECT ledger,sha256 FROM rule_source_ir_snapshots WHERE source_id=$1 AND id=$2`, r.PathValue("id"), r.PathValue("snapshot")).Scan(&data, &sha)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, 404, "source IR snapshot not found")
		return
	}
	if err != nil || fb.Digest(data) != sha {
		writeError(w, 500, "source IR snapshot integrity failure")
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("X-Content-SHA256", sha)
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}
