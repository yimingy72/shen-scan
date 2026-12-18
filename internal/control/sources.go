package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/pocpolicy"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/rulesource"
)

const sourceUpdateTimeout = 10 * time.Minute

type ruleSourceStats struct {
	Total          int                                `json:"total"`
	Accepted       int                                `json:"accepted"`
	Skipped        int                                `json:"skipped"`
	Reasons        map[string]int                     `json:"reasons"`
	Added          int                                `json:"added"`
	Updated        int                                `json:"updated"`
	Unchanged      int                                `json:"unchanged"`
	Preserved      int                                `json:"preserved"`
	Retired        int                                `json:"retired"`
	Bundle         string                             `json:"bundle,omitempty"`
	EngineRevision string                             `json:"engine_revision,omitempty"`
	Validation     map[string]fingerprintbundle.Stats `json:"validation,omitempty"`
	Catalog        *pocpolicy.CatalogAudit            `json:"catalog,omitempty"`
}

type ruleSourceStatus struct {
	ID          string                 `json:"id"`
	Name        string                 `json:"name"`
	Repository  string                 `json:"repository"`
	License     string                 `json:"license"`
	Status      string                 `json:"status"`
	Revision    string                 `json:"revision"`
	UpdatedAt   *time.Time             `json:"updated_at,omitempty"`
	Error       string                 `json:"error"`
	Stats       ruleSourceStats        `json:"stats"`
	Samples     []rulesource.Rejection `json:"samples"`
	Generation  int64                  `json:"generation"`
	IRSnapshot  string                 `json:"ir_snapshot_id,omitempty"`
	IRCandidate string                 `json:"ir_candidate_id,omitempty"`
	IRCurrent   bool                   `json:"ir_current"`
	Incremental *sourceIRUpdate        `json:"incremental,omitempty"`
}

func initializeRuleSources(ctx context.Context, db *pgxpool.Pool) error {
	_, err := db.Exec(ctx, `UPDATE rule_sources SET status='failed',error='update interrupted by process restart',updated_at=now()
		WHERE status='updating'`)
	return err
}

func (s *Server) listRuleSources(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(r.Context(), `SELECT id,name,repository,license,status,revision,updated_at,error,stats,samples,generation,ir_snapshot_id,ir_candidate_id,ir_snapshot_id<>'' AND ir_generation=generation
		FROM rule_sources ORDER BY id`)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "load rule sources failed")
		return
	}
	defer rows.Close()
	items := make([]ruleSourceStatus, 0, 2)
	for rows.Next() {
		var item ruleSourceStatus
		var statsRaw, samplesRaw []byte
		if err = rows.Scan(&item.ID, &item.Name, &item.Repository, &item.License, &item.Status, &item.Revision,
			&item.UpdatedAt, &item.Error, &statsRaw, &samplesRaw, &item.Generation, &item.IRSnapshot, &item.IRCandidate, &item.IRCurrent); err != nil ||
			json.Unmarshal(statsRaw, &item.Stats) != nil || json.Unmarshal(samplesRaw, &item.Samples) != nil {
			writeError(w, http.StatusInternalServerError, "load rule sources failed")
			return
		}
		if item.Stats.Reasons == nil {
			item.Stats.Reasons = map[string]int{}
		}
		if item.Samples == nil {
			item.Samples = []rulesource.Rejection{}
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		writeError(w, http.StatusInternalServerError, "load rule sources failed")
		return
	}
	rows.Close()
	for i := range items {
		if err = s.loadLatestSourceIR(r.Context(), &items[i]); err != nil {
			writeError(w, 500, "load source incremental status failed")
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) updateRuleSource(w http.ResponseWriter, r *http.Request) {
	if !consumeEmptyAction(w, r) {
		return
	}
	id := r.PathValue("id")
	if _, ok := rulesource.SourceByID(id); !ok {
		writeError(w, http.StatusNotFound, "rule source not found")
		return
	}
	already, err := s.claimSourceStart(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "start rule source update failed")
		return
	}
	if already {
		item, loadErr := s.loadRuleSource(r.Context(), id)
		if loadErr != nil {
			writeError(w, http.StatusInternalServerError, "load rule source failed")
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"source":          item,
			"job_id":          s.activeJobForSource(id),
			"already_running": true,
		})
		return
	}
	item, err := s.loadRuleSource(r.Context(), id)
	if err != nil {
		s.rollbackSourceStart(r.Context(), id, "failed to load started update")
		writeError(w, http.StatusInternalServerError, "load rule source failed")
		return
	}
	job := s.createSyncJob("single", "custom", []string{id})
	go s.runTrackedSourceUpdate(job.ID, id)
	writeJSON(w, http.StatusAccepted, map[string]any{
		"source":          item,
		"job_id":          job.ID,
		"already_running": false,
	})
}

func (s *Server) runRuleSourceUpdate(id string) {
	defer s.finishSourceRun(id)
	ctx, cancel := context.WithTimeout(s.serverBaseContext(), sourceUpdateTimeout)
	defer cancel()
	// Across control processes, admit only one memory-heavy source conversion.
	release, err := s.sourceCompilerSlot(ctx)
	if err != nil {
		s.failRuleSourceUpdate(id, err)
		return
	}
	defer release()
	if id == rulesource.FingersID {
		_ = s.updateFingerprintBundle(ctx)
		return
	}
	publication, err := s.newSourceIRPublication(ctx, id)
	if err != nil {
		s.failRuleSourceUpdate(id, err)
		return
	}
	s.setSyncSourceStage(id, "fetching")
	revision, err := rulesource.LatestRevision(ctx, id)
	var catalog rulesource.Catalog
	if err == nil {
		catalog, err = rulesource.FetchRevision(ctx, id, revision)
	}
	if err != nil && len(catalog.Files) > 0 {
		publication.Revision = revision
		for _, file := range catalog.Files {
			publication.Files = append(publication.Files, storedSourceFile{Path: file.Path, SHA256: file.SHA256, Data: file.Data})
		}
	}
	if err == nil {
		var files []storedSourceFile
		files, err = catalogSourceFiles(id, catalog)
		if err == nil {
			if id == rulesource.WappalyzerID {
				hasNotice := false
				for _, f := range files {
					if f.Path == "LICENSE.md" {
						hasNotice = true
					}
				}
				if !hasNotice {
					b := []byte(catalog.LicenseText)
					files = append(files, storedSourceFile{Path: "LICENSE.md", SHA256: fingerprintbundle.Digest(b), Data: b})
				}
			}
			s.setSyncSourceStage(id, "compiling_ir")
			err = s.prepareSourceIR(ctx, publication, revision, files, nil)
		}
	}
	if err == nil && !publication.Result.Publishable {
		err = errors.New(publication.Result.Reason)
	}
	if err == nil {
		s.setSyncSourceStage(id, "publishing")
		err = s.applyRuleSourceCatalogPrepared(ctx, id, catalog, publication)
	}
	if err != nil {
		if publication.Revision == "" {
			publication.Revision = revision
		}
		_ = s.failSourceIR(ctx, publication, err)
	}
}

func (s *Server) rollbackSourceStart(ctx context.Context, id, reason string) {
	s.finishSourceRun(id)
	if s.db == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, _ = s.db.Exec(rbCtx, `UPDATE rule_sources SET status='failed',error=$2,update_token='',updated_at=now() WHERE id=$1 AND status='updating'`, id, reason)
}

func (s *Server) failRuleSourceUpdate(id string, err error, token ...string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	message := err.Error()
	if len(message) > 2000 {
		message = message[:2000]
	}
	expected := ""
	if len(token) > 0 {
		expected = token[0]
	}
	_, _ = s.db.Exec(ctx, `UPDATE rule_sources SET status='failed',error=$2,update_token='',updated_at=now() WHERE id=$1 AND status='updating' AND ($3='' OR update_token=$3)`, id, message, expected)
}

func (s *Server) markRuleSourceUnchanged(ctx context.Context, id string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var raw []byte
	if err = tx.QueryRow(ctx, `SELECT stats FROM rule_sources WHERE id=$1 FOR UPDATE`, id).Scan(&raw); err != nil {
		return err
	}
	var stats ruleSourceStats
	if json.Unmarshal(raw, &stats) != nil {
		return errors.New("decode stored rule source stats")
	}
	stats.Added, stats.Updated, stats.Preserved, stats.Retired = 0, 0, 0, 0
	stats.Unchanged = stats.Accepted
	raw, _ = json.Marshal(stats)
	_, err = tx.Exec(ctx, `UPDATE rule_sources SET status='ready',converter_version=$2,stats=$3,error='',updated_at=now() WHERE id=$1`,
		id, rulesource.ConverterVersion, raw)
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Server) finishSourceRun(id string) {
	s.sourceMu.Lock()
	delete(s.sourceRunning, id)
	s.sourceMu.Unlock()
}

func (s *Server) loadRuleSource(ctx context.Context, id string) (ruleSourceStatus, error) {
	var item ruleSourceStatus
	var statsRaw, samplesRaw []byte
	err := s.db.QueryRow(ctx, `SELECT id,name,repository,license,status,revision,updated_at,error,stats,samples,generation,ir_snapshot_id,ir_candidate_id,ir_snapshot_id<>'' AND ir_generation=generation
		FROM rule_sources WHERE id=$1`, id).Scan(&item.ID, &item.Name, &item.Repository, &item.License,
		&item.Status, &item.Revision, &item.UpdatedAt, &item.Error, &statsRaw, &samplesRaw, &item.Generation, &item.IRSnapshot, &item.IRCandidate, &item.IRCurrent)
	if err == nil {
		err = json.Unmarshal(statsRaw, &item.Stats)
	}
	if err == nil {
		err = json.Unmarshal(samplesRaw, &item.Samples)
	}
	if item.Stats.Reasons == nil {
		item.Stats.Reasons = map[string]int{}
	}
	if item.Samples == nil {
		item.Samples = []rulesource.Rejection{}
	}
	if err == nil {
		err = s.loadLatestSourceIR(ctx, &item)
	}
	return item, err
}

func (s *Server) getRuleSourceLicense(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := rulesource.SourceByID(id); !ok {
		writeError(w, http.StatusNotFound, "rule source not found")
		return
	}
	var license, licenseText, revision string
	if err := s.db.QueryRow(r.Context(), `SELECT license,license_text,revision FROM rule_sources WHERE id=$1`, id).Scan(
		&license, &licenseText, &revision); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "rule source not found")
		} else {
			writeError(w, http.StatusInternalServerError, "load rule source license failed")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"license": license, "license_text": licenseText, "revision": revision})
}

type sourceRuleRecord struct {
	rule            rulelib.Rule
	sourceID        string
	upstreamHash    string
	localModified   bool
	enabledOverride *bool
	retired         bool
	deleted         bool
}

func (s *Server) applyRuleSourceCatalog(ctx context.Context, sourceID string, catalog rulesource.Catalog) error {
	return s.applyRuleSourceCatalogPrepared(ctx, sourceID, catalog, nil)
}

func (s *Server) applyRuleSourceCatalogPrepared(ctx context.Context, sourceID string, catalog rulesource.Catalog, publication *sourceIRPublication) error {
	source, ok := rulesource.SourceByID(sourceID)
	if !ok {
		return errors.New("unknown rule source")
	}
	if catalog.Repository != source.Repository || !strings.EqualFold(catalog.License, "MIT") ||
		catalog.Revision == "" || !strings.HasPrefix(catalog.Digest, "sha256:") || catalog.LicenseText == "" {
		return errors.New("rule source catalog metadata is incomplete or unexpected")
	}
	skippedTotal := 0
	for reason, count := range catalog.Skipped {
		if strings.TrimSpace(reason) == "" || count < 0 {
			return errors.New("rule source catalog has invalid skipped statistics")
		}
		skippedTotal += count
	}
	if catalog.Total <= 0 || len(catalog.Rules) == 0 || catalog.Total != len(catalog.Rules)+skippedTotal {
		return errors.New("rule source catalog total must equal accepted plus skipped and contain usable rules")
	}
	prefix := "wa-"
	if sourceID == rulesource.NucleiID {
		prefix = "nt-"
	}
	rules := append([]rulelib.Rule(nil), catalog.Rules...)
	var catalogAudit *pocpolicy.CatalogAudit
	if sourceID == rulesource.NucleiID {
		audit := pocpolicy.AuditCatalog(rules)
		catalogAudit = &audit
	}
	ids := make([]string, 0, len(rules))
	hashes := make(map[string]string, len(rules))
	seen := make(map[string]bool, len(rules))
	for index := range rules {
		rules[index].Builtin = false
		validPrefix := strings.HasPrefix(rules[index].ID, prefix)
		if sourceID == rulesource.NucleiID && rules[index].Purpose == "verification" && strings.HasPrefix(rules[index].ID, "nv-") {
			validPrefix = true // Validate below requires the complete reviewed registry definition.
		}
		if !validPrefix || seen[rules[index].ID] {
			return fmt.Errorf("source catalog contains invalid or duplicate rule id %q", rules[index].ID)
		}
		if err := rulelib.Validate(rules[index]); err != nil {
			return fmt.Errorf("source rule %s: %w", rules[index].ID, err)
		}
		if err := validateRuleRuntimeState(rules[index]); err != nil {
			return fmt.Errorf("source rule %s: %w", rules[index].ID, err)
		}
		seen[rules[index].ID] = true
		ids = append(ids, rules[index].ID)
		hashes[rules[index].ID] = sourceRuleHash(rules[index])
	}
	files, err := catalogSourceFiles(sourceID, catalog)
	if err != nil {
		return fmt.Errorf("source files: %w", err)
	}
	stats := ruleSourceStats{Total: catalog.Total, Accepted: len(rules), Reasons: map[string]int{}, Catalog: catalogAudit}
	for reason, count := range catalog.Skipped {
		stats.Reasons[reason] = count
		stats.Skipped += count
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if publication != nil {
		if err = publication.lock(ctx, tx); err != nil {
			return err
		}
	}
	var lockedID, previousRevision, previousConverterVersion string
	if err = tx.QueryRow(ctx, `SELECT id,revision,converter_version FROM rule_sources WHERE id=$1 FOR UPDATE`, sourceID).Scan(
		&lockedID, &previousRevision, &previousConverterVersion); err != nil {
		return err
	}
	if err = persistCatalogSourceFiles(ctx, tx, sourceID, catalog.Revision, files); err != nil {
		return err
	}
	var syncRules []rulelib.Rule
	syncIDs := ids
	syncSeen := seen
	syncStats := &stats
	if sourceID == rulesource.NucleiID {
		if err = persistSourceCatalog(ctx, tx, sourceID, catalog.Revision, rulesource.ConverterVersion,
			previousRevision, previousConverterVersion, rules, hashes, &stats); err != nil {
			return err
		}
		syncRules = make([]rulelib.Rule, 0)
		syncIDs = make([]string, 0)
		syncSeen = make(map[string]bool)
		for _, candidate := range rules {
			if !nucleiAutoSyncedHTTPRule(candidate) {
				continue
			}
			// Auto-synced Nuclei HTTP fingerprints are enabled by default in rule_library;
			// PoC rules remain catalog-only unless explicitly promoted or selected in direct scans.
			candidate.Enabled = true
			syncRules = append(syncRules, candidate)
			syncIDs = append(syncIDs, candidate.ID)
			syncSeen[candidate.ID] = true
		}
		syncStats = &ruleSourceStats{Reasons: map[string]int{}}
	} else {
		var catalogStats ruleSourceStats
		if err = persistSourceCatalog(ctx, tx, sourceID, catalog.Revision, rulesource.ConverterVersion,
			previousRevision, previousConverterVersion, rules, hashes, &catalogStats); err != nil {
			return err
		}
		syncRules = rules
	}
	if err = syncLibrarySourceRules(ctx, tx, sourceID, syncRules, syncIDs, syncSeen, hashes, syncStats); err != nil {
		return err
	}
	if sourceID == rulesource.NucleiID {
		stats.Preserved += syncStats.Preserved
	}
	if err = publishRuleSourceStatus(ctx, tx, sourceID, catalog, stats); err != nil {
		return err
	}
	if publication != nil {
		if err = publication.persist(ctx, tx, "published", nil); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

func nucleiAutoSyncedHTTPRule(rule rulelib.Rule) bool {
	return rule.Kind == "http" && rule.Nuclei != nil && !rule.Nuclei.CatalogOnly &&
		rule.Nuclei.ExecutionProfile == rulelib.NucleiExecutionProfileFingerprint
}

func syncLibrarySourceRules(ctx context.Context, tx pgx.Tx, sourceID string, rules []rulelib.Rule, ids []string, seen map[string]bool, hashes map[string]string, stats *ruleSourceStats) error {
	rows, err := tx.Query(ctx, `SELECT id,rule,source_id,upstream_hash,local_modified,enabled_override,
		upstream_retired,deleted_at IS NOT NULL FROM rule_library
		WHERE (source_id=$1 AND ($1 <> 'nuclei-templates' OR rule->>'kind'='http')) OR id=ANY($2) FOR UPDATE`, sourceID, ids)
	if err != nil {
		return err
	}
	existing := make(map[string]sourceRuleRecord)
	for rows.Next() {
		var id string
		var raw []byte
		var record sourceRuleRecord
		if err = rows.Scan(&id, &raw, &record.sourceID, &record.upstreamHash, &record.localModified,
			&record.enabledOverride, &record.retired, &record.deleted); err != nil || json.Unmarshal(raw, &record.rule) != nil {
			rows.Close()
			return errors.New("decode stored source rule")
		}
		existing[id] = record
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	batch := &pgx.Batch{}
	for _, incoming := range rules {
		record, exists := existing[incoming.ID]
		if !exists {
			raw, _ := json.Marshal(incoming)
			batch.Queue(`INSERT INTO rule_library(id,rule,seed_version,source_id,upstream_hash)
				VALUES($1,$2,$3,$4,$5)`, incoming.ID, raw, currentRuleSeedVersion, sourceID, hashes[incoming.ID])
			stats.Added++
			continue
		}
		if record.sourceID != sourceID || record.deleted || record.localModified {
			stats.Preserved++
			continue
		}
		if record.upstreamHash == hashes[incoming.ID] && !record.retired {
			stats.Unchanged++
			continue
		}
		if record.enabledOverride != nil {
			incoming.Enabled = *record.enabledOverride
		}
		incoming.Revision = record.rule.Revision + 1
		raw, _ := json.Marshal(incoming)
		batch.Queue(`UPDATE rule_library SET rule=$2,upstream_hash=$3,upstream_retired=false,updated_at=now()
			WHERE id=$1`, incoming.ID, raw, hashes[incoming.ID])
		stats.Updated++
	}
	for id, record := range existing {
		if record.sourceID != sourceID || seen[id] || (sourceID == rulesource.NucleiID && record.rule.Kind != "http") {
			continue
		}
		if record.deleted || record.localModified {
			stats.Preserved++
			continue
		}
		if record.retired {
			continue
		}
		record.rule.Enabled = false
		record.rule.Revision++
		raw, _ := json.Marshal(record.rule)
		batch.Queue(`UPDATE rule_library SET rule=$2,upstream_retired=true,updated_at=now() WHERE id=$1`, id, raw)
		stats.Retired++
	}
	if batch.Len() != 0 {
		if err = tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
	}
	return nil
}

func publishRuleSourceStatus(ctx context.Context, tx pgx.Tx, sourceID string, catalog rulesource.Catalog, stats ruleSourceStats) error {
	statsRaw, _ := json.Marshal(stats)
	samples := catalog.Samples
	if len(samples) > 100 {
		samples = samples[:100]
	}
	samplesRaw, _, err := catalogIndexJSON(samples)
	if err != nil {
		return fmt.Errorf("encode rule source samples: %w", err)
	}
	_, err = tx.Exec(ctx, `UPDATE rule_sources SET license=$2,license_text=$3,status='ready',revision=$4,converter_version=$5,digest=$6,
		stats=$7,samples=$8,error='',updated_at=now() WHERE id=$1`, sourceID, catalog.License, catalog.LicenseText,
		catalog.Revision, rulesource.ConverterVersion, catalog.Digest, statsRaw, samplesRaw)
	return err
}

func sourceRuleHash(rule rulelib.Rule) string {
	rule.Revision = 1
	rule.Builtin = false
	if rule.Upstream != nil {
		upstream := *rule.Upstream
		upstream.Revision = ""
		rule.Upstream = &upstream
	}
	raw, _ := json.Marshal(rule)
	hash := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(hash[:])
}
