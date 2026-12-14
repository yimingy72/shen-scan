package control

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"scanplatform/internal/rulesource"
)

const maxSyncJobHistory = 20

type syncSourceDiff struct {
	Revision            string `json:"revision,omitempty"`
	SnapshotID          string `json:"snapshot_id,omitempty"`
	Added               int    `json:"added"`
	Updated             int    `json:"updated"`
	Removed             int    `json:"removed"`
	Unchanged           int    `json:"unchanged"`
	PreservedLocalEdits int    `json:"preserved_local_edits"`
	Conflicts           int    `json:"conflicts"`
	IREquivalent        int    `json:"ir_equivalent"`
	IRRetained          int    `json:"ir_retained"`
}

type SyncSourceProgress struct {
	SourceID   string          `json:"source_id"`
	Name       string          `json:"name"`
	Status     string          `json:"status"` // queued | running | ready | failed
	Stage      string          `json:"stage"`  // queued | fetching | validating | compiling_ir | publishing | done | failed
	Error      string          `json:"error,omitempty"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	Diff       *syncSourceDiff `json:"diff,omitempty"`
}

type SyncJob struct {
	ID         string                         `json:"id"`
	Trigger    string                         `json:"trigger"` // single | sync_all
	Scope      string                         `json:"scope"`   // http | all | custom
	Status     string                         `json:"status"`  // running | completed | completed_with_errors
	SourceIDs  []string                       `json:"source_ids"`
	Sources    map[string]*SyncSourceProgress `json:"sources"`
	Total      int                            `json:"total"`
	Done       int                            `json:"done"`
	Succeeded  int                            `json:"succeeded"`
	Failed     int                            `json:"failed"`
	StartedAt  time.Time                      `json:"started_at"`
	UpdatedAt  time.Time                      `json:"updated_at"`
	FinishedAt *time.Time                     `json:"finished_at,omitempty"`
}

type syncJobRegistry struct {
	mu              sync.Mutex
	jobs            map[string]*SyncJob
	order           []string
	activeIDs       map[string]bool
	activeSyncAllID string
}

func cloneSyncJob(job *SyncJob) *SyncJob {
	if job == nil {
		return nil
	}
	copyJob := *job
	copyJob.SourceIDs = append([]string(nil), job.SourceIDs...)
	copyJob.Sources = make(map[string]*SyncSourceProgress, len(job.Sources))
	for k, v := range job.Sources {
		if v == nil {
			continue
		}
		cp := *v
		if v.Diff != nil {
			d := *v.Diff
			cp.Diff = &d
		}
		copyJob.Sources[k] = &cp
	}
	return &copyJob
}

func newSyncJob(trigger, scope string, sourceIDs []string) *SyncJob {
	now := time.Now().UTC()
	job := &SyncJob{
		ID:        newID(),
		Trigger:   trigger,
		Scope:     scope,
		Status:    "running",
		SourceIDs: append([]string(nil), sourceIDs...),
		Sources:   make(map[string]*SyncSourceProgress, len(sourceIDs)),
		Total:     len(sourceIDs),
		StartedAt: now,
		UpdatedAt: now,
	}
	for _, id := range sourceIDs {
		name := id
		if src, ok := rulesource.SourceByID(id); ok {
			name = src.Name
		}
		job.Sources[id] = &SyncSourceProgress{
			SourceID: id,
			Name:     name,
			Status:   "queued",
			Stage:    "queued",
		}
	}
	return job
}

func (s *Server) registerSyncJobLocked(job *SyncJob) {
	if s.syncJobs.jobs == nil {
		s.syncJobs.jobs = make(map[string]*SyncJob)
	}
	if s.syncJobs.activeIDs == nil {
		s.syncJobs.activeIDs = make(map[string]bool)
	}
	s.syncJobs.jobs[job.ID] = job
	s.syncJobs.order = append(s.syncJobs.order, job.ID)
	s.syncJobs.activeIDs[job.ID] = true
	if job.Trigger == "sync_all" {
		s.syncJobs.activeSyncAllID = job.ID
	}
	for len(s.syncJobs.order) > maxSyncJobHistory {
		evictIdx := -1
		for i, id := range s.syncJobs.order {
			if !s.syncJobs.activeIDs[id] {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			break
		}
		evict := s.syncJobs.order[evictIdx]
		s.syncJobs.order = append(s.syncJobs.order[:evictIdx], s.syncJobs.order[evictIdx+1:]...)
		delete(s.syncJobs.jobs, evict)
	}
}

func (s *Server) createSyncJob(trigger, scope string, sourceIDs []string) *SyncJob {
	job := newSyncJob(trigger, scope, sourceIDs)
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	s.registerSyncJobLocked(job)
	return cloneSyncJob(job)
}

func (s *Server) claimOrCreateSyncAllJob(scope string, sourceIDs []string) (*SyncJob, bool) {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	if s.syncJobs.activeSyncAllID != "" && s.syncJobs.jobs != nil {
		if existing := s.syncJobs.jobs[s.syncJobs.activeSyncAllID]; existing != nil && existing.Status == "running" {
			return cloneSyncJob(existing), true
		}
	}
	job := newSyncJob("sync_all", scope, sourceIDs)
	s.registerSyncJobLocked(job)
	return cloneSyncJob(job), false
}

func (s *Server) activeSyncJob() *SyncJob {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	if s.syncJobs.jobs == nil {
		return nil
	}
	if s.syncJobs.activeSyncAllID != "" {
		if job := s.syncJobs.jobs[s.syncJobs.activeSyncAllID]; job != nil && job.Status == "running" {
			return cloneSyncJob(job)
		}
	}
	for i := len(s.syncJobs.order) - 1; i >= 0; i-- {
		id := s.syncJobs.order[i]
		if !s.syncJobs.activeIDs[id] {
			continue
		}
		if job := s.syncJobs.jobs[id]; job != nil && job.Status == "running" {
			return cloneSyncJob(job)
		}
	}
	return nil
}

func (s *Server) activeSyncJobs() []*SyncJob {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	var active []*SyncJob
	for i := len(s.syncJobs.order) - 1; i >= 0; i-- {
		id := s.syncJobs.order[i]
		if !s.syncJobs.activeIDs[id] {
			continue
		}
		if job := s.syncJobs.jobs[id]; job != nil && job.Status == "running" {
			active = append(active, cloneSyncJob(job))
		}
	}
	return active
}

func (s *Server) latestSyncJob() *SyncJob {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	for i := len(s.syncJobs.order) - 1; i >= 0; i-- {
		if job := s.syncJobs.jobs[s.syncJobs.order[i]]; job != nil {
			return cloneSyncJob(job)
		}
	}
	return nil
}

func (s *Server) getSyncJob(id string) *SyncJob {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	if s.syncJobs.jobs == nil {
		return nil
	}
	return cloneSyncJob(s.syncJobs.jobs[id])
}

func (s *Server) activeJobForSource(sourceID string) string {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	for i := len(s.syncJobs.order) - 1; i >= 0; i-- {
		job := s.syncJobs.jobs[s.syncJobs.order[i]]
		if job == nil || job.Status != "running" {
			continue
		}
		if progress, ok := job.Sources[sourceID]; ok && (progress.Status == "running" || progress.Status == "queued") {
			return job.ID
		}
	}
	return ""
}

func (s *Server) setSyncSourceStage(sourceID, stage string) {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	now := time.Now().UTC()
	for _, job := range s.syncJobs.jobs {
		if job == nil || job.Status != "running" {
			continue
		}
		progress, ok := job.Sources[sourceID]
		if !ok || (progress.Status != "queued" && progress.Status != "running") {
			continue
		}
		if progress.StartedAt == nil {
			started := now
			progress.StartedAt = &started
		}
		progress.Status = "running"
		progress.Stage = stage
		job.UpdatedAt = now
	}
}

func (s *Server) completeSyncJobSource(jobID, sourceID string, status ruleSourceStatus, errMsg string) {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	job := s.syncJobs.jobs[jobID]
	if job == nil {
		return
	}
	progress, ok := job.Sources[sourceID]
	if !ok {
		return
	}
	now := time.Now().UTC()
	if progress.StartedAt == nil {
		started := now
		progress.StartedAt = &started
	}
	progress.FinishedAt = &now
	if errMsg == "" && status.Status == "failed" {
		errMsg = status.Error
	}
	if errMsg != "" {
		progress.Status = "failed"
		progress.Stage = "failed"
		progress.Error = errMsg
	} else {
		progress.Status = "ready"
		progress.Stage = "done"
		progress.Error = ""
	}
	progress.Diff = buildSyncSourceDiff(status)
	s.recomputeSyncJobTotalsLocked(job, now)
}

func (s *Server) recomputeSyncJobTotalsLocked(job *SyncJob, now time.Time) {
	done, succeeded, failed := 0, 0, 0
	for _, p := range job.Sources {
		switch p.Status {
		case "ready":
			done++
			succeeded++
		case "failed":
			done++
			failed++
		}
	}
	job.Done = done
	job.Succeeded = succeeded
	job.Failed = failed
	job.UpdatedAt = now
	if done >= job.Total {
		finished := now
		job.FinishedAt = &finished
		if failed > 0 {
			job.Status = "completed_with_errors"
		} else {
			job.Status = "completed"
		}
		delete(s.syncJobs.activeIDs, job.ID)
		if s.syncJobs.activeSyncAllID == job.ID {
			s.syncJobs.activeSyncAllID = ""
		}
	}
}

func buildSyncSourceDiff(status ruleSourceStatus) *syncSourceDiff {
	diff := &syncSourceDiff{
		Revision:   status.Revision,
		SnapshotID: status.IRSnapshot,
		Added:      status.Stats.Added,
		Updated:    status.Stats.Updated,
		Removed:    status.Stats.Retired,
		Unchanged:  status.Stats.Unchanged,
		PreservedLocalEdits: status.Stats.Preserved,
	}
	if status.Incremental != nil {
		if diff.SnapshotID == "" {
			diff.SnapshotID = status.Incremental.SnapshotID
		}
		if st := status.Incremental.Result.Stats; st != nil {
			diff.Added = st.Added
			diff.Updated = st.Modified
			diff.Removed = st.Removed
			diff.Unchanged = st.Unchanged
			if st.LocalPreserved > diff.PreservedLocalEdits {
				diff.PreservedLocalEdits = st.LocalPreserved
			}
			diff.Conflicts = st.Rejected
		} else if files := status.Incremental.Result.Files; files != nil {
			diff.Added = files.Added
			diff.Updated = files.Modified
			diff.Removed = files.Deleted
			diff.Unchanged = files.RecordsReused
		}
		for _, counts := range status.Incremental.Result.Sources {
			diff.IREquivalent += counts["equivalent"]
			diff.IRRetained += counts["retained"]
			diff.Conflicts += counts["rejected"]
		}
		if status.Incremental.Outcome == "conflict" && diff.Conflicts == 0 {
			diff.Conflicts = 1
		}
	}
	return diff
}

func (s *Server) serverBaseContext() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

func (s *Server) claimSourceStart(ctx context.Context, id string) (alreadyRunning bool, err error) {
	s.sourceMu.Lock()
	defer s.sourceMu.Unlock()
	if s.sourceRunning == nil {
		s.sourceRunning = make(map[string]bool)
	}
	if s.sourceRunning[id] {
		return true, nil
	}
	result, err := s.db.Exec(ctx, `UPDATE rule_sources SET status='updating',error='',update_token=$2,updated_at=now()
		WHERE id=$1 AND status<>'updating'`, id, newID())
	if err != nil {
		return false, err
	}
	if result.RowsAffected() == 0 {
		return true, nil
	}
	s.sourceRunning[id] = true
	return false, nil
}

func (s *Server) syncAllRuleSources(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Scope     string   `json:"scope"`
		SourceIDs []string `json:"source_ids"`
	}
	if err := decodeOptionalJSON(w, r, &request); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	scope := strings.ToLower(strings.TrimSpace(request.Scope))
	var targets []string
	if len(request.SourceIDs) > 0 {
		seen := make(map[string]bool, len(request.SourceIDs))
		for _, id := range request.SourceIDs {
			id = strings.TrimSpace(id)
			if _, ok := rulesource.SourceByID(id); !ok {
				writeError(w, http.StatusBadRequest, "unknown rule source: "+id)
				return
			}
			if !seen[id] {
				seen[id] = true
				targets = append(targets, id)
			}
		}
		if scope == "" {
			scope = "custom"
		}
	} else {
		switch scope {
		case "", "http":
			scope = "http"
			targets = []string{rulesource.FingersID, rulesource.WappalyzerID}
		case "all":
			targets = []string{rulesource.FingersID, rulesource.WappalyzerID, rulesource.NucleiID}
		default:
			writeError(w, http.StatusBadRequest, "scope must be http or all")
			return
		}
	}
	job, alreadyRunning := s.claimOrCreateSyncAllJob(scope, targets)
	if alreadyRunning {
		writeJSON(w, http.StatusAccepted, map[string]any{"job": job, "already_running": true})
		return
	}
	go s.runSyncAllJob(job.ID, targets)
	writeJSON(w, http.StatusAccepted, map[string]any{"job": job, "already_running": false})
}

func (s *Server) runSyncAllJob(jobID string, targets []string) {
	ctx := s.serverBaseContext()
	for _, id := range targets {
		if ctx.Err() != nil {
			s.completeSyncJobSource(jobID, id, ruleSourceStatus{ID: id, Status: "failed"}, ctx.Err().Error())
			continue
		}
		already, err := s.claimSourceStart(ctx, id)
		if err != nil {
			s.completeSyncJobSource(jobID, id, ruleSourceStatus{ID: id, Status: "failed"}, err.Error())
			continue
		}
		if already {
			s.setSyncJobSourceRunning(jobID, id, s.currentSourceStage(id, "fetching"))
			if err := s.waitForRunningSource(ctx, id); err != nil {
				s.completeSyncJobSource(jobID, id, ruleSourceStatus{ID: id, Status: "failed"}, err.Error())
				continue
			}
		} else {
			s.setSyncSourceStage(id, "fetching")
			s.runRuleSourceUpdate(id)
		}
		status, loadErr := s.loadRuleSource(ctx, id)
		errMsg := ""
		if loadErr != nil {
			errMsg = loadErr.Error()
		} else if status.Status == "failed" {
			errMsg = status.Error
		}
		s.completeSyncJobSource(jobID, id, status, errMsg)
	}
}

func (s *Server) waitForRunningSource(ctx context.Context, id string) error {
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(sourceUpdateTimeout)
	defer deadline.Stop()
	for {
		s.sourceMu.Lock()
		running := s.sourceRunning[id]
		s.sourceMu.Unlock()
		if !running {
			var dbStatus string
			if err := s.db.QueryRow(ctx, `SELECT status FROM rule_sources WHERE id=$1`, id).Scan(&dbStatus); err != nil || dbStatus != "updating" {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("timed out waiting for active source sync")
		case <-ticker.C:
		}
	}
}

func (s *Server) runTrackedSourceUpdate(jobID, id string) {
	s.setSyncSourceStage(id, "fetching")
	s.runRuleSourceUpdate(id)
	ctx := s.serverBaseContext()
	status, err := s.loadRuleSource(ctx, id)
	errMsg := ""
	if err != nil {
		errMsg = err.Error()
	} else if status.Status == "failed" {
		errMsg = status.Error
	}
	s.completeSyncJobSource(jobID, id, status, errMsg)
}

func (s *Server) getSyncStatus(w http.ResponseWriter, r *http.Request) {
	s.sourceMu.Lock()
	running := make([]string, 0, len(s.sourceRunning))
	for id, active := range s.sourceRunning {
		if active {
			running = append(running, id)
		}
	}
	s.sourceMu.Unlock()
	sort.Strings(running)
	writeJSON(w, http.StatusOK, map[string]any{
		"active_job":      s.activeSyncJob(),
		"active_jobs":     s.activeSyncJobs(),
		"latest_job":      s.latestSyncJob(),
		"running_sources": running,
	})
}

func (s *Server) setSyncJobSourceRunning(jobID, sourceID, stage string) {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	job := s.syncJobs.jobs[jobID]
	if job == nil || job.Status != "running" {
		return
	}
	progress, ok := job.Sources[sourceID]
	if !ok || (progress.Status != "queued" && progress.Status != "running") {
		return
	}
	now := time.Now().UTC()
	if progress.StartedAt == nil {
		started := now
		progress.StartedAt = &started
	}
	progress.Status = "running"
	progress.Stage = stage
	job.UpdatedAt = now
}

func (s *Server) currentSourceStage(sourceID, fallback string) string {
	s.syncJobs.mu.Lock()
	defer s.syncJobs.mu.Unlock()
	for i := len(s.syncJobs.order) - 1; i >= 0; i-- {
		job := s.syncJobs.jobs[s.syncJobs.order[i]]
		if job == nil || job.Status != "running" {
			continue
		}
		if p, ok := job.Sources[sourceID]; ok && p.Status == "running" && p.Stage != "" {
			return p.Stage
		}
	}
	return fallback
}

func (s *Server) getSyncJobHandler(w http.ResponseWriter, r *http.Request) {
	job := s.getSyncJob(r.PathValue("id"))
	if job == nil {
		writeError(w, http.StatusNotFound, "sync job not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	err := decodeJSON(w, r, dst)
	if err != nil && strings.Contains(err.Error(), "request body must not be empty") {
		return nil
	}
	return err
}
