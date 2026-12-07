package control

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/webevidence"
)

// A cluster cannot confer authority from another task/run/attempt. The current
// assignment is fenced normally; additionally bind the source to an immutable
// sibling HTTP observation and renderer lease in this accepted run scope.
func validateRenderSource(ctx context.Context, tx pgx.Tx, p webevidence.BrowserAssignment, b webevidence.BrowserResult) error {
	s := b.RenderSource
	if s == nil {
		return nil
	}
	if s.ID == "" || s.ID == b.ID || p.BrowserSeed == nil || s.BodySHA256 != p.BrowserSeed.BodySHA256 || len(s.StructureSimHash) != 16 || b.Requests != 0 || len(b.Attempts) != 0 {
		return errors.New("invalid render reuse source scope")
	}
	if s.Scope == "" && (s.Parent.TaskID != p.BrowserParent.TaskID || s.Parent.AttemptNo != p.BrowserParent.AttemptNo || s.Parent.CompletionID != p.BrowserParent.CompletionID) {
		return errors.New("legacy render reuse crossed parent completion")
	}
	if s.Identity.TaskID == "" || s.Identity.AttemptNo != b.Identity.AttemptNo || s.Identity.RulesRef != b.Identity.RulesRef || s.Identity.SelectionProfileHash != b.Identity.SelectionProfileHash || s.Identity.ManifestHash != b.Identity.ManifestHash {
		return errors.New("render reuse source lease identity mismatch")
	}
	var raw []byte
	var runID string
	parentJSON, _ := json.Marshal(s.Parent)
	err := tx.QueryRow(ctx, `SELECT a.observation,a.run_id FROM assets a JOIN tasks t ON t.id=a.task_id JOIN tasks current_task ON current_task.id=$5 AND current_task.run_id=a.run_id JOIN tasks source_child ON source_child.id=$6 AND source_child.run_id=a.run_id AND source_child.attempt_no=$7 AND source_child.type='http' AND source_child.payload->>'phase'='browser' AND source_child.payload->'browser_parent'=$8::jsonb AND source_child.worker_id IS NOT DISTINCT FROM current_task.worker_id AND source_child.session_id IS NOT DISTINCT FROM current_task.session_id WHERE a.id=$1 AND a.task_id=$2 AND a.attempt_no=$3 AND t.state='completed' AND t.accepted_attempt_no=$3 AND t.completion_id=$4 AND ((source_child.state='leased' AND source_child.lease_until>now()) OR (source_child.state='completed' AND source_child.accepted_attempt_no=$7))`, s.Parent.ObservationID, s.Parent.TaskID, s.Parent.AttemptNo, s.Parent.CompletionID, b.Identity.TaskID, s.Identity.TaskID, s.Identity.AttemptNo, parentJSON).Scan(&raw, &runID)
	if err != nil {
		return err
	}
	if s.Scope != "" && s.Scope != runID {
		return errors.New("render reuse crossed run scope")
	}
	if webevidence.SHA256(raw) != s.Parent.ObservationSHA256 {
		return errors.New("render reuse source observation changed")
	}
	var observation Observation
	var evidence struct {
		Probe webevidence.ProbeResult `json:"probe"`
	}
	if json.Unmarshal(raw, &observation) != nil || json.Unmarshal([]byte(observation.Evidence), &evidence) != nil || evidence.Probe.Response.BodySHA256 != s.BodySHA256 || evidence.Probe.Identity != s.Parent.Identity || evidence.Probe.CFFSHA256 != p.BrowserCFFSHA256 {
		return errors.New("render reuse source body mismatch")
	}
	return validateBrowserDocumentURL(evidence.Probe.Response.URL, b.FinalURL, strings.HasPrefix(evidence.Probe.Response.URL, "https://"))
}
