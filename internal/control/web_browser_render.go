package control

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/webevidence"
)

// A cluster cannot confer authority from another task/run/attempt. The current
// assignment is fenced normally; additionally bind the source to an immutable
// sibling HTTP observation under this exact accepted parent completion.
func validateRenderSource(ctx context.Context, tx pgx.Tx, p webevidence.BrowserAssignment, b webevidence.BrowserResult) error {
	s := b.RenderSource
	if s == nil {
		return nil
	}
	if s.ID == "" || s.ID == b.ID || s.Parent.TaskID != p.BrowserParent.TaskID || s.Parent.AttemptNo != p.BrowserParent.AttemptNo || s.Parent.CompletionID != p.BrowserParent.CompletionID || p.BrowserSeed == nil || s.BodySHA256 != p.BrowserSeed.BodySHA256 || len(s.StructureSimHash) != 16 || b.Requests != 0 || len(b.Attempts) != 0 {
		return errors.New("invalid render reuse source scope")
	}
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT a.observation FROM assets a JOIN tasks t ON t.id=a.task_id WHERE a.id=$1 AND a.task_id=$2 AND a.attempt_no=$3 AND t.state='completed' AND t.accepted_attempt_no=$3 AND t.completion_id=$4`, s.Parent.ObservationID, s.Parent.TaskID, s.Parent.AttemptNo, s.Parent.CompletionID).Scan(&raw)
	if err != nil {
		return err
	}
	if webevidence.SHA256(raw) != s.Parent.ObservationSHA256 {
		return errors.New("render reuse source observation changed")
	}
	var observation Observation
	var evidence struct {
		Probe webevidence.ProbeResult `json:"probe"`
	}
	if json.Unmarshal(raw, &observation) != nil || json.Unmarshal([]byte(observation.Evidence), &evidence) != nil || evidence.Probe.Response.BodySHA256 != s.BodySHA256 {
		return errors.New("render reuse source body mismatch")
	}
	return nil
}
