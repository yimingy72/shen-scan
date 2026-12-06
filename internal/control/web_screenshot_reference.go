package control

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/webevidence"
)

// Wire references reuse only accepted images in this run with a still accepted
// HTTP parent. Every asset retains its own bytes and ordinary task/attempt fence
// in the existing screenshot table; legacy readers keep seeing a complete image.
func loadScreenshotReference(ctx context.Context, tx pgx.Tx, taskID string, s *webevidence.BrowserScreenshot) (bool, error) {
	err := tx.QueryRow(ctx, `SELECT ss.png FROM http_screenshots ss JOIN tasks source_task ON source_task.id=ss.task_id AND source_task.run_id=ss.run_id AND source_task.state='completed' AND source_task.accepted_attempt_no=ss.attempt_no JOIN tasks current_task ON current_task.id=$1 AND current_task.run_id=ss.run_id JOIN tasks parent ON parent.id=source_task.payload->>'source_task_id' AND parent.run_id=ss.run_id AND parent.state='completed' AND parent.accepted_attempt_no=(source_task.payload->>'source_attempt_no')::int AND parent.completion_id=source_task.payload->>'source_completion_id' WHERE ss.sha256=$2 AND ss.parent_observation_id=source_task.payload->'browser_parent'->>'observation_id' ORDER BY ss.created_at LIMIT 1`, taskID, s.SHA256).Scan(&s.PNG)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
