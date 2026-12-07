package control

import (
	"bytes"
	"context"
	"errors"
	"image"
	"image/png"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5"
	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

const webScreenshotSchema = `
CREATE TABLE IF NOT EXISTS http_screenshots (
 id text PRIMARY KEY,
 run_id text NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
 parent_observation_id text NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
 task_id text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
 attempt_no integer NOT NULL,
 png bytea NOT NULL CHECK(octet_length(png)>0 AND octet_length(png)<=786432),
 thumbnail bytea NOT NULL,
 width integer NOT NULL CHECK(width BETWEEN 1 AND 1920),
 height integer NOT NULL CHECK(height BETWEEN 1 AND 1080),
 sha256 text NOT NULL,
	media_type text NOT NULL DEFAULT 'image/png',
	dhash text NOT NULL DEFAULT '',
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(task_id,attempt_no,parent_observation_id)
);
ALTER TABLE http_screenshots ADD COLUMN IF NOT EXISTS media_type text NOT NULL DEFAULT 'image/png';
ALTER TABLE http_screenshots ADD COLUMN IF NOT EXISTS dhash text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS http_screenshots_run_sha256_idx ON http_screenshots(run_id,sha256);
`

func validateScreenshotPNG(s *webevidence.BrowserScreenshot) (image.Image, error) {
	return renderimage.DecodeScreenshot(s)
}

func screenshotThumbnail(source image.Image) ([]byte, error) {
	b := source.Bounds()
	w := min(240, b.Dx())
	h := max(1, b.Dy()*w/b.Dx())
	thumbnail := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			thumbnail.Set(x, y, source.At(b.Min.X+x*b.Dx()/w, b.Min.Y+y*b.Dy()/h))
		}
	}
	var out bytes.Buffer
	err := png.Encode(&out, thumbnail)
	return out.Bytes(), err
}

// Caller holds the ordinary live run/task/attempt fence and immutable parent
// binding. Invalid worker images become screenshot-only partial outcomes.
func storeBrowserScreenshot(ctx context.Context, tx pgx.Tx, taskID string, attempt int, p webevidence.BrowserAssignment, s *webevidence.BrowserScreenshot) (*webevidence.ScreenshotMetadata, error) {
	metadata := &webevidence.ScreenshotMetadata{WebStage: webevidence.WebStage{State: "partial", StopReason: "screenshot-missing"}}
	if s == nil {
		return metadata, nil
	}
	metadata.WebStage = s.WebStage
	if s.ReferenceOnly && len(s.PNG) == 0 {
		found, err := loadScreenshotReference(ctx, tx, taskID, s)
		if err != nil {
			return nil, err
		}
		if !found {
			s.SHA256 = ""
			s.State = "partial"
			s.StopReason = "screenshot-reference-missing"
			s.Error = "durable screenshot reference is unavailable"
			metadata.WebStage = s.WebStage
			return metadata, nil
		}
	}
	if len(s.PNG) == 0 {
		s.SHA256 = ""
		metadata.State = "partial"
		if metadata.StopReason == "" {
			metadata.StopReason = "screenshot-missing"
		}
		s.State, s.StopReason = metadata.State, metadata.StopReason
		return metadata, nil
	}
	if s.State != "complete" || s.Error != "" {
		metadata.State = "partial"
		s.State = "partial"
		if metadata.StopReason == "" {
			metadata.StopReason = "screenshot-partial"
		}
		s.StopReason = metadata.StopReason
	}
	decoded, err := validateScreenshotPNG(s)
	if err != nil {
		s.PNG = nil
		s.SHA256 = ""
		s.State = "partial"
		s.Error = err.Error()
		s.StopReason = "invalid-screenshot"
		metadata.WebStage = s.WebStage
		return metadata, nil
	}
	thumbnail, err := screenshotThumbnail(decoded)
	if err != nil {
		return nil, err
	}
	var runID string
	if err = tx.QueryRow(ctx, `SELECT run_id FROM tasks WHERE id=$1`, taskID).Scan(&runID); err != nil {
		return nil, err
	}
	id := newID()
	err = tx.QueryRow(ctx, `INSERT INTO http_screenshots(id,run_id,parent_observation_id,task_id,attempt_no,png,thumbnail,width,height,sha256,media_type,dhash) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) ON CONFLICT(task_id,attempt_no,parent_observation_id) DO UPDATE SET sha256=http_screenshots.sha256 RETURNING id`, id, runID, p.BrowserParent.ObservationID, taskID, attempt, s.PNG, thumbnail, s.Width, s.Height, s.SHA256, s.MediaType, s.DHash).Scan(&id)
	if err != nil {
		return nil, err
	}
	metadata.ID, metadata.Width, metadata.Height, metadata.SHA256, metadata.Bytes = id, s.Width, s.Height, s.SHA256, len(s.PNG)
	metadata.MediaType, metadata.DHash = s.MediaType, s.DHash
	s.PNG = nil
	return metadata, nil
}

func (s *Server) getObservationScreenshot(w http.ResponseWriter, r *http.Request) {
	var data []byte
	var digest, mediaType string
	err := s.db.QueryRow(r.Context(), `SELECT CASE WHEN $2 THEN ss.thumbnail ELSE ss.png END,ss.sha256,CASE WHEN $2 THEN 'image/png' ELSE ss.media_type END FROM assets a JOIN tasks t ON t.id=a.task_id JOIN http_screenshots ss ON ss.task_id=t.id AND ss.attempt_no=a.attempt_no JOIN tasks p ON p.id=t.payload->>'source_task_id' WHERE a.id=$1 AND t.state='completed' AND t.accepted_attempt_no=a.attempt_no AND p.state='completed' AND p.accepted_attempt_no=(t.payload->>'source_attempt_no')::int AND p.completion_id=t.payload->>'source_completion_id' AND ss.parent_observation_id=t.payload->'browser_parent'->>'observation_id'`, r.PathValue("id"), r.URL.Query().Get("thumbnail") == "true").Scan(&data, &digest, &mediaType)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, 404, "截图不存在或尚未完成")
		return
	}
	if err != nil {
		writeError(w, 500, "读取截图失败")
		return
	}
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	_, _ = w.Write(data)
}
