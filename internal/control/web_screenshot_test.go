package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"image/png"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"scanplatform/internal/renderimage"
	"scanplatform/internal/webevidence"
)

func rendererArtifact(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "validation", "obscura", name+".png"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestScreenshotRendererArtifacts(t *testing.T) {
	for _, name := range []string{"chrome-static", "chrome-js", "obscura-static", "obscura-js"} {
		t.Run(name, func(t *testing.T) {
			data := rendererArtifact(t, name)
			s := webevidence.BrowserScreenshot{PNG: data, Width: 1280, Height: 720, SHA256: webevidence.SHA256(data)}
			img, err := validateScreenshotPNG(&s)
			if err != nil {
				t.Fatal(err)
			}
			thumb, err := screenshotThumbnail(img)
			if err != nil {
				t.Fatal(err)
			}
			config, err := png.DecodeConfig(bytes.NewReader(thumb))
			if err != nil || config.Width != 240 || config.Height != 135 {
				t.Fatalf("invalid thumbnail: %+v %v", config, err)
			}
			s.PNG = s.PNG[:len(s.PNG)-16]
			if _, err := validateScreenshotPNG(&s); err == nil {
				t.Fatal("truncated artifact accepted")
			}
		})
	}
}

func TestPostgresScreenshotArtifactServing(t *testing.T) {
	for _, webp := range []bool{false, true} {
		name := "png"
		if webp {
			name = "webp"
		}
		t.Run(name, func(t *testing.T) { testScreenshotArtifactServing(t, webp) })
	}
}

func testScreenshotArtifactServing(t *testing.T, webp bool) {
	s, h := newPolicyTestServer(t, "obscura_screenshot")
	ctx := context.Background()
	query := func(sql string) {
		t.Helper()
		if _, err := s.db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	query(`INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('shot','shot','[]','{http}','completed','{}')`)
	query(`INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id) VALUES('parent','shot','http','{}','completed','parent',1,1,'parent-completion'),('child','shot','http','{"source_task_id":"parent","source_attempt_no":1,"source_completion_id":"parent-completion","browser_parent":{"observation_id":"parent-asset"}}','completed','child',1,1,'child-completion')`)
	query(`INSERT INTO assets(id,run_id,task_id,attempt_no,batch_seq,item_index,observation) VALUES('parent-asset','shot','parent',1,0,0,'{}'),('child-asset','shot','child',1,0,0,'{}')`)
	data := rendererArtifact(t, "obscura-js")
	width, height, mediaType := 1280, 720, "image/png"
	if webp {
		data, _ = base64.StdEncoding.DecodeString("UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA")
		width, height, mediaType = 1, 1, "image/webp"
	}
	assignment := webevidence.BrowserAssignment{BrowserParent: webevidence.BrowserParentIdentity{ObservationID: "parent-asset"}}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	id := ""
	for i := 0; i < 3; i++ {
		shot := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "complete"}, PNG: data, Width: width, Height: height, MediaType: mediaType, SHA256: webevidence.SHA256(data)}
		if i == 2 {
			shot.PNG = nil
			shot.ReferenceOnly = true
		}
		metadata, err := storeBrowserScreenshot(ctx, tx, "child", 1, assignment, shot)
		if err != nil {
			t.Fatal(err)
		}
		if metadata.State != "complete" || metadata.Bytes != len(data) || len(shot.PNG) != 0 {
			t.Fatal("artifact storage changed IPC semantics")
		}
		if id != "" && id != metadata.ID {
			t.Fatal("repeated batch duplicated screenshot")
		}
		id = metadata.ID
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	var stored int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM http_screenshots WHERE run_id='shot' AND png IS NOT NULL`).Scan(&stored); err != nil || stored != 1 {
		t.Fatal("legacy image storage/idempotency changed", stored, err)
	}
	for _, test := range []struct {
		query, token string
		want         int
	}{{"", "", 401}, {"", "admin-policy", 200}, {"?thumbnail=true", "admin-policy", 200}} {
		request := httptest.NewRequest("GET", "/api/observations/child-asset/screenshot"+test.query, nil)
		if test.token != "" {
			request.Header.Set("Authorization", "Bearer "+test.token)
		}
		response := httptest.NewRecorder()
		h.ServeHTTP(response, request)
		if response.Code != test.want {
			t.Fatalf("image HTTP=%d want=%d body=%s", response.Code, test.want, response.Body.String())
		}
		if test.want == 200 {
			wantType := mediaType
			if test.query != "" {
				wantType = "image/png"
			}
			if response.Header().Get("Content-Type") != wantType || response.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatal("protected image MIME contract changed")
			}
			if _, err := renderimage.DecodeScreenshot(&webevidence.BrowserScreenshot{PNG: response.Body.Bytes(), MediaType: wantType}); err != nil {
				t.Fatal(err)
			}
		}
	}
	query(`INSERT INTO runs(id,name,targets,modes,status,rules_snapshot) VALUES('other-shot','other','[]','{http}','completed','{}'); INSERT INTO tasks(id,run_id,type,payload,state,derived_key,attempt_no,accepted_attempt_no,completion_id) VALUES('other-child','other-shot','http','{}','completed','other-child',1,1,'other-completion')`)
	otherTx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer otherTx.Rollback(ctx)
	other := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "complete"}, SHA256: webevidence.SHA256(data), ReferenceOnly: true}
	metadata, err := storeBrowserScreenshot(ctx, otherTx, "other-child", 1, assignment, other)
	if err != nil || metadata.State != "partial" || metadata.StopReason != "screenshot-reference-missing" {
		t.Fatal("image reference crossed run scope", metadata, err)
	}
	query(`UPDATE tasks SET accepted_attempt_no=2 WHERE id='parent'`)
	request := httptest.NewRequest("GET", "/api/observations/child-asset/screenshot", nil)
	request.Header.Set("Authorization", "Bearer admin-policy")
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != 404 {
		t.Fatal("stale parent screenshot remained visible")
	}
	refTx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer refTx.Rollback(ctx)
	ref := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "complete"}, SHA256: webevidence.SHA256(data), ReferenceOnly: true}
	metadata, err = storeBrowserScreenshot(ctx, refTx, "child", 1, assignment, ref)
	if err != nil || metadata.State != "partial" || metadata.StopReason != "screenshot-reference-missing" {
		t.Fatal("stale parent authorized a new screenshot reference", metadata, err)
	}
}
