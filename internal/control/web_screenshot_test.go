package control

import (
	"bytes"
	"context"
	"image/png"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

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
	assignment := webevidence.BrowserAssignment{BrowserParent: webevidence.BrowserParentIdentity{ObservationID: "parent-asset"}}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	id := ""
	for i := 0; i < 2; i++ {
		shot := &webevidence.BrowserScreenshot{WebStage: webevidence.WebStage{State: "complete"}, PNG: data, Width: 1280, Height: 720, SHA256: webevidence.SHA256(data)}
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
			if response.Header().Get("Content-Type") != "image/png" || response.Header().Get("Cache-Control") != "private, no-store" {
				t.Fatal("protected PNG contract changed")
			}
			if _, err := png.Decode(bytes.NewReader(response.Body.Bytes())); err != nil {
				t.Fatal(err)
			}
		}
	}
	query(`UPDATE tasks SET accepted_attempt_no=2 WHERE id='parent'`)
	request := httptest.NewRequest("GET", "/api/observations/child-asset/screenshot", nil)
	request.Header.Set("Authorization", "Bearer admin-policy")
	response := httptest.NewRecorder()
	h.ServeHTTP(response, request)
	if response.Code != 404 {
		t.Fatal("stale parent screenshot remained visible")
	}
}
