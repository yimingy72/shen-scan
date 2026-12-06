package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestScreenshotUploadReferencesAfterControlCompletion(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python fixture unavailable")
	}
	img := image.NewRGBA(image.Rect(0, 0, 1280, 720))
	for y := 0; y < 720; y++ {
		for x := 0; x < 1280; x++ {
			img.SetRGBA(x, y, color.RGBA{R: byte(x / 16), G: byte(y / 16), B: 91, A: 255})
		}
	}
	var pngBytes bytes.Buffer
	if err := png.Encode(&pngBytes, img); err != nil {
		t.Fatal(err)
	}
	digest := webevidence.SHA256(pngBytes.Bytes())
	helper := filepath.Join(t.TempDir(), "browser-fixture")
	program := `#!` + python + `
import sys,json
if '--capabilities' in sys.argv:
    print(json.dumps({'js_dom_runtime':{'engine':'chrome','ready':True},'screenshot_runtime':{'engine':'chrome','ready':True}}));sys.exit(0)
source=None
for line in sys.stdin:
    p=json.loads(line)
    result={k:p[k] for k in ['id','protocol','profile','identity','parent','cff_sha256']}
    result.update(requests=0,complete=True,engine='fixture',browser_version='fixture',js_dom={'state':'disabled'},screenshot={'state':'complete','png':` + fmt.Sprintf("%q", base64.StdEncoding.EncodeToString(pngBytes.Bytes())) + `,'width':1280,'height':720,'sha256':` + fmt.Sprintf("%q", digest) + `,'media_type':'image/png'})
    if source is None:
        source={'scope':p['render_scope'],'id':p['id'],'identity':p['identity'],'parent':p['parent'],'body_sha256':p['seed']['body_sha256'],'structure_simhash':'0123456789abcdef'}
    else: result['render_source']=source
    print(json.dumps(result),flush=True)
`
	if err := os.WriteFile(helper, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEB_PROBE_BINARY", helper)
	t.Setenv("WEB_SCREENSHOT_ENGINE", "chrome")
	var mu sync.Mutex
	uploaded, refs, completed := 0, 0, 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/batches") {
			var batch struct {
				Items []Observation `json:"items"`
			}
			if err := json.NewDecoder(r.Body).Decode(&batch); err != nil {
				t.Error(err)
			}
			for _, obs := range batch.Items {
				var evidence struct {
					Browser webevidence.BrowserResult `json:"browser"`
				}
				if err := json.Unmarshal([]byte(obs.Evidence), &evidence); err != nil {
					t.Error(err)
				}
				shot := evidence.Browser.Screenshot
				if shot == nil {
					t.Error("missing screenshot")
					continue
				}
				mu.Lock()
				uploaded += len(shot.PNG)
				if shot.ReferenceOnly {
					refs++
				}
				mu.Unlock()
			}
		} else if strings.HasSuffix(r.URL.Path, "/complete") {
			mu.Lock()
			completed++
			mu.Unlock()
		} else {
			t.Errorf("unexpected Control endpoint: %s", r.URL.Path)
		}
		fmt.Fprint(w, `{"accepted":true,"completed":true}`)
	}))
	defer server.Close()
	a, err := New(Config{ControlURL: server.URL, JoinToken: "fixture", InstanceID: "upload", SessionID: "upload-session", Hostname: "fixture", AllowPrivateTargets: true})
	if err != nil {
		t.Fatal(err)
	}
	defer a.browser.stop()
	const target = "http://127.0.0.2:18080/"
	body := []byte("<html><h1>Static fixture</h1></html>")
	for i := 0; i < 8; i++ {
		seed := &webevidence.Response{URL: target, StatusCode: 200, Completeness: "full", Body: body, DecodedBytes: len(body), BodySHA256: webevidence.SHA256(body)}
		p := httpPayload{BrowserAssignment: webevidence.BrowserAssignment{Phase: "browser", WebBrowserProfile: webevidence.BrowserProfile, WebScanOptions: &webevidence.WebScanOptions{Screenshot: true}, BrowserURL: target, BrowserConnectIP: "127.0.0.2", BrowserDeadline: time.Now().Add(time.Minute), BrowserCFFSHA256: webevidence.SHA256(nil), BrowserSeed: seed, BrowserParent: webevidence.BrowserParentIdentity{TaskID: fmt.Sprintf("parent-%d", i), AttemptNo: 1, CompletionID: "completion"}}, Endpoints: []Endpoint{{URL: target, IP: "127.0.0.2"}}}
		payload, _ := json.Marshal(p)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		err := a.executeAndReport(ctx, Task{ID: fmt.Sprintf("shot-%d", i), RunID: "run", Type: "http", AttemptNo: 1, Payload: payload})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if completed != 8 || refs != 7 || uploaded != pngBytes.Len() {
		t.Fatal("image bytes were retransmitted or referenced before completion", completed, refs, uploaded, pngBytes.Len())
	}
	t.Logf("image bytes=%d reference bytes=%d saved=87.5%% Control completions=%d", 8*pngBytes.Len(), uploaded, completed)
}
