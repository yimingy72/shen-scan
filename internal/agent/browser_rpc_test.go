package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"scanplatform/internal/webevidence"
)

func TestBrowserMultiplexedRepliesCancellationAndRestart(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python fixture unavailable")
	}
	path := filepath.Join(t.TempDir(), "helper")
	program := `#!` + python + `
import sys,json,threading,time
lock=threading.Lock()
def reply(p):
    time.sleep(20 if p['id']=='hang' else .02*(10-int(p['id'].split('-')[-1])))
    with lock: print(json.dumps({'id':p['id'],'identity':p.get('identity')}),flush=True)
for line in sys.stdin: threading.Thread(target=reply,args=(json.loads(line),),daemon=True).start()
`
	if err := os.WriteFile(path, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{ControlURL: "http://127.0.0.1:1", JoinToken: "test", InstanceID: "rpc", SessionID: "rpc", Hostname: "rpc", MaxTasks: 4})
	if err != nil {
		t.Fatal(err)
	}
	var p browserProcess
	defer p.stop()
	var wg sync.WaitGroup
	started := time.Now()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("request-%d", i)
			in := webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: id, Identity: webevidence.ExecutionIdentity{TaskID: id, AttemptNo: 2}}}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			raw, err := p.run(ctx, path, in, a.resources)
			var got webevidence.BrowserRequest
			if err != nil || json.Unmarshal(raw, &got) != nil || got.ID != id || got.Identity != in.Identity {
				t.Error("misassociated response", id, string(raw), err)
			}
		}(i)
	}
	wg.Wait()
	if time.Since(started) > time.Second {
		t.Fatal("IPC replies still serialized")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err = p.run(ctx, path, webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "hang"}}, a.resources)
	if err == nil {
		t.Fatal("hung helper did not terminate")
	}
	raw, err := p.run(context.Background(), path, webevidence.BrowserRequest{ProbeRequest: webevidence.ProbeRequest{ID: "restart-9"}}, a.resources)
	if err != nil || !json.Valid(raw) {
		t.Fatal("could not restart helper", err, string(raw))
	}
}

func TestBrowserIPCQueuedCancellation(t *testing.T) {
	var p browserProcess
	p.mu.Lock()
	defer p.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := p.run(ctx, "unused-helper", webevidence.BrowserRequest{}, nil)
	if err != context.DeadlineExceeded || time.Since(started) > time.Second {
		t.Fatal("IPC startup queue ignored cancellation", err)
	}
}
