package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

// Extend the independent review's actual IPC counterexample: errors retain
// partial results only when the frozen profile's proof permits them.
func TestPassiveErrorReplyProof(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		name                                      string
		nilOptions, historical, helperError, keep bool
	}{
		{name: "error-missing", helperError: true},
		{name: "error-bad", helperError: true},
		{name: "error-valid", helperError: true, keep: true},
		{name: "success-missing"},
		{name: "historical-empty", historical: true, helperError: true, keep: true},
		{name: "historical-nil", nilOptions: true, helperError: true, keep: true},
	} {
		t.Run(row.name, func(t *testing.T) {
			binary := filepath.Join(t.TempDir(), "reply-helper")
			script := "#!" + python + "\n" + `import json,sys
if len(sys.argv)>1 and sys.argv[1]=='--capabilities':
 print(json.dumps({'web_scan_options_profile':'independent-web-options-v1','passive_matcher_profile':'http-ir-passive-v1'}));sys.exit(0)
for line in sys.stdin:
 req=json.loads(line); name=req['id']
 reply={'protocol':req['protocol'],'id':name,'bundle':req['expected_bundle'],'execution_profile':req['execution_profile'],'identity':req.get('identity',{}),'sockets_closed':True,'matches':[{'name':'partial-fact','rule_id':'fixture-rule'}],'active':{'completed_rule_ids':['fixture-unit'],'complete':False}}
 if name!='success-missing': reply['error']='fixture helper partial error'
 if name in ('error-valid','error-bad'):
  reply['passive_execution']={'profile':'http-ir-passive-v1','stage_id':('a'*64 if name=='error-valid' else 'bad'),'index_builds':1,'calls':1,'state':'complete'}
 print(json.dumps(reply),flush=True)
`
			if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			t.Setenv("FINGERPRINT_WORKER_BINARY", binary)
			a := &Agent{client: &Client{passiveMatcherProfile: webevidence.PassiveIRProfile}, fingerprints: fingerprintProcess{slot: make(chan struct{}, 1)}}
			t.Cleanup(a.fingerprints.stop)
			input := webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: row.name, ExpectedBundle: fb.EmbeddedBundle, ExecutionProfile: webevidence.FullProfile}
			if !row.nilOptions {
				input.WebScanOptions = &webevidence.WebScanOptions{Passive: true}
				if !row.historical {
					input.WebScanOptions.PassiveMatcherProfile = webevidence.PassiveIRProfile
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			got, err := a.matchProfiledHTTPBundle(ctx, input, "", nil)
			if err == nil {
				t.Fatal("failed reply or proof became success")
			}
			if row.helperError && !strings.Contains(err.Error(), "fixture helper partial error") {
				t.Fatalf("original helper error lost: %v", err)
			}
			if !row.helperError && !strings.Contains(err.Error(), "did not execute the frozen passive matcher profile") {
				t.Fatalf("missing success proof accepted: %v", err)
			}
			if row.keep {
				if len(got.Matches) != 1 || got.Matches[0].Name != "partial-fact" || got.Active == nil || len(got.Active.CompletedRuleIDs) != 1 || got.Active.CompletedRuleIDs[0] != "fixture-unit" {
					t.Fatalf("acceptable partial output lost: %+v", got)
				}
			} else if len(got.Matches) != 0 || got.Active != nil {
				t.Fatalf("unproved output escaped: %+v", got)
			}
		})
	}
}
