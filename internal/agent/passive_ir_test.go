package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

func TestAgentFrozenPassiveIRBridge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	binary := os.Getenv("FINGERPRINT_WORKER_BINARY")
	if binary == "" {
		binary = filepath.Join(t.TempDir(), "fingerprint-worker")
		command := exec.CommandContext(ctx, "go", "build", "-mod=readonly", "-o", binary, ".")
		command.Dir = "../../cmd/fingerprint-worker"
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("build helper: %v %s", err, output)
		}
	}
	t.Setenv("FINGERPRINT_WORKER_BINARY", binary)
	data, err := os.ReadFile("../fingerprintbundle/testdata/baseline-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := fb.Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := p.ManifestHash()
	if err != nil {
		t.Fatal(err)
	}
	var native []struct {
		Rules []struct {
			Patterns struct {
				Body []string `json:"body"`
			} `json:"regexps"`
		} `json:"rule"`
	}
	if err := json.Unmarshal(p.Files["resources/fingers_http.json.gz"].Effective, &native); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	a := &Agent{client: &Client{}, fingerprints: fingerprintProcess{slot: make(chan struct{}, 1)}}
	t.Cleanup(a.fingerprints.stop)
	options := &webevidence.WebScanOptions{Passive: true, FingerprintMode: "fast-v1", PassiveMatcherProfile: webevidence.PassiveIRProfile}
	selection := func() string {
		raw, _ := json.Marshal(options)
		return webevidence.SHA256([]byte(webevidence.FullProfile + "|" + fb.SelectionProfile + "|" + fb.EngineRevision + "|" + string(raw)))
	}
	input := webevidence.MatchRequest{Protocol: webevidence.Protocol, ID: "agent-ir", ExpectedBundle: fb.Digest(data), ExecutionProfile: webevidence.FullProfile, WebScanOptions: options, Identity: webevidence.ExecutionIdentity{ManifestHash: manifest, SelectionProfileHash: selection()}, Response: webevidence.Response{URL: "http://fixture.invalid/", StatusCode: 200, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{}, Body: []byte(native[0].Rules[0].Patterns.Body[0])}}
	resolve := func(context.Context) (string, error) { return file, nil }
	unverified, proofErr := acceptPassiveExecution(input, webevidence.MatchResult{Matches: []webevidence.Match{{Name: "unverified"}}, Active: &webevidence.ActiveResult{CompletedRuleIDs: []string{"unverified"}}})
	if proofErr == nil || len(unverified.Matches) != 0 || unverified.Active != nil {
		t.Fatal("unverified helper output leaked into a new-profile checkpoint")
	}
	if _, err := a.matchProfiledHTTPBundle(ctx, input, fb.Schema, resolve); err == nil || a.fingerprints.cmd != nil {
		t.Fatal("missing capability silently selected the old helper path")
	}
	a.client.passiveMatcherProfile = discoverPassiveMatcherProfileWith(func(binary, argument string) ([]byte, error) { return runHelperCapabilities(ctx, binary, argument) })
	if a.client.passiveMatcherProfile != webevidence.PassiveIRProfile {
		t.Fatal("normal helper capability was not discovered")
	}
	options.PassiveMatcherProfile = ""
	input.Identity.SelectionProfileHash = selection()
	old, err := a.matchProfiledHTTPBundle(ctx, input, fb.Schema, resolve)
	if err != nil || old.Passive != nil {
		t.Fatalf("historical profile changed: %v %+v", err, old)
	}
	pid := a.fingerprints.cmd.Process.Pid
	options.PassiveMatcherProfile = webevidence.PassiveIRProfile
	input.Identity.SelectionProfileHash = selection()
	first, err := a.matchProfiledHTTPBundle(ctx, input, fb.Schema, resolve)
	if err != nil || first.Passive == nil || first.Passive.Calls != 1 || len(first.Passive.Bindings) != 1 || !reflect.DeepEqual(first.Matches, old.Matches) {
		t.Fatalf("normal Agent IPC did not use IR: %v %+v", err, first)
	}
	second, err := a.matchProfiledHTTPBundle(ctx, input, fb.Schema, resolve)
	if err != nil || second.Passive.Calls != 2 || second.Passive.StageID != first.Passive.StageID || a.fingerprints.cmd.Process.Pid != pid || !reflect.DeepEqual(second.Matches, old.Matches) {
		t.Fatalf("frozen package index not reused: %v %+v", err, second)
	}
	options.PassiveMatcherProfile = ""
	input.Identity.SelectionProfileHash = selection()
	again, err := a.matchProfiledHTTPBundle(ctx, input, fb.Schema, resolve)
	if err != nil || again.Passive != nil || !reflect.DeepEqual(again.Matches, old.Matches) {
		t.Fatal("new profile globally switched historical tasks")
	}
	if compactFullMatch(first).Passive == nil {
		t.Fatal("execution provenance lost from actual observation envelope")
	}
	if dir := os.Getenv("HTTP_IR_RUNTIME_REPORT_DIR"); dir != "" {
		b, _ := json.MarshalIndent(map[string]any{"legacy": old, "first": first, "reused": second, "historical_after_ir": again, "same_pid": true}, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "agent-bridge.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
