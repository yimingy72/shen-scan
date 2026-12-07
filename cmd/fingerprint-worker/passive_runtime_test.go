package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/chainreactors/utils/encode"
	fb "scanplatform/internal/fingerprintbundle"
	"scanplatform/internal/webevidence"
)

func passiveRuntimeBinary(t *testing.T) string {
	t.Helper()
	if binary := os.Getenv("FINGERPRINT_WORKER_BINARY"); binary != "" {
		return binary
	}
	binary := filepath.Join(t.TempDir(), "fingerprint-worker")
	command := exec.Command("go", "build", "-mod=readonly", "-o", binary, ".")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("build helper: %v %s", err, output)
	}
	return binary
}

func TestPassiveRuntimeHelperIPC(t *testing.T) {
	icon := []byte("synthetic-icon")
	nativeA := `{"name":"native-a","focus":true,"tag":["fixture"],"rule":[{"version":"1.2","regexps":{"body":["TOKEN"]}}]}`
	raw := map[string][]byte{
		"resources/fingers_http.json.gz":       []byte("[" + nativeA + "," + nativeA + `,{"name":"native-b","rule":[{"version":"2.3","regexps":{"body":["TOKEN"]}}]},{"name":"retained-version","rule":[{"regexps":{"body":["TOKEN"],"version":["(42)"]}}]}]`),
		"resources/fingerprinthub_web.json.gz": []byte(`[{"id":"hub","info":{"name":"Hub Product","metadata":{"vendor":"fixture-vendor","product":"fixture-product"}},"http":[{"method":"GET","path":["{{BaseURL}}/login"],"matchers-condition":"and","matchers":[{"type":"regex","regex":["^|TOKEN"]},{"type":"word","words":["Acme"]}]}]}]`),
		"resources/ehole.json.gz":              []byte(fmt.Sprintf(`{"fingerprint":[{"cms":"title-product","method":"keyword","location":"title","keyword":["Acme & Portal"]},{"cms":"icon-one","method":"faviconhash","location":"body","keyword":[%q]},{"cms":"icon-two","method":"faviconhash","location":"body","keyword":[%q]}]}`, encode.Mmh3Hash32(icon), encode.Mmh3Hash32(icon))),
		"resources/goby.json.gz":               []byte(`[{"name":"candidate-product","logic":"a","rule":[{"label":"a","feature":"rdp","is_equal":true}]},{"name":"candidate-product","logic":"a","rule":[{"label":"a","feature":"independent","is_equal":true}]},{"name":"invalid","logic":"missing","rule":[{"label":"a","feature":"never","is_equal":true}]}]`),
		"resources/aliases.yaml":               []byte(`[{"name":"Native Alias","alias":{"fingers":["native-a"]}}]`),
	}
	for name, data := range raw {
		if strings.HasSuffix(name, ".gz") {
			var buf bytes.Buffer
			z := gzip.NewWriter(&buf)
			_, _ = z.Write(data)
			_ = z.Close()
			raw[name] = buf.Bytes()
		}
	}
	p, err := prepareBundle(fb.RawInput{SourceRevision: fb.EngineRevision, Files: raw})
	if err != nil {
		t.Fatal(err)
	}
	packageBytes, err := fb.Encode(p)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := p.ManifestHash()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "package.json")
	if err := os.WriteFile(path, packageBytes, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, passiveRuntimeBinary(t), "--bundle-file", path)
	cmd.Env = []string{"NO_COLOR=1", "SHEN_HELPER_READY=1", "GOMEMLIMIT=256MiB"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64<<10), webevidence.MaxMessage)
	exchange := func(input webevidence.MatchRequest) webevidence.MatchResult {
		t.Helper()
		if err := json.NewEncoder(stdin).Encode(input); err != nil {
			t.Fatal(err)
		}
		for scanner.Scan() {
			var ready struct {
				Initialized bool `json:"initialized"`
			}
			_ = json.Unmarshal(scanner.Bytes(), &ready)
			if ready.Initialized {
				continue
			}
			var out webevidence.MatchResult
			if err := json.Unmarshal(scanner.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if out.ID != input.ID || out.Bundle != fb.Digest(packageBytes) {
				t.Fatal("IPC identity changed")
			}
			return out
		}
		t.Fatalf("helper stopped: %v %s", scanner.Err(), stderr.String())
		return webevidence.MatchResult{}
	}
	canonical := func(matches []webevidence.Match) []string {
		out := []string{}
		for _, m := range matches {
			b, _ := json.Marshal(m)
			out = append(out, string(b))
		}
		sort.Strings(out)
		return out
	}
	input := webevidence.MatchRequest{Protocol: webevidence.Protocol, ExpectedBundle: fb.Digest(packageBytes), ExecutionProfile: webevidence.FullProfile, Identity: webevidence.ExecutionIdentity{EntryURL: "http://fixture.invalid", ManifestHash: manifest}, WebScanOptions: &webevidence.WebScanOptions{Passive: true, FingerprintMode: "fast-v1"}, Response: webevidence.Response{URL: "http://fixture.invalid/login", StatusCode: 200, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{"Server": {"nginx"}}}, Icons: []webevidence.Response{{URL: "http://fixture.invalid/one.ico", StatusCode: 200, Completeness: "full", Body: icon}, {URL: "http://fixture.invalid/two.ico", StatusCode: 200, Completeness: "full", Body: icon}}}
	type pair struct {
		Input            webevidence.MatchRequest
		Legacy, Compiled webevidence.MatchResult
	}
	var records []pair
	for i, body := range []string{"<title>Acme &amp; Portal</title> TOKEN 42 WordPress", "<title>Acme &amp; Portal</title> TOKEN 42 WordPress independent", "token denied", ""} {
		input.ID = fmt.Sprintf("case-%d", i)
		input.Response.Body = []byte(body)
		input.Response.Completeness = "full"
		if i == 3 {
			input.Response.Completeness = "partial"
		}
		options := *input.WebScanOptions
		options.PassiveMatcherProfile = ""
		input.WebScanOptions = &options
		input.Identity.SelectionProfileHash = passiveSelectionHash(&options)
		old := exchange(input)
		if old.Error != "" || old.Passive != nil {
			t.Fatalf("historical path changed: %+v", old)
		}
		options.PassiveMatcherProfile = webevidence.PassiveIRProfile
		input.Identity.SelectionProfileHash = passiveSelectionHash(&options)
		got := exchange(input)
		if got.Error != "" || got.Passive == nil || got.Passive.IndexBuilds != 1 || got.Passive.Calls != i+1 || !reflect.DeepEqual(canonical(got.Matches), canonical(old.Matches)) {
			t.Fatalf("IPC case %d differs: old=%+v new=%+v stderr=%s", i, old, got, stderr.String())
		}
		if i == 0 {
			icons, candidates, retained := 0, 0, 0
			for _, m := range got.Matches {
				if strings.HasPrefix(m.Name, "icon-") {
					icons++
				}
				if m.Candidate {
					candidates++
				}
				if m.Name == "retained-version" {
					retained++
				}
			}
			if icons != 4 || candidates != 1 || retained != 1 || len(got.Passive.Bindings) < 4 || got.Passive.RetainedEvaluations != 1 {
				t.Fatalf("lost icon/candidate/binding/retained semantics: %+v", got)
			}
		}
		if i == 1 {
			for _, m := range got.Matches {
				if m.Candidate {
					t.Fatal("independent Goby support did not clear candidate")
				}
			}
		}
		if i == 3 && (got.Passive.State != "unknown" || got.Passive.UnknownPrograms == 0 || len(got.Matches) != 0) {
			t.Fatal("partial evidence became a negative")
		}
		saved := input
		savedOptions := *input.WebScanOptions
		saved.WebScanOptions = &savedOptions
		records = append(records, pair{saved, old, got})
	}
	input.ID = "wrong-selection"
	input.Identity.SelectionProfileHash = "old"
	if out := exchange(input); out.Error == "" {
		t.Fatal("profile not bound to frozen selection")
	}
	input.Identity.SelectionProfileHash = passiveSelectionHash(input.WebScanOptions)
	input.ID = "wrong-profile"
	input.WebScanOptions.PassiveMatcherProfile = "unknown"
	if out := exchange(input); out.Error == "" {
		t.Fatal("unknown profile silently fell back")
	}
	input.WebScanOptions.PassiveMatcherProfile = webevidence.PassiveIRProfile
	input.Identity.SelectionProfileHash = passiveSelectionHash(input.WebScanOptions)
	input.ID = "wrong-package"
	input.ExpectedBundle = strings.Repeat("f", 64)
	if out := exchange(input); out.Error == "" {
		t.Fatal("helper hot switched its frozen package")
	}
	if dir := os.Getenv("HTTP_IR_RUNTIME_REPORT_DIR"); dir != "" {
		b, _ := json.MarshalIndent(records, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, "helper-ipc.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
