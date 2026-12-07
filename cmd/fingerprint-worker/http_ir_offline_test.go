package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	fingers "github.com/chainreactors/fingers"
	"github.com/chainreactors/fingers/common"
	native "github.com/chainreactors/fingers/fingers"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/utils/encode"
	"github.com/chainreactors/utils/httputils"
	"golang.org/x/net/html"
	fb "scanplatform/internal/fingerprintbundle"
	ir "scanplatform/internal/httpfpir"
	"scanplatform/internal/rulelib"
	"scanplatform/internal/webevidence"
)

func TestHTTPIRPrepare(t *testing.T) {
	p, e := prepareBundle(embeddedInput())
	if e != nil {
		t.Fatal(e)
	}
	s, e := ir.ConvertBundle(p)
	if e != nil {
		t.Fatal(e)
	}
	if s.LegacyManifest != webevidence.EmbeddedManifestHash {
		t.Fatal("legacy manifest changed")
	}
	if len(s.Items) != 8727+3139+958+7085 {
		t.Fatal("lost source occurrences")
	}
	b, e := ir.Encode(s)
	if e != nil {
		t.Fatal(e)
	}
	round, e := ir.Decode(b)
	if e != nil || !reflect.DeepEqual(s, round) {
		t.Fatalf("portable round trip: %v", e)
	}
	for _, c := range s.Coverage() {
		if c.LegacyExecutableUnits != c.ConvertedUnits+c.RetainedUnits {
			t.Fatal("executable unit lost")
		}
	}
	if dir := os.Getenv("HTTP_IR_REPORT_DIR"); dir != "" {
		if e = os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		b, e = fb.Encode(p)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, "bundle.json"), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	t.Logf("conversion coverage: %+v", s.Coverage())
}

// offlineViews uses the same SDK UTF8 conversion as the baseline. The raw
// header order is kept in raw views; Hub gets its separate canonical headers.
func offlineViews(input webevidence.MatchRequest) ir.Evidence {
	r := input.Response
	h := r.Headers.Clone()
	if h == nil {
		h = make(http.Header)
	}
	h.Del("Content-Encoding")
	h.Del("Transfer-Encoding")
	h.Del("Content-Length")
	response := &http.Response{StatusCode: r.StatusCode, Status: fmt.Sprintf("%d %s", r.StatusCode, http.StatusText(r.StatusCode)), Proto: r.Proto, Header: h, Body: io.NopCloser(bytes.NewReader(r.Body))}
	raw := httputils.ReadRaw(response)
	nativeContent := native.NewContent(raw, "", true)
	header, body, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	hubHeader := protocols.HTTPHeaderBlock(r.Headers)
	hubResponse := &http.Response{Status: response.Status, Proto: r.Proto, Header: r.Headers.Clone(), Body: io.NopCloser(bytes.NewReader(r.Body))}
	hubRaw := string(httputils.ReadRaw(hubResponse))
	e := ir.Evidence{Version: ir.ViewVersion, Kind: "synthetic", Reference: input.ID, Complete: r.Completeness == "full" && r.StatusCode != 0 && r.BodyStorage != "hash_only" && (r.BodySHA256 == "" || r.BodySHA256 == webevidence.SHA256(r.Body)), EntryURL: matchEntryURL(input), FinalURL: r.URL, Parts: map[string][]byte{
		"fingers.raw": nativeContent.Content, "fingers.header": nativeContent.Header, "fingers.body": nativeContent.Body,
		"goby.raw": []byte(strings.ToLower(string(raw))), "ehole.header": header, "ehole.body": body, "ehole.title": []byte(offlineTitle(string(body))),
		"hub.body": r.Body, "hub.all_headers": []byte(hubHeader), "hub.all": []byte(string(r.Body) + hubHeader), "hub.raw": []byte(hubRaw), "hub.response": []byte(hubRaw), "hub.status": []byte(strconv.Itoa(r.StatusCode)),
	}}
	for _, icon := range input.Icons {
		if icon.Completeness == "full" && icon.StatusCode >= 200 && icon.StatusCode < 300 && icon.BodyStorage != "hash_only" && (icon.BodySHA256 == "" || icon.BodySHA256 == webevidence.SHA256(icon.Body)) {
			e.Icons = append(e.Icons, ir.Icon{URL: icon.URL, MMH3: encode.Mmh3Hash32(icon.Body), MD5: encode.Md5Hash(icon.Body)})
		}
	}
	return e
}
func offlineTitle(body string) string {
	z := html.NewTokenizer(strings.NewReader(body))
	inside := false
	var out strings.Builder
	for {
		switch z.Next() {
		case html.ErrorToken:
			return out.String()
		case html.StartTagToken:
			if z.Token().Data == "title" {
				inside = true
			}
		case html.EndTagToken:
			if inside && z.Token().Data == "title" {
				return out.String()
			}
		case html.TextToken:
			if inside {
				out.Write(z.Text())
			}
		}
	}
}

// This bridge reuses only the pinned SDK's output constructors and alias
// projection. Truth, first-rule selection, captures and candidate assessment
// come from the portable IR. Retained programs are never passed to Evaluate.
func offlineFrame(b ir.Binding, p ir.Program, r ir.Outcome, e ir.Evidence) (*common.Framework, string) {
	if r.State != ir.Matched {
		return nil, ""
	}
	var detail *common.MatchDetail
	if r.Detail != nil {
		detail = &common.MatchDetail{RuleIndex: r.RuleIndex, MatcherType: r.Detail.Type, MatcherIndex: r.Detail.Index, MatcherValue: r.Detail.Value}
	}
	var frame *common.Framework
	reason := ""
	switch b.Engine {
	case "fingers":
		var f native.Finger
		_ = json.Unmarshal(b.Output, &f)
		_ = f.Compile(false)
		frame, _ = f.ToResult(true, false, r.Version, r.RuleIndex)
		frame.IsFocus = f.Focus
		for _, tag := range f.Tags {
			frame.AddTag(tag)
		}
		if detail == nil {
			detail = &common.MatchDetail{RuleIndex: r.RuleIndex}
		}
		frame.MatchDetail = detail
	case "ehole":
		frame = common.NewFramework(b.Name, common.FrameFromEhole)
		frame.MatchDetail = detail
	case "fingerprinthub":
		var f struct {
			ID   string `json:"id"`
			Info struct {
				Name     string         `json:"name"`
				Metadata map[string]any `json:"metadata"`
			} `json:"info"`
		}
		_ = json.Unmarshal(b.Output, &f)
		name := f.Info.Name
		if name == "" {
			name = f.ID
		}
		frame = common.NewFramework(name, common.FrameFromFingerprintHub)
		if vendor, ok := f.Info.Metadata["vendor"].(string); ok {
			frame.Vendor = vendor
		}
		if product, ok := f.Info.Metadata["product"].(string); ok {
			frame.Product = product
		}
		frame.MatchDetail = detail
	case "goby":
		frame = common.NewFramework(b.Name, common.FrameFromGoby)
		frame.MatchDetail = nil
		if d := ir.GobyDetail(b.Output, string(e.Parts["goby.raw"])); d != nil {
			frame.MatchDetail = &common.MatchDetail{MatcherType: d.Type, MatcherIndex: d.Index, MatcherValue: d.Value}
		}
		reason = ir.GobyCandidate(p, string(e.Parts["goby.raw"]))
	}
	return frame, reason
}

func offlineMatches(engine *fingers.Engine, s *ir.Stage, input webevidence.MatchRequest) []webevidence.Match {
	e := offlineViews(input)
	var output []webevidence.Match
	seen := map[string]bool{}
	type hit struct {
		binding ir.Binding
		frame   *common.Framework
		reason  string
	}
	var hits []hit
	supported := map[string]bool{}
	for _, b := range s.Bindings {
		if b.Engine == "wappalyzer" || b.Engine == "nuclei" || seen[b.ResultID] {
			continue
		}
		seen[b.ResultID] = true
		p := s.Programs[b.ProgramID]
		events := []ir.Evidence{e}
		// EHole emits one original result per matching icon, even equal hashes.
		if p.Rules[0].Atom != nil && p.Rules[0].Atom.View == "icons.each.mmh3" {
			events = nil
			for _, icon := range e.Icons {
				one := e
				one.Icons = []ir.Icon{icon}
				events = append(events, one)
			}
		}
		for _, event := range events {
			r := ir.Evaluate(p, event)
			frame, reason := offlineFrame(b, p, r, event)
			if frame == nil {
				continue
			}
			hits = append(hits, hit{b, frame, reason})
			if b.Engine == "goby" && reason == "" {
				supported[strings.ToLower(frame.Name)] = true
			}
		}
	}
	for _, h := range hits {
		reason := h.reason
		if h.binding.Engine == "goby" && supported[strings.ToLower(h.frame.Name)] {
			reason = ""
		}
		frames := engine.MergeFrameworks(make(common.Frameworks), common.Frameworks{h.frame.Name: h.frame})
		for _, name := range ir.SortedKeys(frames) {
			frame := frames[name]
			detail, _ := json.Marshal(frame)
			version := ""
			if frame.Attributes != nil {
				version = frame.Version
			}
			output = append(output, webevidence.Match{RuleID: h.binding.ResultID, Source: fb.Repository, Name: frame.Name, Version: version, Engine: h.binding.Engine, Evidence: detail, Candidate: reason != "", CandidateReason: reason})
		}
	}
	return output
}

func sortedMatches(in []webevidence.Match) []string {
	out := []string{}
	for _, m := range in {
		b, _ := json.Marshal(m)
		out = append(out, string(b))
	}
	sort.Strings(out)
	return out
}
func writeIRReport(t *testing.T, name string, v any) {
	t.Helper()
	if dir := os.Getenv("HTTP_IR_REPORT_DIR"); dir != "" {
		b, e := json.MarshalIndent(v, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(dir, name), append(b, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	}
}
func readIRStage(t *testing.T) *ir.Stage {
	t.Helper()
	if path := os.Getenv("HTTP_IR_STAGE"); path != "" {
		b, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		s, e := ir.Decode(b)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	p, e := prepareBundle(embeddedInput())
	if e != nil {
		t.Fatal(e)
	}
	s, e := ir.ConvertBundle(p)
	if e != nil {
		t.Fatal(e)
	}
	return s
}

func TestHTTPIRCorpusParity(t *testing.T) {
	s := readIRStage(t)
	p, e := prepareBundle(embeddedInput())
	if e != nil {
		t.Fatal(e)
	}
	engine, e := loadSnapshotEngine(p)
	if e != nil {
		t.Fatal(e)
	}
	engine.EnableMatchDetail()
	converted := map[string]bool{}
	denominators := map[string]int{}
	for _, b := range s.Bindings {
		if b.Engine != "wappalyzer" && b.Engine != "nuclei" && !converted[b.ResultID] {
			converted[b.ResultID] = true
			denominators[b.Engine]++
		}
	}
	type sampleResult struct {
		Name                     string
		Kind                     string
		Compared                 map[string]int
		LegacyMatches, IRMatches []string
		Differences              int
	}
	var report []sampleResult
	total := 0
	pages := []string{"", "not a product", "<title>Welcome to nginx!</title>", "WordPress /wp-includes/", "Microsoft WordPress", "rdp", "RDP /jenkins/ Jenkins", "<title>Acme &amp; Portal</title> TOKENAB", "TOKENAB Denied", "tokenab denied", "<meta name='generator' content='WordPress 6.7'><script src='/wp-includes/a.js'></script>", "例子产品\x00\xff"}
	for i, body := range pages {
		input := webevidence.MatchRequest{ID: fmt.Sprintf("local-complete-%02d", i), Response: webevidence.Response{URL: "http://fixture.invalid/", Proto: "HTTP/1.1", StatusCode: 200, Completeness: "full", Headers: http.Header{"Server": {"nginx"}}, Body: []byte(body)}}
		old, err := matchEvidence(engine, input, false, false)
		if err != nil {
			t.Fatal(err)
		}
		var filtered []webevidence.Match
		for _, m := range old {
			if converted[m.RuleID] {
				filtered = append(filtered, m)
			}
		}
		want, got := sortedMatches(filtered), sortedMatches(offlineMatches(engine, s, input))
		diff := 0
		if !reflect.DeepEqual(want, got) {
			diff = 1
			t.Errorf("sample %d detailed source outputs differ\nold=%v\nnew=%v", i, want, got)
		}
		report = append(report, sampleResult{input.ID, "synthetic (complete response)", denominators, want, got, diff})
		for _, n := range denominators {
			total += n
		}
	}
	writeIRReport(t, "worker-parity.json", struct {
		Samples                         int
		ComparedDistinctResultDecisions int
		PhysicalTargetRequests          int
		Coverage                        map[string]*ir.Coverage
		Results                         []sampleResult
	}{len(pages), total, 0, s.Coverage(), report})
	t.Logf("samples=%d distinct source-result decisions=%d per-sample=%v; all detailed outputs compared", len(pages), total, denominators)
}

func TestHTTPIRNucleiParity(t *testing.T) {
	if os.Getenv("HTTP_IR_STAGE") == "" {
		t.Skip("set HTTP_IR_STAGE to six-source stage for external Nuclei corpus parity")
	}
	s := readIRStage(t)
	items := map[string]ir.SourceItem{}
	for _, item := range s.Items {
		items[item.ID] = item
	}
	comparisons, hits, units := 0, 0, 0
	for _, b := range s.Bindings {
		if b.Engine != "nuclei" {
			continue
		}
		units++
		item := items[b.ItemID]
		id := strings.TrimSuffix(strings.TrimPrefix(b.ResultID, "nuclei:"), ":"+fb.Digest(item.Raw))
		input := webevidence.MatchRequest{Templates: []webevidence.FingerprintTemplate{{ID: id, Template: string(item.Raw), SHA256: fb.Digest(item.Raw), Source: item.Container.Repository}}}
		old, e := nucleiUnits(input)
		if e != nil || len(old) != 1 {
			t.Fatalf("old compile %s: %v", item.Container.Path, e)
		}
		if old[0].id != b.ResultID {
			t.Fatal("legacy Nuclei result identity changed")
		}
		p := s.Programs[b.ProgramID]
		witness := []string{}
		status := 200
		var collect func(ir.Expr)
		collect = func(x ir.Expr) {
			if a := x.Atom; a != nil && !a.Negative {
				if a.Kind == "word" && a.View == "hub.body" {
					witness = append(witness, a.Values...)
				}
				if a.View == "hub.status" {
					status, _ = strconv.Atoi(a.Values[0])
				}
			}
			for _, c := range x.Children {
				collect(c)
			}
		}
		for _, x := range p.Rules {
			collect(x)
		}
		responseURL := strings.ReplaceAll(strings.ReplaceAll(p.Paths[0], "{{BaseURL}}", "http://fixture.invalid"), "{{RootURL}}", "http://fixture.invalid")
		var outputTemplate string
		if e = json.Unmarshal(b.Output, &outputTemplate); e != nil {
			t.Fatal(e)
		}
		analysis, e := rulelib.AnalyzeNucleiFingerprint([]byte(outputTemplate))
		if e != nil {
			t.Fatal(e)
		}
		name := analysis.Name
		if len(analysis.Products) == 1 {
			name = analysis.Products[0]
		}
		for _, body := range []string{"", "not a product", "WordPress Jenkins Acme Portal", "TOKENAB Denied", strings.Join(witness, " ")} {
			r := webevidence.Response{URL: responseURL, StatusCode: status, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{}, Body: []byte(body)}
			frame, e := executeNucleiUnit(context.Background(), old[0], "http://fixture.invalid", fingerprintReplay{r})
			if e != nil {
				t.Fatal(e)
			}
			got := ir.Evaluate(p, offlineViews(webevidence.MatchRequest{Response: r, Identity: webevidence.ExecutionIdentity{EntryURL: "http://fixture.invalid"}}))
			comparisons++
			if (frame != nil) != (got.State == ir.Matched) {
				t.Fatalf("%s: old=%v new=%+v", item.Container.Path, frame, got)
			}
			if frame != nil {
				hits++
				newFrame := common.NewFramework(name, common.FrameFromFingerprintHub)
				newFrame.MatchDetail = &common.MatchDetail{MatcherType: "template", MatcherValue: item.UpstreamID + ": "}
				want, _ := json.Marshal(webevidence.Match{RuleID: old[0].id, Source: old[0].source, Name: frame.Name, Engine: "nuclei", Evidence: mustIRJSON(frame)})
				actual, _ := json.Marshal(webevidence.Match{RuleID: b.ResultID, Source: item.Container.Repository, Name: newFrame.Name, Engine: "nuclei", Evidence: mustIRJSON(newFrame)})
				if !bytes.Equal(want, actual) {
					t.Fatalf("Nuclei detailed output %s: old=%s new=%s", item.Container.Path, want, actual)
				}
			}
		}
	}
	if units == 0 {
		t.Fatal("no converted Nuclei units")
	}
	writeIRReport(t, "nuclei-parity.json", map[string]any{"converted_units": units, "decisions": comparisons, "matches": hits, "differences": 0, "physical_target_requests": 0, "sample_kind": "five synthetic complete responses per unit at the original expanded request path, including positive-word witnesses", "output_policy": "all matched source IDs, names, candidate=false, versions and full template details compared; no extractors in converted subset"})
	t.Logf("Nuclei converted units=%d comparisons=%d hits=%d", units, comparisons, hits)
}

func mustIRJSON(v any) json.RawMessage {
	b, e := json.Marshal(v)
	if e != nil {
		panic(e)
	}
	return b
}

func TestHTTPIRNucleiMultiPathRemainsLegacy(t *testing.T) {
	raw := []byte(strings.Replace(nucleiIdentityFixture, `path: ["{{BaseURL}}/login"]`, `path: ["{{BaseURL}}/login", "{{BaseURL}}/shop/"]`, 1))
	s := ir.NewStage()
	c := ir.Container{Source: "nuclei", Path: "http/technologies/multi-path-fixture.yaml", SHA256: fb.Digest(raw)}
	if e := s.AddNuclei(c, raw, false, "fixture"); e != nil {
		t.Fatal(e)
	}
	if s.Items[0].Status != ir.Retained || len(s.Programs) != 0 {
		t.Fatal("multi-path template flattened to one response program")
	}
	units, e := nucleiUnits(webevidence.MatchRequest{Templates: []webevidence.FingerprintTemplate{{ID: "fixture", Template: string(raw), SHA256: fb.Digest(raw)}}})
	if e != nil || len(units) != 1 {
		t.Fatal(e)
	}
	if units[0].independent {
		t.Fatal("old multi-request completion unit changed")
	}
	r := webevidence.Response{URL: "http://fixture.invalid/login", StatusCode: 200, Proto: "HTTP/1.1", Completeness: "full", Headers: http.Header{}, Body: []byte("not a product")}
	if _, e = executeNucleiUnit(context.Background(), units[0], "http://fixture.invalid", fingerprintReplay{r}); e == nil {
		t.Fatal("a single response unexpectedly satisfied the two-path replay obligation")
	}
}

func TestHTTPIRRegressionParity(t *testing.T) {
	icon := []byte("shared-icon")
	hash := encode.Mmh3Hash32(icon)
	data := map[string]string{
		"resources/fingers_http.json.gz":       `[{"name":"versioned","focus":true,"tag":["web"],"rule":[{"regexps":{"regexp":["acme/([A-Z0-9.]+)"]}}]},{"name":"binding-one","rule":[{"version":"1.0","regexps":{"header":["X-Test: token"],"body":["token"]}}]},{"name":"binding-two","rule":[{"regexps":{"header":["X-Test: token"],"body":["token"]}}]}]`,
		"resources/fingerprinthub_web.json.gz": `[{"id":"all-boundary","info":{"name":"hub","metadata":{"vendor":"vendor","product":"product"}},"http":[{"method":"GET","path":["{{BaseURL}}/login"],"matchers-condition":"and","matchers":[{"type":"word","part":"all","words":["tokenX-Test: token\r\n"]},{"type":"word","words":["Denied"],"negative":true},{"type":"status","condition":"and","status":[200,201]}]}]},{"id":"negative-status","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"status","status":[404],"negative":true}]}]},{"id":"encoded-legacy","http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"binary","binary":["746f6b656e"]}]}]}]`,
		"resources/ehole.json.gz":              fmt.Sprintf(`{"fingerprint":[{"cms":"title","method":"regular","location":"title","keyword":["Acme\\D+"]},{"cms":"icon-one","method":"faviconhash","location":"body","keyword":[%q]},{"cms":"icon-two","method":"faviconhash","location":"body","keyword":[%q]}]}`, hash, hash),
		"resources/goby.json.gz":               `[{"name":"candidate","logic":"a","rule":[{"label":"a","feature":"rdp","is_equal":true}]},{"name":"independent","logic":"!a || (b && true)","rule":[{"label":"a","feature":"token","is_equal":false},{"label":"b","feature":"absent","is_equal":false}]},{"name":"candidate","logic":"a","rule":[{"label":"a","feature":"microsoft","is_equal":true}]}]`,
		"resources/aliases.yaml":               `[{"name":"normalized","alias":{"fingers":["binding-one"],"fingerprinthub":["hub"]}},{"name":"separate","alias":{"fingers":["binding-two"]}}]`,
	}
	raw := fb.RawInput{SourceRevision: fb.EngineRevision, Files: map[string][]byte{}}
	for path, text := range data {
		if strings.HasSuffix(path, ".gz") {
			var b bytes.Buffer
			z := gzip.NewWriter(&b)
			_, _ = z.Write([]byte(text))
			_ = z.Close()
			raw.Files[path] = b.Bytes()
		} else {
			raw.Files[path] = []byte(text)
		}
	}
	p, e := prepareBundle(raw)
	if e != nil {
		t.Fatal(e)
	}
	s, e := ir.ConvertBundle(p)
	if e != nil {
		t.Fatal(e)
	}
	engine, e := loadSnapshotEngine(p)
	if e != nil {
		t.Fatal(e)
	}
	engine.EnableMatchDetail()
	defer func() { _, _ = loadSnapshotEngine(mustEmbeddedIRBundle(t)) }()
	converted := map[string]bool{}
	for _, b := range s.Bindings {
		converted[b.ResultID] = true
	}
	type row struct {
		Body, Path string
		Status     int
	}
	for _, sample := range []row{{"token", "/login", 200}, {"token Denied", "/login", 200}, {"token denied", "/login", 201}, {"token", "/", 200}, {"Acme/AB.12 WordPress", "/login", 200}, {"<title>AcmeABC</title> token", "/login", 200}, {"<title>Acme123</title> token", "/login", 200}, {"WordPress Microsoft", "/login", 200}, {"", "/login", 404}, {"tokenX-Test: token\r\n", "/login", 200}} {
		input := webevidence.MatchRequest{Identity: webevidence.ExecutionIdentity{EntryURL: "http://fixture.invalid"}, Response: webevidence.Response{URL: "http://fixture.invalid" + sample.Path, Proto: "HTTP/1.1", StatusCode: sample.Status, Completeness: "full", Headers: http.Header{"X-Test": {"token"}}, Body: []byte(sample.Body)}, Icons: []webevidence.Response{{URL: "http://fixture.invalid/a.ico", StatusCode: 200, Completeness: "full", Body: icon}, {URL: "http://fixture.invalid/b.ico", StatusCode: 200, Completeness: "full", Body: icon}}}
		old, e := matchEvidence(engine, input, false, false)
		if e != nil {
			t.Fatal(e)
		}
		var filtered []webevidence.Match
		for _, m := range old {
			if converted[m.RuleID] {
				filtered = append(filtered, m)
			}
		}
		want, got := sortedMatches(filtered), sortedMatches(offlineMatches(engine, s, input))
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("sample %+v\nold=%v\nnew=%v", sample, want, got)
		}
	}
	if s.Coverage()["fingerprinthub"].Statuses[ir.Retained] != 1 {
		t.Fatal("binary compatibility semantics silently reinterpreted")
	}
}

func mustEmbeddedIRBundle(t *testing.T) fb.Package {
	t.Helper()
	// loadSnapshotEngine installs resources globally. Read pinned repository
	// inputs here so fixture restoration does not use those mutated globals.
	in := fb.RawInput{SourceRevision: fb.EngineRevision, Files: map[string][]byte{}}
	for _, path := range fb.Paths() {
		b, e := os.ReadFile(filepath.Join("third_party/fingers", path))
		if e != nil {
			t.Fatal(e)
		}
		in.Files[path] = b
	}
	p, e := prepareBundle(in)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
