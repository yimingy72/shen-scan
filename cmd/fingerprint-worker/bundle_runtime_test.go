package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	fb "scanplatform/internal/fingerprintbundle"
)

func TestBundleCLIHelper(t *testing.T) {
	mode := os.Getenv("FP_TEST_BUNDLE_MODE")
	if mode == "" {
		return
	}
	os.Args = []string{"fingerprint-worker", mode, os.Getenv("FP_TEST_BUNDLE_PATH")}
	main()
	os.Exit(0)
}

func TestBundleCLIRuntimeCompilesOnceAndCheckRejectsTampering(t *testing.T) {
	compressed := func(s string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		z.Write([]byte(s))
		z.Close()
		return b.Bytes()
	}
	p, err := prepareBundle(fb.RawInput{SourceRevision: fb.EngineRevision, Files: map[string][]byte{
		"resources/fingers_http.json.gz":       compressed(`[{"name":"fixture-native","rule":[{"regexps":{"body":["snapshot-token"]}}]}]`),
		"resources/fingerprinthub_web.json.gz": compressed(`[{"id":"fixture-hub","info":{"name":"fixture-hub"},"http":[{"method":"GET","path":["{{BaseURL}}/"],"matchers":[{"type":"word","words":["snapshot-token"]}]}]}]`),
		"resources/ehole.json.gz":              compressed(`{"fingerprint":[]}`),
		"resources/goby.json.gz":               compressed(`[]`),
		"resources/aliases.yaml":               []byte(`[{"name":"runtime-alias","alias":{"fingers":["fixture-native"]}}]`),
	}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	write := func() {
		t.Helper()
		data, err := fb.Encode(p)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	run := func(mode string) ([]byte, []byte, error) {
		command := exec.Command(executable, "-test.run=^TestBundleCLIHelper$")
		command.Env = append(os.Environ(), "FP_TEST_BUNDLE_MODE="+mode, "FP_TEST_BUNDLE_PATH="+path)
		command.Stdin = strings.NewReader("{}\n")
		var stdout, stderr bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stderr
		err := command.Run()
		return stdout.Bytes(), stderr.Bytes(), err
	}
	_, logs, err := run("--bundle-file")
	if err != nil {
		t.Fatalf("runtime: %v %s", err, logs)
	}
	if count := strings.Count(string(logs), "source=fingerprinthub web=1"); count != 1 {
		t.Fatalf("runtime compiled hub %d times: %s", count, logs)
	}
	if _, logs, err = run("--check-bundle"); err != nil {
		t.Fatalf("check valid: %v %s", err, logs)
	}
	file := p.Files["resources/aliases.yaml"]
	file.Effective = bytes.ReplaceAll(file.Effective, []byte("runtime-alias"), []byte("tampered-alias"))
	file.EffectiveSHA256 = fb.Digest(file.Effective)
	p.Files["resources/aliases.yaml"] = file
	write()
	if _, logs, err = run("--check-bundle"); err == nil || !bytes.Contains(logs, []byte("semantic validation")) {
		t.Fatalf("check accepted tampered effective payload: %v %s", err, logs)
	}
}

func TestRuntimeBundleIntegrityWithoutSemanticCompilation(t *testing.T) {
	p, err := prepareLegacyBundle(snapshotFixture(t, "runtime-fixture"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	write := func(p fb.Package) {
		t.Helper()
		data, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(p)
	if _, _, err = readRuntimeBundle(path); err != nil {
		t.Fatal(err)
	}
	if _, _, err = readBundle(path); err != nil {
		t.Fatal(err)
	}
	// Self-consistent effective digests must still fail semantic --check-bundle.
	// An invalid regexp proves that the runtime reader never compiles engines:
	// loadSnapshotEngine is the sole runtime compilation step after this read.
	file := p.Files["resources/fingers_http.json.gz"]
	file.Effective = []byte(`[{"name":"invalid-runtime","rule":[{"regexps":{"regexp":["("]}}]}]`)
	file.EffectiveSHA256 = fb.Digest(file.Effective)
	p.Files["resources/fingers_http.json.gz"] = file
	write(p)
	if _, _, err = readRuntimeBundle(path); err != nil {
		t.Fatalf("runtime reader performed semantic compilation: %v", err)
	}
	if _, _, err = readBundle(path); err == nil {
		t.Fatal("semantic check accepted rehashed tampered effective records")
	}
	// Each of the three digest dimensions and the schema is checked at runtime.
	for _, field := range []string{"raw", "decoded", "effective", "schema"} {
		t.Run(field, func(t *testing.T) {
			copy := p
			copy.Files = make(map[string]fb.File, len(p.Files))
			for k, v := range p.Files {
				copy.Files[k] = v
			}
			f := copy.Files["resources/fingers_http.json.gz"]
			switch field {
			case "raw":
				f.RawSHA256 = "bad"
			case "decoded":
				f.DecodedSHA256 = "bad"
			case "effective":
				f.EffectiveSHA256 = "bad"
			case "schema":
				copy.Schema = "bad"
			}
			copy.Files["resources/fingers_http.json.gz"] = f
			write(copy)
			if _, _, err := readRuntimeBundle(path); err == nil {
				t.Fatalf("runtime accepted corrupt %s", field)
			}
		})
	}
}
