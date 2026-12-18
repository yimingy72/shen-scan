package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNucleiCapabilityProbesDoNotInheritCredentials(t *testing.T) {
	for _, name := range []string{"JOIN_TOKEN", "WORKER_TOKEN", "SCAN_CONTROL_TOKEN"} {
		t.Setenv(name, "test-only-sentinel")
	}
	binary := filepath.Join(t.TempDir(), "nuclei-probe")
	script := "#!/bin/sh\nif [ -n \"$JOIN_TOKEN$WORKER_TOKEN$SCAN_CONTROL_TOKEN\" ]; then exit 9; fi\ncase \"$1\" in\n-h) printf '%s\\n' '-matcher-status -include-rr -proxy-internal -no-httpx -auth -disable-clustering';;\n-version) printf '%s\\n' 'Nuclei Engine Version: v3.11.1';;\nesac\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: Config{NucleiBinary: binary}}
	if !a.supportsNucleiBatch() {
		t.Fatal("capability probe inherited credentials or lost verified capabilities")
	}
}

func TestNucleiCapabilityCachedAcrossHeartbeats(t *testing.T) {
	dir := t.TempDir()
	counter := filepath.Join(dir, "invocations.log")
	binary := filepath.Join(dir, "nuclei-probe")
	script := "#!/bin/sh\necho \"$1\" >> " + counter + "\ncase \"$1\" in\n-h) printf '%s\\n' '-matcher-status -include-rr -proxy-internal -no-httpx -auth -disable-clustering';;\n-version) printf '%s\\n' 'Nuclei Engine Version: v3.11.1';;\nesac\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: Config{NucleiBinary: binary}}
	for i := 0; i < 5; i++ {
		ready, version := a.nucleiCapability()
		if !ready || version != "3.11.1" {
			t.Fatalf("call %d: got ready=%v version=%q", i, ready, version)
		}
	}
	raw, err := os.ReadFile(counter)
	if err != nil {
		t.Fatal(err)
	}
	// Once for -h and once for -version across all repeated calls.
	lines := 0
	for _, b := range raw {
		if b == '\n' {
			lines++
		}
	}
	if lines != 2 {
		t.Fatalf("expected 2 probe invocations total (-h and -version), got %d:\n%s", lines, string(raw))
	}

	missing := &Agent{cfg: Config{NucleiBinary: filepath.Join(dir, "does-not-exist")}}
	if ready, ver := missing.nucleiCapability(); ready || ver != "" {
		t.Fatalf("missing binary reported ready=%v ver=%q", ready, ver)
	}
}
