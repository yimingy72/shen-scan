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
