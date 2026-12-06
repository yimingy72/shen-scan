package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNucleiRelativeCapabilityProbeKeepsIsolation(t *testing.T) {
	work := t.TempDir()
	t.Chdir(work)
	for _, name := range []string{"JOIN_TOKEN", "WORKER_TOKEN", "SCAN_CONTROL_TOKEN"} {
		t.Setenv(name, "test-only-sentinel")
	}
	binary := filepath.Join(work, "nuclei-probe")
	// Keep the existing credential sentinel and also require every private
	// environment directory to belong to the probe's working directory.
	script := `#!/bin/sh
if [ -n "$JOIN_TOKEN$WORKER_TOKEN$SCAN_CONTROL_TOKEN" ]; then exit 9; fi
for dir in "$HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME" "$TMPDIR" "$NUCLEI_TEMPLATES_DIR"; do
  [ "${dir%/*}" = "$PWD" ] && [ -d "$dir" ] || exit 8
done
case "$1" in
-h) printf '%s\n' '-matcher-status -include-rr -proxy-internal -no-httpx -auth -disable-clustering';;
-version) printf '%s\n' 'Nuclei Engine Version: v3.11.1';;
*) exit 7;;
esac
`
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ name, binary string }{
		{"absolute", binary},
		{"relative", "./nuclei-probe"},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := &Agent{cfg: Config{NucleiBinary: test.binary}}
			if !a.supportsNucleiOriginal() || !a.supportsNucleiBatch() || a.nucleiEngineVersion != "3.11.1" {
				t.Fatalf("probe lost capabilities or isolation: original=%t batch=%t version=%q", a.nucleiOriginalOK, a.nucleiBatchOK, a.nucleiEngineVersion)
			}
		})
	}
}
