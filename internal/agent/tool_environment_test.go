package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestNativeScannerChildCannotInheritCredentials(t *testing.T) {
	for _, key := range []string{"SCAN_JOIN_TOKEN", "SCAN_WORKER_TOKEN", "SCAN_ADMIN_TOKEN", "DATABASE_URL", "CLOUD_SECRET", "FUTURE_CONTROL_CREDENTIAL"} {
		t.Setenv(key, "fixture-secret-must-not-reach-child")
	}
	path, err := exec.LookPath("env")
	if err != nil {
		t.Skip("env executable is unavailable")
	}
	cmd := exec.Command(path)
	cmd.Env = scanToolEnvironment()
	output, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), "fixture-secret") || strings.Contains(string(output), "DATABASE_URL=") {
		t.Fatal("scanner child inherited credentials")
	}
	if runtime.GOOS == "windows" {
		return
	}
	script := filepath.Join(t.TempDir(), "nmap-no-credentials")
	program := `#!/bin/sh
if [ -n "$SCAN_JOIN_TOKEN$SCAN_WORKER_TOKEN$SCAN_ADMIN_TOKEN$DATABASE_URL$CLOUD_SECRET$FUTURE_CONTROL_CREDENTIAL" ]; then exit 9; fi
printf '%s' '<nmaprun><host><address addr="127.0.0.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="18081"><state state="open"/><service name="ssh" method="probed" conf="10"/></port></ports></host><runstats><finished exit="success"/></runstats></nmaprun>'
`
	if err := os.WriteFile(script, []byte(program), 0700); err != nil {
		t.Fatal(err)
	}
	a := newHTTPXTestAgent(t, "unused")
	a.cfg.NmapBinary = script
	identified := false
	err = a.runNmapService(context.Background(), servicePayload{Endpoints: []Endpoint{{IP: "127.0.0.2", Port: 18081}}}, func(obs Observation) error { identified = obs.Service == "ssh"; return nil })
	if err != nil || !identified {
		t.Fatal("actual Nmap child inherited credentials or failed", err)
	}
}
