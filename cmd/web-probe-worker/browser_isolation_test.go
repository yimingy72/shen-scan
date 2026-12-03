package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"syscall"

	"os"
	"path/filepath"
	"scanplatform/internal/webevidence"
	"testing"
	"time"
)

const validIsolationProof = `{"isolation":"uid-firewall-v1","uid":997,"verified":true,"cdp_port":19222}`

func isolationCheckFixture(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "wrapper")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nset -eu\n"+script), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestObscuraPreflightSlowWrapper(t *testing.T) {
	// Exceeds both the old one-second preflight and two-second capability budget.
	wrapper := isolationCheckFixture(t, "sleep 2.2\nprintf '%s\\n' '"+validIsolationProof+"'\n")
	started := time.Now()
	uid, err := browserIsolationCheck(context.Background(), wrapper, "obscura")
	t.Logf("elapsed=%s uid=%d error=%v", time.Since(started), uid, err)
	if err != nil || uid != 997 {
		t.Fatalf("legitimate slow preflight rejected: uid=%d err=%v", uid, err)
	}
}

func TestChromePreflightSlowWrapper(t *testing.T) {
	// Exceeds the old 1s Chrome preflight timeout; succeeds under the raised 5s bound.
	wrapper := isolationCheckFixture(t, "sleep 1.4\nprintf '%s\\n' '"+validIsolationProof+"'\n")
	started := time.Now()
	uid, err := browserIsolationCheck(context.Background(), wrapper, "chrome")
	t.Logf("elapsed=%s uid=%d error=%v", time.Since(started), uid, err)
	if err != nil || uid != 997 {
		t.Fatalf("legitimate slow Chrome preflight rejected: uid=%d err=%v", uid, err)
	}
}

func TestObscuraPreflightBoundsAndCleanup(t *testing.T) {
	for _, mode := range []string{"timeout", "parent-deadline", "parent-cancel"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			// A shell with a nested child models the wrapper -> check -> sha256sum
			// shape. Both retain stdout, so orphaning either would also delay Output.
			wrapper := isolationCheckFixture(t, fmt.Sprintf(`echo $$ > %q
sh -c 'echo $$ > "$1"; sleep 30 & echo $! > "$2"; wait' fixture %q %q &
wait
printf '%%s\n' '%s'
`, filepath.Join(dir, "wrapper.pid"), filepath.Join(dir, "child.pid"), filepath.Join(dir, "grandchild.pid"), validIsolationProof))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if mode == "parent-deadline" {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, 250*time.Millisecond)
				defer stop()
			}
			type result struct {
				uid int
				err error
			}
			done := make(chan result, 1)
			started := time.Now()
			go func() { uid, err := browserIsolationCheck(ctx, wrapper, "obscura"); done <- result{uid, err} }()
			if mode == "parent-cancel" {
				deadline := time.Now().Add(time.Second)
				for {
					if _, err := os.Stat(filepath.Join(dir, "grandchild.pid")); err == nil {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("fixture did not start")
					}
					time.Sleep(5 * time.Millisecond)
				}
				cancel()
			}
			got := <-done
			elapsed := time.Since(started)
			want := context.DeadlineExceeded
			limit := webevidence.ObscuraIsolationCheckTimeout + time.Second
			if mode != "timeout" {
				limit = time.Second
			}
			if mode == "parent-cancel" {
				want = context.Canceled
			}
			t.Logf("elapsed=%s uid=%d error=%v", elapsed, got.uid, got.err)
			if got.uid != 0 || !errors.Is(got.err, want) || elapsed > limit {
				t.Fatalf("check failed to stop within %s: %+v elapsed=%s", limit, got, elapsed)
			}
			if mode == "timeout" && elapsed < webevidence.ObscuraIsolationCheckTimeout {
				t.Fatal("new verification budget was truncated")
			}
			for _, name := range []string{"wrapper", "child", "grandchild"} {
				raw, err := os.ReadFile(filepath.Join(dir, name+".pid"))
				if err != nil {
					t.Fatal(err)
				}
				pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
				if err != nil {
					t.Fatal(err)
				}
				deadline := time.Now().Add(time.Second)
				for syscall.Kill(pid, 0) != syscall.ESRCH {
					if time.Now().After(deadline) {
						t.Fatalf("%s PID %d remained after cancellation", name, pid)
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
		})
	}
}

func TestObscuraPreflightFailsClosed(t *testing.T) {
	for _, test := range []struct{ name, script string }{
		{"nonzero-after-proof", "printf '%s\\n' '" + validIsolationProof + "'\nexit 23\n"},
		{"invalid-json", "echo invalid\n"},
		{"unverified", "echo '" + strings.Replace(validIsolationProof, "true", "false", 1) + "'\n"},
		{"root-uid", "echo '" + strings.Replace(validIsolationProof, "997", "0", 1) + "'\n"},
		{"wrong-port", "echo '" + strings.Replace(validIsolationProof, "19222", "9222", 1) + "'\n"},
		{"wrong-isolation", "echo '" + strings.Replace(validIsolationProof, "uid-firewall-v1", "none", 1) + "'\n"},
		{"checksum-mismatch", "cd \"$(dirname \"$0\")\"\nprintf 'modified native fixture' > native\nprintf '%064d  native\\n' 0 > native.sha256\nsha256sum --status -c native.sha256\necho '" + validIsolationProof + "'\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			uid, err := browserIsolationCheck(context.Background(), isolationCheckFixture(t, test.script), "obscura")
			if err == nil || uid != 0 {
				t.Fatalf("invalid wrapper accepted: uid=%d err=%v", uid, err)
			}
		})
	}
	t.Run("missing-wrapper", func(t *testing.T) {
		if uid, err := browserIsolationCheck(context.Background(), filepath.Join(t.TempDir(), "absent"), "obscura"); err == nil || uid != 0 {
			t.Fatal("missing wrapper accepted")
		}
	})
}
