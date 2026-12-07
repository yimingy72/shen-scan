//go:build linux && (amd64 || arm64)

package rulesource

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
)

func TestSourceCompilerIsolation(t *testing.T) {
	if os.Getenv("SOURCE_IR_ISOLATION_CHILD") == "1" {
		if err := restrictSourceCompiler(); err != nil {
			t.Fatal(err)
		}
		if fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0); !errors.Is(err, syscall.EPERM) {
			if fd >= 0 {
				syscall.Close(fd)
			}
			t.Fatalf("socket permitted: %v", err)
		}
		if err := exec.Command("/bin/true").Run(); err == nil {
			t.Fatal("execution permitted")
		}
		var limit syscall.Rlimit
		if err := syscall.Getrlimit(syscall.RLIMIT_CPU, &limit); err != nil || limit.Max != 120 {
			t.Fatalf("CPU limit: %+v %v", limit, err)
		}
		return
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary, "-test.run=^TestSourceCompilerIsolation$", "-test.v")
	command.Env = []string{"SOURCE_IR_ISOLATION_CHILD=1", "GOMAXPROCS=2"}
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("compiler isolation child: %v: %s", err, out)
	}
}
