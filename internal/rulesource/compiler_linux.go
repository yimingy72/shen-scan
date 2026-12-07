//go:build linux && (amd64 || arm64)

package rulesource

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// Apply to all Go threads (TSYNC), not just the goroutine's current thread.
// The fixed local compiler cannot create sockets or execute other programs.
func restrictSourceCompiler() error {
	for resource, limit := range map[int]uint64{syscall.RLIMIT_CPU: 120, syscall.RLIMIT_AS: 4 << 30, syscall.RLIMIT_FSIZE: 128 << 20, syscall.RLIMIT_NOFILE: 64, syscall.RLIMIT_CORE: 0} {
		if err := syscall.Setrlimit(resource, &syscall.Rlimit{Cur: limit, Max: limit}); err != nil {
			return err
		}
	}
	arch, seccomp, execveat := uint32(0xc000003e), uintptr(317), uint32(322)
	if runtime.GOARCH == "arm64" {
		arch, seccomp, execveat = 0xc00000b7, 277, 281
	}
	filter := []syscall.SockFilter{
		{Code: 0x20, K: 4}, // seccomp_data.arch
		{Code: 0x15, Jt: 1, K: arch},
		{Code: 0x06, K: 0x80000000},
		{Code: 0x20, K: 0}, // seccomp_data.nr
		{Code: 0x15, Jt: 3, K: uint32(syscall.SYS_SOCKET)},
		{Code: 0x15, Jt: 2, K: uint32(syscall.SYS_EXECVE)},
		{Code: 0x15, Jt: 1, K: execveat},
		{Code: 0x06, K: 0x7fff0000},
		{Code: 0x06, K: 0x00050000 | uint32(syscall.EPERM)},
	}
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, 38, 1, 0, 0, 0, 0); errno != 0 {
		return errno
	}
	program := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// The kernel follows the nested Filter pointer. Pin both allocations across
	// the raw syscall, including any Go stack movement in its wrapper.
	var pinned runtime.Pinner
	pinned.Pin(&filter[0])
	pinned.Pin(&program)
	defer pinned.Unpin()
	if result, _, errno := syscall.RawSyscall(seccomp, 1, 1, uintptr(unsafe.Pointer(&program))); errno != 0 || result != 0 {
		return fmt.Errorf("source compiler seccomp TSYNC: result=%d errno=%v", result, errno)
	}
	return nil
}
