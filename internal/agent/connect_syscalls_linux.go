//go:build linux && (amd64 || arm64)

package agent

import (
	"syscall"
	"unsafe"
)

// These operations only touch the scanner's NONBLOCK TCP sockets, without
// SO_LINGER. The caller yields after a bounded number of attempts.
func scanConnectSocket(fd int, ip [4]byte, port int) error {
	address := syscall.RawSockaddrInet4{Family: syscall.AF_INET, Addr: ip}
	networkPort := (*[2]byte)(unsafe.Pointer(&address.Port))
	networkPort[0], networkPort[1] = byte(port>>8), byte(port)
	_, _, err := syscall.RawSyscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&address)), syscall.SizeofSockaddrInet4)
	if err != 0 {
		return err
	}
	return nil
}
func scanSocketError(fd int) (int, error) {
	var status int32
	size := uint32(4)
	_, _, err := syscall.RawSyscall6(syscall.SYS_GETSOCKOPT, uintptr(fd), syscall.SOL_SOCKET, syscall.SO_ERROR, uintptr(unsafe.Pointer(&status)), uintptr(unsafe.Pointer(&size)), 0)
	if err != 0 {
		return 0, err
	}
	return int(status), nil
}
func scanCloseSocket(fd int) { syscall.RawSyscall(syscall.SYS_CLOSE, uintptr(fd), 0, 0) }

// A failed TCP connect leaves no established stream. AF_UNSPEC disconnects
// Linux's residual TCP state before the descriptor is reused for a new port.
func scanResetSocket(fd int) error {
	address := syscall.RawSockaddr{Family: syscall.AF_UNSPEC}
	_, _, err := syscall.RawSyscall(syscall.SYS_CONNECT, uintptr(fd), uintptr(unsafe.Pointer(&address)), unsafe.Sizeof(address))
	if err != 0 {
		return err
	}
	return nil
}
