//go:build linux && !amd64 && !arm64

package agent

import "syscall"

func scanConnectSocket(fd int, ip [4]byte, port int) error {
	return syscall.Connect(fd, &syscall.SockaddrInet4{Addr: ip, Port: port})
}
func scanSocketError(fd int) (int, error) {
	return syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ERROR)
}
func scanCloseSocket(fd int) { syscall.Close(fd) }

func scanResetSocket(fd int) error { return syscall.EOPNOTSUPP }
