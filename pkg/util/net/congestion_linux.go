package net

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/unix"
)

// TCPCongestionControl sets the algorithm only on this socket. Linux also
// propagates it from a listening socket to its accepted connections.
func TCPCongestionControl(algorithm string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, algorithm)
		}); err != nil {
			return err
		}
		if sockErr != nil {
			return fmt.Errorf("set TCP congestion control to %q: %w", algorithm, sockErr)
		}
		return nil
	}
}
