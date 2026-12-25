//go:build !linux

package net

import (
	"errors"
	"syscall"
)

// TCPCongestionControl rejects explicit Linux-only settings on other systems.
func TCPCongestionControl(_ string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, _ syscall.RawConn) error {
		return errors.New("transport.tcpCongestion requires Linux")
	}
}
