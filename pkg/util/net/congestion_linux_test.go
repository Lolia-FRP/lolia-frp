package net

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestTCPCongestionOnTransportSockets(t *testing.T) {
	lc := net.ListenConfig{Control: TCPCongestionControl("reno")}
	ln, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	client, err := net.Dial("tcp4", ln.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	server, err := ln.Accept()
	require.NoError(t, err)
	defer server.Close()
	_, _, err = DialHookTCPCongestion("reno")(t.Context(), client, ln.Addr().String())
	require.NoError(t, err)
	for _, conn := range []net.Conn{server, client} {
		raw, connErr := conn.(*net.TCPConn).SyscallConn()
		require.NoError(t, connErr)
		var algorithm string
		var sockErr error
		require.NoError(t, raw.Control(func(fd uintptr) {
			algorithm, sockErr = unix.GetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION)
		}))
		require.NoError(t, sockErr)
		require.Equal(t, "reno", algorithm)
	}
}
