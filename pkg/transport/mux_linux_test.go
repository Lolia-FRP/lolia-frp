package transport

import (
	"crypto/tls"
	"net"
	"testing"

	libnet "github.com/fatedier/golib/net"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func TestQueueLowatTracksBackloggedLinks(t *testing.T) {
	info := &unix.TCPInfo{Delivery_rate: 1_500_000, Rtt: 50_000}
	require.Equal(t, initialLowat, queueLowat(initialLowat, info), "no backlog")
	info.Notsent_bytes = 60 << 10
	slow := queueLowat(initialLowat, info)
	require.Equal(t, 32<<10, slow)
	info.Delivery_rate = 4_000_000
	require.Equal(t, slow, queueLowat(slow, info), "one-record change must not flap")
	info.Delivery_rate = 60_000_000
	info.Notsent_bytes = 0
	require.Equal(t, initialLowat, queueLowat(slow, info), "recover throughput even once backlog drains")
}

func TestTCPMuxSocketBackpressure(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	client, err := net.Dial("tcp4", ln.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	server, err := ln.Accept()
	require.NoError(t, err)
	defer server.Close()
	shared, _ := libnet.NewSharedConn(server)
	wrapped, _ := libnet.NewSharedConn(netpkg.NewContextConn(t.Context(), shared))
	PrepareTCPMux(tls.Server(wrapped, &tls.Config{}))
	get := func(conn net.Conn) int {
		t.Helper()
		raw, connErr := conn.(*net.TCPConn).SyscallConn()
		require.NoError(t, connErr)
		var n int
		var sockErr error
		require.NoError(t, raw.Control(func(fd uintptr) {
			n, sockErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT)
		}))
		if sockErr == unix.ENOPROTOOPT {
			t.Skip("TCP_NOTSENT_LOWAT unsupported")
		}
		require.NoError(t, sockErr)
		return n
	}
	require.Positive(t, get(server))
	require.Zero(t, get(client), "the other TCP endpoint must keep its default")
}
