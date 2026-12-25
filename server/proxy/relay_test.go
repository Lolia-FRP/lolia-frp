package proxy

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	libio "github.com/fatedier/golib/io"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/transport"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func TestCountedTCPRelay(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer ln.Close()
	user, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
	require.NoError(t, err)
	defer user.Close()
	require.NoError(t, user.SetDeadline(time.Now().Add(4*time.Second)))
	socket, err := ln.AcceptTCP()
	require.NoError(t, err)
	defer socket.Close()
	work, peer := net.Pipe()
	defer work.Close()
	defer peer.Close()
	require.NoError(t, peer.SetDeadline(time.Now().Add(4*time.Second)))
	stream := msg.NewConn(work, msg.NewV1ReadWriter(work))
	stream.TCPMuxTLS = true
	ctx := netpkg.NewContextConn(t.Context(), stream)
	toUser, toWork := transport.RelayOptions(socket, ctx, true)
	var in, out, biggestOut, biggestIn int64
	countedWork := wrapCountingReadWriteCloser(ctx, nil, func(n int64) { in += n; biggestIn = max(biggestIn, n) })
	countedUser := wrapCountingReadWriteCloser(socket, nil, func(n int64) { out += n; biggestOut = max(biggestOut, n) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		libio.JoinWithOptions(countedWork, countedUser, toWork, toUser)
	}()
	transfer := func(src, dst net.Conn, data []byte) {
		t.Helper()
		written := make(chan error, 1)
		go func() { _, err := src.Write(data); written <- err }()
		got := make([]byte, len(data))
		_, err := io.ReadFull(dst, got)
		require.NoError(t, err)
		require.NoError(t, <-written)
		require.Equal(t, data, got)
	}
	up := bytes.Repeat([]byte("upload"), 64<<10)
	down := bytes.Repeat([]byte("download"), 128<<10)
	transfer(user, peer, up)
	transfer(peer, user, down)
	require.NoError(t, user.Close())
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("closing the user socket did not unblock the relay")
	}
	require.EqualValues(t, len(up), in)
	require.EqualValues(t, len(down), out)
	require.LessOrEqual(t, biggestIn, int64(16<<10-12))
	require.Greater(t, biggestOut, int64(16<<10))
}
