package transport

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	fmux "github.com/fatedier/yamux"
	"github.com/stretchr/testify/require"
)

// A stock yamux peer must receive arbitrary payloads (including a payload
// that looks like another DATA header) across all TLS packing boundaries.
func TestMuxFramingWithStockPeer(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	require.NoError(t, a.SetDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, b.SetDeadline(time.Now().Add(5*time.Second)))
	cfg := MuxConfig(30, io.Discard)
	client, err := fmux.Client(&muxTLSConn{Conn: a}, cfg)
	require.NoError(t, err)
	defer client.Close()
	peer, err := fmux.Server(b, nil)
	require.NoError(t, err)
	defer peer.Close()
	out, err := client.OpenStream()
	require.NoError(t, err)
	in, err := peer.AcceptStream()
	require.NoError(t, err)
	payload := make([]byte, 2<<20)
	for i := range payload {
		payload[i] = byte(i)
	}
	headerLike := make([]byte, 12)
	binary.BigEndian.PutUint32(headerLike[8:], 128)
	for _, data := range [][]byte{headerLike, payload[:1], payload[:16372], payload[:16373], payload[:16384], payload} {
		done := make(chan error, 1)
		go func() { _, writeErr := out.Write(data); done <- writeErr }()
		got := make([]byte, len(data))
		_, err = io.ReadFull(in, got)
		require.NoError(t, err)
		require.NoError(t, <-done)
		require.True(t, bytes.Equal(data, got))
	}
	_, err = client.Ping()
	require.NoError(t, err)
	require.NoError(t, out.Close())
	_, err = in.Read(payload[:1])
	require.ErrorIs(t, err, io.EOF)
}

func TestMuxFrameShortWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c := &muxTLSConn{Conn: a}
	header := make([]byte, 12)
	binary.BigEndian.PutUint32(header[8:], 64)
	require.NoError(t, a.SetWriteDeadline(time.Now().Add(2*time.Second)))
	_, err := c.Write(header)
	require.NoError(t, err)
	go func() {
		_, _ = io.ReadFull(b, make([]byte, 17))
		_ = b.Close()
	}()
	n, err := c.Write(make([]byte, 64))
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Equal(t, 5, n, "a partial write must exclude the header from the payload count")
}
