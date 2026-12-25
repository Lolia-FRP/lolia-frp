package transport

import (
	"bytes"
	"net"
	"testing"
	"time"

	libnet "github.com/fatedier/golib/net"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func TestKCPSmallerPathMTU(t *testing.T) {
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer peer.Close()
	conn, err := libnet.Dial(peer.LocalAddr().String(), libnet.WithProtocol("kcp"))
	require.NoError(t, err)
	defer conn.Close()
	const mtu = 1200
	require.NoError(t, ApplyKCPOptions(conn, v1.KCPOptions{MTU: mtu, ImmediateFlush: true}))
	payload := bytes.Repeat([]byte{0x42}, 2400)
	_, err = conn.Write(payload)
	require.NoError(t, err)
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(2*time.Second)))
	// Observe the actual UDP payload, including the 8-byte FRP KCP FEC header.
	buf := make([]byte, 2048)
	var got []byte
	for len(got) < len(payload) {
		n, _, readErr := peer.ReadFrom(buf)
		require.NoError(t, readErr)
		require.LessOrEqual(t, n, mtu)
		require.Greater(t, n, 8+24)
		got = append(got, buf[8+24:n]...)
	}
	require.Equal(t, payload, got)
}
