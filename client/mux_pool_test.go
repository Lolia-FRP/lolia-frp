package client

import (
	"net"
	"testing"
	"time"

	fmux "github.com/fatedier/yamux"
	"github.com/stretchr/testify/require"
)

func TestMuxPoolRetiresOnlyUnusedSessions(t *testing.T) {
	newPair := func() (*fmux.Session, *fmux.Session) {
		t.Helper()
		a, b := net.Pipe()
		require.NoError(t, a.SetDeadline(time.Now().Add(4*time.Second)))
		require.NoError(t, b.SetDeadline(time.Now().Add(4*time.Second)))
		client, err := fmux.Client(a, nil)
		require.NoError(t, err)
		peer, err := fmux.Server(b, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = client.Close(); _ = peer.Close() })
		return client, peer
	}
	primary, _ := newPair()
	active, peer := newPair()
	idle, _ := newPair()
	reserved, _ := newPair()
	stream, err := active.OpenStream()
	require.NoError(t, err)
	other, err := peer.AcceptStream()
	require.NoError(t, err)
	p := &muxPool{slots: []muxSlot{{session: primary}, {session: active}, {session: idle}, {session: reserved, opening: 1}}}
	start := time.Now()
	p.dropSecondaries(start)
	require.False(t, idle.IsClosed())
	p.dropSecondaries(start.Add(muxIdleTimeout))
	require.True(t, idle.IsClosed())
	require.False(t, primary.IsClosed())
	require.False(t, reserved.IsClosed())
	_, err = stream.Write([]byte("z"))
	require.NoError(t, err)
	var got [1]byte
	_, err = other.Read(got[:])
	require.NoError(t, err)
	require.Equal(t, byte('z'), got[0])
	p.slots[3].opening = 0
	p.dropSecondaries(start.Add(2 * muxIdleTimeout))
	p.next = 3
	slot, chosen := p.reserve(false)
	require.Same(t, reserved, chosen)
	slot.opening--
	p.dropSecondaries(start.Add(3 * muxIdleTimeout))
	require.False(t, reserved.IsClosed(), "a reservation between sweeps breaks idleness")
	p.closeSecondaries()
	require.True(t, active.IsClosed())
	require.True(t, reserved.IsClosed())
	require.False(t, primary.IsClosed())
}
