package transport

import (
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMuxLoadStallAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, b := net.Pipe()
		defer a.Close()
		defer b.Close()
		c := &muxTLSConn{Conn: a}
		closed := make(chan struct{})
		load := TrackTCPMux(c, closed)
		require.Zero(t, load.Penalty(time.Now()))
		done := make(chan error, 1)
		go func() { _, err := c.Write([]byte("ping")); done <- err }()
		synctest.Wait()
		time.Sleep(2 * muxWriteStall)
		require.Positive(t, load.Penalty(time.Now()))
		var buf [4]byte
		_, err := io.ReadFull(b, buf[:])
		require.NoError(t, err)
		require.Equal(t, "ping", string(buf[:]))
		require.NoError(t, <-done)
		require.Positive(t, load.Penalty(time.Now()))
		time.Sleep(2 * muxBusyWindow)
		require.Zero(t, load.Penalty(time.Now()))
		close(closed)
		require.True(t, load.Closed())
	})
}

func TestMuxLoadBurstBothDirections(t *testing.T) {
	for _, outgoing := range []bool{true, false} {
		synctest.Test(t, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			c := &muxTLSConn{Conn: a}
			load := TrackTCPMux(c, nil)
			var src, dst net.Conn = b, c
			if outgoing {
				src, dst = c, b
			}
			buf := make([]byte, muxBurst)
			for range 2 {
				done := make(chan error, 1)
				go func() { _, err := src.Write(buf); done <- err }()
				_, err := io.CopyN(io.Discard, dst, muxBurst)
				require.NoError(t, err)
				require.NoError(t, <-done)
			}
			require.Positive(t, load.Penalty(time.Now()))
			time.Sleep(2 * muxBusyWindow)
			require.Zero(t, load.Penalty(time.Now()))
		})
	}
}
