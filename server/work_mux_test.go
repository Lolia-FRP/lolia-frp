package server

import (
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/transport"
	"github.com/fatedier/frp/server/proxy"
)

func TestMuxWorkPoolPrefersReadyLink(t *testing.T) {
	svr := newControlTestService(t)
	svr.cfg.UserConnTimeout = 2
	ctl, control, err := registerLifecycleTestControl(svr)
	require.NoError(t, err)
	require.NoError(t, svr.completeControlLogin(ctl, func() error { return nil }))
	t.Cleanup(func() { _ = ctl.Close(); waitForControlDone(t, ctl) })
	waitForSignal(t, control.readStarted, "control reader")
	// Use the real TLS writer with a blocked peer, not a simulated load score.
	newWork := func() (*proxy.WorkConn, net.Conn, chan struct{}) {
		t.Helper()
		a, b := net.Pipe()
		t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
		require.NoError(t, a.SetDeadline(time.Now().Add(4*time.Second)))
		conn := transport.PrepareTCPMux(tls.Client(a, &tls.Config{InsecureSkipVerify: true}))
		closed := make(chan struct{})
		work := proxy.NewWorkConn(msg.NewConn(conn, msg.NewV1ReadWriter(conn)))
		work.Mux = transport.TrackTCPMux(conn, closed)
		return work, conn, closed
	}
	busy, writer, _ := newWork()
	ready, _, _ := newWork()
	lost, _, closed := newWork()
	close(closed)
	done := make(chan error, 1)
	go func() { _, err := writer.Write([]byte("busy")); done <- err }()
	require.Eventually(t, func() bool { return busy.Mux.Penalty(time.Now()) > 0 }, time.Second, time.Millisecond)
	for _, pending := range []*proxy.WorkConn{lost, busy, ready} {
		require.NoError(t, svr.ctlManager.RegisterWorkConn(ctl, pending))
	}
	first, err := ctl.GetWorkConn()
	require.NoError(t, err)
	require.Same(t, ready, first)
	second, err := ctl.GetWorkConn()
	require.NoError(t, err)
	require.Same(t, busy, second, "a busy link remains usable when it is the only candidate")
	require.Empty(t, ctl.workConnCh)
	_ = writer.SetDeadline(time.Now())
	require.Error(t, waitForResult(t, done, "stalled transport to unblock"))
}

func TestWorkPoolStockFIFOAndShutdown(t *testing.T) {
	ctl, _ := newLifecycleTestControl(t, "work", "client", newCountingServerMetrics())
	var ordered [3]*proxy.WorkConn
	for i := range ordered {
		c := newDeadlineReadConn()
		ordered[i] = proxy.NewWorkConn(msg.NewConn(c, msg.NewV1ReadWriter(c)))
		ctl.workConnCh <- ordered[i]
	}
	for _, want := range ordered {
		got, err := ctl.GetWorkConn()
		require.NoError(t, err)
		require.Same(t, want, got)
		require.NoError(t, got.Close())
	}
	close(ctl.workConnCh)
	got, err := ctl.GetWorkConn()
	require.Error(t, err)
	require.Nil(t, got)
}
