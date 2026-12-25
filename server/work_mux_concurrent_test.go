package server

import (
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/transport"
	"github.com/fatedier/frp/server/proxy"
)

func TestMuxPoolConcurrentHandoff(t *testing.T) {
	svr := newControlTestService(t)
	ctl, control, err := registerLifecycleTestControl(svr)
	require.NoError(t, err)
	require.NoError(t, svr.completeControlLogin(ctl, func() error { return nil }))
	t.Cleanup(func() { _ = ctl.Close(); waitForControlDone(t, ctl) })
	ctl.sessionCtx.ServerCfg.UserConnTimeout = 2
	waitForSignal(t, control.readStarted, "control reader")
	// An outstanding real TLS write keeps one session congested throughout
	// the simultaneous takes. Every caller must get a distinct live stream.
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	require.NoError(t, a.SetDeadline(time.Now().Add(4*time.Second)))
	link := transport.PrepareTCPMux(tls.Client(a, &tls.Config{InsecureSkipVerify: true}))
	slow := transport.TrackTCPMux(link, nil)
	done := make(chan error, 1)
	go func() { _, err := link.Write([]byte("send")); done <- err }()
	require.Eventually(t, func() bool { return slow.Penalty(time.Now()) > 0 }, time.Second, time.Millisecond)
	var wg sync.WaitGroup
	start := make(chan struct{})
	const requests = 8
	out := make(chan *proxy.WorkConn, requests)
	seen := make(map[*proxy.WorkConn]bool)
	for i := range requests {
		c := newDeadlineReadConn()
		stream := proxy.NewWorkConn(msg.NewConn(c, msg.NewV1ReadWriter(c)))
		stream.Mux = new(transport.MuxLoad)
		if i%2 == 0 {
			stream.Mux = slow
		}
		seen[stream] = true
		require.NoError(t, svr.ctlManager.RegisterWorkConn(ctl, stream))
		wg.Go(func() {
			<-start
			got, err := ctl.GetWorkConn()
			if err != nil {
				t.Errorf("get work: %v", err)
			}
			out <- got
		})
	}
	close(start)
	for range requests {
		got := waitForResult(t, out, "unique stream")
		require.True(t, seen[got], "lost or duplicated work stream")
		delete(seen, got)
		require.NoError(t, got.Close())
	}
	wg.Wait()
	require.Empty(t, seen)
	require.NoError(t, b.Close())
	require.Error(t, waitForResult(t, done, "stalled session interrupted"))
}
