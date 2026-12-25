package client

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	fmux "github.com/fatedier/yamux"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	"github.com/fatedier/frp/pkg/transport"
)

func TestTCPMuxIndependentSessions(t *testing.T) {
	t.Run("refused dial", func(t *testing.T) { testTCPMuxSessions(t, false) })
	t.Run("stalled bind", func(t *testing.T) { testTCPMuxSessions(t, true) })
}

func testTCPMuxSessions(t *testing.T, stall bool) {
	t.Setenv("http_proxy", "")
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer ln.Close()
	deadline := time.Now().Add(5 * time.Second)
	require.NoError(t, ln.SetDeadline(deadline))
	cfg := &v1.ClientCommonConfig{ServerAddr: "127.0.0.1", ServerPort: ln.Addr().(*net.TCPAddr).Port}
	cfg.Transport.TCPMuxConnections = 2
	tlsConfig, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	require.NoError(t, cfg.Complete())
	connector := NewConnector(t.Context(), cfg)
	defer connector.Close()
	dialer := newTestControlSessionDialer(t, wire.ProtocolV1, connector, nil)
	dialer.common = cfg
	type loginResult struct {
		ctx *SessionContext
		err error
	}
	login := make(chan loginResult, 1)
	go func() {
		ctx, dialErr := dialer.Dial("")
		login <- loginResult{ctx, dialErr}
	}()

	accept := func() *fmux.Session {
		t.Helper()
		conn, acceptErr := ln.Accept()
		require.NoError(t, acceptErr)
		require.NoError(t, conn.SetDeadline(deadline))
		session, sessionErr := fmux.Server(tls.Server(conn, tlsConfig), nil)
		require.NoError(t, sessionErr)
		t.Cleanup(func() { session.Close() })
		return session
	}
	open := func() net.Conn {
		t.Helper()
		conn, openErr := connector.Connect()
		require.NoError(t, openErr)
		require.NoError(t, conn.SetDeadline(deadline))
		return conn
	}
	transfer := func(conn net.Conn, session *fmux.Session) {
		t.Helper()
		peer, acceptErr := session.AcceptStream()
		require.NoError(t, acceptErr)
		defer peer.Close()
		_, writeErr := conn.Write([]byte("data"))
		require.NoError(t, writeErr)
		buf := make([]byte, 4)
		_, readErr := io.ReadFull(peer, buf)
		require.NoError(t, readErr)
		require.Equal(t, "data", string(buf))
	}

	closePeer := func(session *fmux.Session, conn net.Conn) {
		t.Helper()
		require.NoError(t, session.Close())
		select {
		case <-conn.(*fmux.Stream).Session().CloseChan():
		case <-time.After(3 * time.Second):
			t.Fatal("secondary connection did not observe shutdown")
		}
	}

	primary := accept()
	controlPeer, err := primary.AcceptStream()
	require.NoError(t, err)
	rw := msg.NewV1ReadWriter(controlPeer)
	var request msg.Login
	require.NoError(t, rw.ReadMsgInto(&request))
	require.True(t, request.TCPMuxMulti)
	require.NoError(t, rw.WriteMsg(&msg.LoginResp{RunID: "multi", TCPMuxTicket: "session-ticket"}))
	result := <-login
	require.NoError(t, result.err)
	control := result.ctx.Conn
	require.NoError(t, control.SetDeadline(deadline))
	openSecondary := func() (net.Conn, *fmux.Session) {
		t.Helper()
		type opened struct {
			conn net.Conn
			err  error
		}
		ready := make(chan opened, 1)
		go func() {
			conn, openErr := connector.Connect()
			ready <- opened{conn, openErr}
		}()
		peer := accept()
		first, acceptErr := peer.AcceptStream()
		require.NoError(t, acceptErr)
		defer first.Close()
		bindRW := msg.NewV1ReadWriter(first)
		var bind msg.MuxBind
		require.NoError(t, bindRW.ReadMsgInto(&bind))
		require.Equal(t, msg.MuxBind{RunID: "multi", Ticket: "session-ticket"}, bind)
		require.NoError(t, bindRW.WriteMsg(&msg.LoginResp{RunID: bind.RunID}))
		openedConn := <-ready
		require.NoError(t, openedConn.err)
		require.NoError(t, openedConn.conn.SetDeadline(deadline))
		return openedConn.conn, peer
	}
	// The first work stream reuses the login connection without another dial.
	// Keep it busy to require a secondary, and keep the replacement test
	// independent of the order in which Close and a remote FIN arrive.
	firstWork := open()
	transfer(firstWork, primary)
	secondaryConn, secondary := openSecondary()
	transfer(secondaryConn, secondary)
	closePeer(secondary, secondaryConn)
	replacement, other := openSecondary()
	transfer(replacement, other)
	// Saturate the primary with more streams than the secondary. New work
	// must prefer the less occupied session rather than blind round-robin.
	for range 3 {
		busy, openErr := firstWork.(*fmux.Stream).Session().Open()
		require.NoError(t, openErr)
		defer busy.Close()
		transfer(busy, primary)
	}
	transfer(open(), other)
	closePeer(other, replacement)
	var slowPeer *fmux.Session
	if stall {
		// Keep the binding outstanding beyond the warmup budget. Other work
		// must continue on the primary and Close must interrupt the handshake.
		stalled := make(chan net.Conn, 1)
		go func() {
			conn, openErr := connector.Connect()
			if openErr != nil {
				t.Errorf("opening during stalled bind: %v", openErr)
			}
			stalled <- conn
		}()
		slowPeer = accept()
		bindStream, bindErr := slowPeer.AcceptStream()
		require.NoError(t, bindErr)
		defer bindStream.Close()
		var pending msg.MuxBind
		require.NoError(t, msg.NewV1ReadWriter(bindStream).ReadMsgInto(&pending))
		select {
		case conn := <-stalled:
			require.NotNil(t, conn)
			transfer(conn, primary)
		case <-time.After(2 * time.Second):
			t.Fatal("a stalled secondary blocked work on a healthy primary")
		}
	}
	// Refuse further dials: pending or failed secondaries must not block work.
	require.NoError(t, ln.Close())
	transfer(open(), primary)
	transfer(open(), primary)
	_, err = controlPeer.Write([]byte("ok"))
	require.NoError(t, err)
	buf := make([]byte, 2)
	_, err = io.ReadFull(control, buf)
	require.NoError(t, err)
	require.Equal(t, "ok", string(buf))
	require.NoError(t, connector.Close())
	if slowPeer != nil {
		select {
		case <-slowPeer.CloseChan():
		case <-time.After(2 * time.Second):
			t.Fatal("closing the control must interrupt the pending bind")
		}
	}
	_, err = connector.Connect()
	require.Error(t, err)
}
