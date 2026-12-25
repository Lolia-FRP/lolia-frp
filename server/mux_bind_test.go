package server

import (
	"crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	fmux "github.com/fatedier/yamux"
	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	"github.com/fatedier/frp/pkg/util/util"
)

func TestMuxBindingLifetime(t *testing.T) {
	svr := newPreLoginTestService(t)
	go svr.Run(t.Context())
	addr := svr.listener.Addr().String()
	openSession := func(secure bool) *fmux.Session {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		if secure {
			conn = tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
		}
		s, err := fmux.Client(conn, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	exchange := func(s *fmux.Session, protocol string, m msg.Message) (*msg.LoginResp, error) {
		t.Helper()
		stream, err := s.OpenStream()
		require.NoError(t, err)
		require.NoError(t, stream.SetDeadline(time.Now().Add(3*time.Second)))
		require.NoError(t, wire.WriteMagicIfV2(stream, protocol))
		rw := msg.NewReadWriter(stream, protocol)
		require.NoError(t, rw.WriteMsg(m))
		var resp msg.LoginResp
		err = rw.ReadMsgInto(&resp)
		if _, login := m.(*msg.Login); !login || err != nil {
			_ = stream.Close()
		}
		return &resp, err
	}
	login := func(secure bool, runID string) *msg.LoginResp {
		t.Helper()
		now := time.Now().Unix()
		resp, err := exchange(openSession(secure), wire.ProtocolV1, &msg.Login{
			Timestamp: now, PrivilegeKey: util.GetAuthKey(preLoginTestAuth, now),
			RunID: runID, TCPMuxMulti: true,
		})
		require.NoError(t, err)
		require.Empty(t, resp.Error)
		return resp
	}
	require.Empty(t, login(false, "plain").TCPMuxTicket)
	primary := login(true, "secured")
	require.NotEmpty(t, primary.TCPMuxTicket)
	bind := &msg.MuxBind{RunID: primary.RunID, Ticket: primary.TCPMuxTicket}
	for _, tc := range []struct {
		secure   bool
		protocol string
		request  *msg.MuxBind
	}{
		{false, wire.ProtocolV1, bind},
		{true, wire.ProtocolV2, bind},
		{true, wire.ProtocolV1, &msg.MuxBind{RunID: primary.RunID, Ticket: "wrong"}},
		{true, wire.ProtocolV1, &msg.MuxBind{RunID: "plain", Ticket: bind.Ticket}},
	} {
		s := openSession(tc.secure)
		_, err := exchange(s, tc.protocol, tc.request)
		require.ErrorIs(t, err, io.EOF)
		_ = s.Close()
	}
	secondary := openSession(true)
	resp, err := exchange(secondary, wire.ProtocolV1, bind)
	require.NoError(t, err)
	require.Equal(t, primary.RunID, resp.RunID)
	require.Empty(t, resp.TCPMuxTicket)
	// A valid binding survives the upstream pre-login budget without a second Login.
	for range 4 {
		require.NoError(t, probePreLoginTestStream(secondary))
	}
	// An attached session cannot admit a work stream for a different active control.
	stream, err := secondary.OpenStream()
	require.NoError(t, err)
	require.NoError(t, stream.SetDeadline(time.Now().Add(3*time.Second)))
	rw := msg.NewV1ReadWriter(stream)
	require.NoError(t, rw.WriteMsg(&msg.NewWorkConn{RunID: "plain"}))
	var rejected msg.StartWorkConn
	require.NoError(t, rw.ReadMsgInto(&rejected))
	require.NotEmpty(t, rejected.Error)
	_ = stream.Close()
	// The configured maximum is eight TCP connections including the primary.
	for range 6 {
		_, bindErr := exchange(openSession(true), wire.ProtocolV1, bind)
		require.NoError(t, bindErr)
	}
	_, err = exchange(openSession(true), wire.ProtocolV1, bind)
	require.ErrorIs(t, err, io.EOF)
	replacement := login(true, primary.RunID)
	require.NotEqual(t, primary.TCPMuxTicket, replacement.TCPMuxTicket)
	waitForSignal(t, secondary.CloseChan(), "replaced session's secondary to close")
	_, err = exchange(openSession(true), wire.ProtocolV1, bind)
	require.ErrorIs(t, err, io.EOF)
}
