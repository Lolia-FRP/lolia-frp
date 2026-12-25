package transport

import (
	"fmt"
	"net"

	kcp "github.com/xtaci/kcp-go/v5"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

// ApplyKCPOptions must run before TLS wraps the session. Leave FEC, stream
// mode and the peer's advertised receive window under the original protocol.
func ApplyKCPOptions(conn net.Conn, opts v1.KCPOptions) error {
	s, ok := conn.(*kcp.UDPSession)
	if !ok {
		return fmt.Errorf("expected an unwrapped KCP session, got %T", conn)
	}
	if opts.MTU != 0 && !s.SetMtu(opts.MTU) {
		return fmt.Errorf("invalid KCP MTU %d", opts.MTU)
	}
	// WndSize leaves either direction unchanged when its argument is zero.
	if opts.SendWindow != 0 || opts.ReceiveWindow != 0 {
		s.SetWindowSize(opts.SendWindow, opts.ReceiveWindow)
	}
	if opts.Interval != 0 {
		// Negative arguments preserve the existing fast resend and congestion settings.
		s.SetNoDelay(-1, opts.Interval, -1, -1)
	}
	if opts.ImmediateFlush {
		s.SetWriteDelay(false)
	}
	return nil
}
