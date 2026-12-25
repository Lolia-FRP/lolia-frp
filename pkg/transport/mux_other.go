//go:build !linux

package transport

import "net"

// TCP_NOTSENT_LOWAT is Linux-specific. Keep the platform socket defaults.
type muxQueue struct{}

func tuneMuxSocket(net.Conn) muxQueue { return muxQueue{} }
func (*muxQueue) observe(int)         {}
