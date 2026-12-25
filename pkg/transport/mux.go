// Package transport provides connection and message transports for frp peers.
package transport

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	libio "github.com/fatedier/golib/io"
	fmux "github.com/fatedier/yamux"

	"github.com/fatedier/frp/pkg/msg"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

// MuxConfig keeps the stock 6 MiB flow-control ceiling. This is not a
// preallocated buffer; the relay sizes its copy buffers independently.
func MuxConfig(keepaliveSeconds int64, logOutput io.Writer) *fmux.Config {
	cfg := fmux.DefaultConfig()
	cfg.KeepAliveInterval = time.Duration(keepaliveSeconds) * time.Second
	cfg.MaxStreamWindowSize = 6 << 20
	cfg.LogOutput = logOutput
	return cfg
}

// PrepareTCPMux changes local socket backpressure and TLS write boundaries
// without changing the peer's frame format or flow-control policy.
func PrepareTCPMux(conn net.Conn) net.Conn {
	queue := tuneMuxSocket(conn)
	if _, ok := conn.(*tls.Conn); !ok {
		return conn
	}
	return &muxTLSConn{Conn: conn, queue: queue}
}

const (
	muxHeaderSize = 12
	muxRecordSize = 16 << 10 // largest TLS plaintext record
)

var muxRecordPool = sync.Pool{New: func() any { return new([muxRecordSize]byte) }}

// RelayOptions inspects the endpoints before accounting wrappers hide their
// types. The relay still reads and writes through all wrappers. Only a plain
// work stream has a one-to-one mapping between a relay write and a DATA frame.
func RelayOptions(socket, work net.Conn, plain bool) (toSocket, toWork libio.CopyOptions) {
	tcp, ok := socket.(*net.TCPConn)
	if !ok {
		return
	}
	toWork.IdleReadConn = tcp
	if ctx, ok := work.(*netpkg.ContextConn); ok {
		work = ctx.Conn
	}
	if stream, ok := work.(*msg.Conn); ok && stream.TCPMuxTLS {
		// Coalesce a backlog only toward the dedicated socket. Bound
		// each blocked write to the largest common pool tier.
		toSocket.MaxWriteSize = 64 << 10
		toSocket.IdleReadConn = stream
		if plain {
			toWork.MaxWriteSize = muxRecordSize - muxHeaderSize
		}
	} else {
		// Unknown sources may not support interrupting a read to shrink it.
		toSocket.MaxWriteSize = 16 << 10
	}
	return
}

// yamux v0.4 has a single writer which commits each frame under one deadline
// and calls Write(header) followed immediately by Write(body) for DATA. Hold
// just that header to avoid a tiny TLS record and TCP write per payload. Never
// delay a control frame, a zero-length DATA frame, or a full-size TLS record.
type muxTLSConn struct {
	net.Conn
	header  [muxHeaderSize]byte
	pending int
	queue   muxQueue
	load    atomic.Pointer[MuxLoad]
}

func (c *muxTLSConn) Write(p []byte) (int, error) {
	c.queue.observe(len(p))
	if c.pending != 0 {
		if len(p) != c.pending {
			return 0, io.ErrShortWrite
		}
		c.pending = 0
		buf := muxRecordPool.Get().(*[muxRecordSize]byte)
		copy(buf[:], c.header[:])
		copy(buf[muxHeaderSize:], p)
		n, err := c.writeRecord(buf[:muxHeaderSize+len(p)])
		muxRecordPool.Put(buf)
		return max(0, n-muxHeaderSize), err
	}
	if len(p) == muxHeaderSize && p[0] == 0 && p[1] == 0 {
		if size := binary.BigEndian.Uint32(p[8:]); size > 0 && size <= muxRecordSize-muxHeaderSize {
			copy(c.header[:], p)
			c.pending = int(size)
			return len(p), nil
		}
	}
	return c.writeRecord(p)
}
