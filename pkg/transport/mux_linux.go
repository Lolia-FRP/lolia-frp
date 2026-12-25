package transport

import (
	"crypto/tls"
	"net"
	"syscall"
	"time"

	libnet "github.com/fatedier/golib/net"
	"golang.org/x/sys/unix"

	netpkg "github.com/fatedier/frp/pkg/util/net"
)

const initialLowat = 128 << 10

// Owned by yamux's single writer. Idle connections need no polling goroutine.
type muxQueue struct {
	raw       syscall.RawConn
	remaining int
	next      time.Time
	lowat     int
}

// Bound only data still waiting to leave the host. Unlike SO_SNDBUF this
// leaves the congestion window and Linux send-buffer autotuning intact.
// Older kernels and non-TCP wrappers keep their existing socket policy.
func tuneMuxSocket(conn net.Conn) muxQueue {
	for {
		switch c := conn.(type) {
		case *tls.Conn:
			conn = c.NetConn()
		case *libnet.SharedConn:
			conn = c.Conn
		case *netpkg.ContextConn:
			conn = c.Conn
		case *net.TCPConn:
			raw, err := c.SyscallConn()
			if err != nil {
				return muxQueue{}
			}
			var sockErr error
			err = raw.Control(func(fd uintptr) {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, initialLowat)
			})
			if err != nil || sockErr != nil {
				return muxQueue{}
			}
			return muxQueue{raw: raw, remaining: queueSampleBytes, lowat: initialLowat}
		default:
			return muxQueue{}
		}
	}
}

const queueSampleBytes = 256 << 10

func (q *muxQueue) observe(n int) {
	if q.raw == nil {
		return
	}
	q.remaining -= n
	if q.remaining > 0 {
		return
	}
	q.remaining = queueSampleBytes
	now := time.Now()
	if now.Before(q.next) {
		return
	}
	q.next = now.Add(500 * time.Millisecond)
	_ = q.raw.Control(func(fd uintptr) {
		info, err := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil || info.Delivery_rate == 0 {
			return
		}
		target := queueLowat(q.lowat, info)
		if target != q.lowat && unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, target) == nil {
			q.lowat = target
		}
	})
}

func queueLowat(current int, info *unix.TCPInfo) int {
	// Aim for at most a quarter RTT (2-10ms) of unsent data, rounded
	// up to whole records. Retain two records of scheduling headroom.
	us := min(max(info.Rtt/4, 2000), 10000)
	bytes := min(info.Delivery_rate, 1<<30) * uint64(us) / 1_000_000
	target := min(initialLowat, max(2*muxRecordSize, (int(bytes)+muxRecordSize-1)&^(muxRecordSize-1)))
	// Don't downshift without a backlog, or churn the socket option
	// when the estimate moves by only one record.
	if target < current && info.Notsent_bytes < muxRecordSize {
		return current
	}
	if delta := target - current; delta > -2*muxRecordSize && delta < 2*muxRecordSize {
		return current
	}
	return target
}
