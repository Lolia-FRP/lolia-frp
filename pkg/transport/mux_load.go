package transport

import (
	"net"
	"sync/atomic"
	"time"
)

// MuxLoad is local to a single negotiated TLS session. Yamux has one
// reader and one writer; only the scheduling signals cross goroutines.
type MuxLoad struct {
	rx, tx    muxActivity
	epoch     time.Time
	writing   atomic.Int64
	slowUntil atomic.Int64
	closed    <-chan struct{}
}

type muxActivity struct {
	bytes     int
	last      time.Duration
	busyUntil atomic.Int64
}

const (
	muxBurst      = 64 << 10
	muxBusyWindow = 150 * time.Millisecond
	muxWriteStall = 10 * time.Millisecond
)

// TrackTCPMux enables sampling after a multi-session login or binding.
// Peers without that capability never take timestamps on the copy path.
func TrackTCPMux(conn net.Conn, closed <-chan struct{}) *MuxLoad {
	c, ok := conn.(*muxTLSConn)
	if !ok {
		return nil
	}
	// Keep zero available for "no sample", also under a virtual clock.
	load := &MuxLoad{closed: closed, epoch: time.Now().Add(-time.Nanosecond)}
	if c.load.CompareAndSwap(nil, load) {
		return load
	}
	return c.load.Load()
}

// Closed reports a lost physical session, not an idle work stream.
func (l *MuxLoad) Closed() bool {
	select {
	case <-l.closed:
		return true
	default:
		return false
	}
}

func (a *muxActivity) burst(now time.Duration) {
	a.bytes = 0
	if a.last != 0 && now-a.last <= muxBusyWindow {
		a.busyUntil.Store(int64(now + muxBusyWindow))
	}
	a.last = now
}

// Penalty is measured in equivalent streams, not bytes. A stalled write
// takes priority over a recent burst. Neither permanently sidelines a link.
func (l *MuxLoad) Penalty(now time.Time) int {
	if l == nil {
		return 0
	}
	t := int64(now.Sub(l.epoch))
	start := l.writing.Load()
	if (start != 0 && t-start >= int64(muxWriteStall)) || l.slowUntil.Load() > t {
		return 8
	}
	if l.rx.busyUntil.Load() > t || l.tx.busyUntil.Load() > t {
		return 2
	}
	return 0
}

func (c *muxTLSConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if load := c.load.Load(); load != nil {
		load.rx.bytes += n
		if load.rx.bytes >= muxBurst {
			load.rx.burst(time.Since(load.epoch))
		}
	}
	return n, err
}

func (c *muxTLSConn) writeRecord(p []byte) (int, error) {
	load := c.load.Load()
	if load == nil {
		return c.Conn.Write(p)
	}
	start := time.Since(load.epoch)
	load.writing.Store(int64(start))
	n, err := c.Conn.Write(p)
	end := time.Since(load.epoch)
	if end-start >= muxWriteStall {
		load.slowUntil.Store(int64(end + muxBusyWindow))
	}
	load.writing.Store(0)
	load.tx.bytes += n
	if load.tx.bytes >= muxBurst {
		load.tx.burst(end)
	}
	return n, err
}
