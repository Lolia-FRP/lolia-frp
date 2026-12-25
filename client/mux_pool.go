package client

import (
	"net"
	"sync"
	"time"

	fmux "github.com/fatedier/yamux"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/transport"
	"github.com/fatedier/frp/pkg/util/xlog"
)

// One pool per negotiated login, with the already-open control session at
// index zero. Never hold mu over network I/O, including yamux.Open.
type muxPool struct {
	mu     sync.Mutex
	slots  []muxSlot
	next   int
	reaper *time.Timer
}

type muxSlot struct {
	session   *fmux.Session
	load      *transport.MuxLoad
	idleSince time.Time
	opening   int // reservations not yet visible in NumStreams
	dialing   bool
	retryAt   time.Time
}

// reserve prefers a warm idle session over another handshake. Include
// reservations so a concurrent burst cannot all choose the same idle session.
// The caller owns either one open reservation or one background dial.
func (p *muxPool) reserve(expand bool) (*muxSlot, *fmux.Session) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	best, spare, load := -1, -1, 0
	for offset := range p.slots {
		i := (p.next + offset) % len(p.slots)
		s := &p.slots[i]
		if s.session == nil || s.session.IsClosed() {
			if expand && i != 0 && spare == -1 && !s.dialing && s.opening == 0 && !now.Before(s.retryAt) {
				spare = i
			}
			continue
		}
		streams := s.session.NumStreams()
		if i == 0 {
			// The permanent login stream is not a work or visitor stream.
			streams = max(0, streams-1)
		}
		streams += s.opening
		if streams != 0 {
			streams += s.load.Penalty(now)
		}
		if best == -1 || streams < load {
			best, load = i, streams
			if load == 0 {
				break
			}
		}
	}
	if best == -1 {
		return nil, nil
	}
	if load > 0 && spare != -1 {
		s := &p.slots[spare]
		s.dialing = true
		return s, nil
	}
	p.next = (best + 1) % len(p.slots)
	s := &p.slots[best]
	s.idleSince = time.Time{}
	s.opening++
	return s, s.session
}

// Bound the cold-start cost to one request per new session. A slow bind
// continues warming the pool but never receives a copy of the work request.
const muxWarmupBudget = 250 * time.Millisecond

func (c *defaultConnectorImpl) openPooledStream() (net.Conn, error) {
	p := c.pool
	if c.ctx.Err() != nil || c.muxSession.IsClosed() {
		return nil, net.ErrClosed
	}
	slot, session := p.reserve(true)
	if slot != nil && session == nil {
		ready := make(chan struct{})
		go c.warmMux(slot, ready)
		select {
		case <-ready:
			// The binding stream can still be awaiting the peer's FIN.
			// Give the first request to the freshly authenticated session.
			p.mu.Lock()
			if slot.session != nil && !slot.session.IsClosed() {
				session = slot.session
				slot.idleSince = time.Time{}
				slot.opening++
			}
			p.mu.Unlock()
		case <-time.After(muxWarmupBudget):
		case <-c.ctx.Done():
			return nil, net.ErrClosed
		}
		if session == nil {
			slot, session = p.reserve(false)
		}
	}
	if session == nil {
		return nil, net.ErrClosed
	}
	defer func() {
		p.mu.Lock()
		slot.opening--
		p.mu.Unlock()
	}()
	if c.ctx.Err() != nil || c.muxSession.IsClosed() {
		return nil, net.ErrClosed
	}
	conn, err := session.Open()
	if err != nil && session != c.muxSession && c.ctx.Err() == nil {
		// Opening failed before the caller could write. Never replay user data.
		return c.muxSession.Open()
	}
	return conn, err
}

func (c *defaultConnectorImpl) warmMux(slot *muxSlot, ready chan<- struct{}) {
	defer close(ready)
	session, conn, err := c.dialMux()
	if err == nil {
		err = c.bindMux(session)
	}
	p := c.pool
	p.mu.Lock()
	slot.dialing = false
	if err == nil && c.ctx.Err() == nil && !c.muxSession.IsClosed() {
		*slot = muxSlot{session: session, load: transport.TrackTCPMux(conn, session.CloseChan())}
		if p.reaper == nil {
			p.reaper = time.AfterFunc(muxIdleTimeout, p.reapIdle)
		}
		p.mu.Unlock()
		return
	}
	slot.retryAt = time.Now().Add(time.Second)
	p.mu.Unlock()
	if session != nil {
		_ = session.Close()
	}
	if err != nil && c.ctx.Err() == nil {
		xlog.FromContextSafe(c.ctx).Warnf("additional TCP mux session unavailable: %v", err)
	}
}

const muxIdleTimeout = time.Minute

// One timer per expanded pool. Two empty observations are required; even a
// short reservation between sweeps clears idleSince. Never close a parked
// work stream, a visitor, or a session reserved by a concurrent Open.
func (p *muxPool) reapIdle() {
	p.dropSecondaries(time.Now())
}

// Called after cancellation, so an in-flight dial cannot publish later.
func (p *muxPool) closeSecondaries() {
	p.dropSecondaries(time.Time{})
}

func (p *muxPool) dropSecondaries(now time.Time) {
	var closing [v1.MaxTCPMuxConnections - 1]*fmux.Session
	p.mu.Lock()
	again := false
	for i := 1; i < len(p.slots); i++ {
		s := &p.slots[i]
		if s.session == nil || s.dialing {
			continue
		}
		if !now.IsZero() && !s.session.IsClosed() {
			if s.opening > 0 || s.session.NumStreams() > 0 {
				s.idleSince = time.Time{}
			} else if s.idleSince.IsZero() {
				s.idleSince = now
			}
			if s.idleSince.IsZero() || now.Sub(s.idleSince) < muxIdleTimeout {
				again = true
				continue
			}
		}
		closing[i-1], s.session, s.load = s.session, nil, nil
	}
	if p.reaper != nil {
		if again {
			p.reaper.Reset(muxIdleTimeout)
		} else {
			p.reaper.Stop()
			p.reaper = nil
		}
	}
	p.mu.Unlock()
	for _, session := range closing {
		if session != nil {
			_ = session.Close()
		}
	}
}
