package server

import (
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/transport"
	"github.com/fatedier/frp/pkg/util/util"
)

// Each login gets a fresh ticket, even when reconnecting with the same run ID.
// It is sent only over TLS, never in plugin metadata or logs.
type muxBindings struct {
	ticket   string
	sessions map[*preLoginGate]struct{}
}

// bindMux admits a new TLS session against the running control generation.
// Lock order: run gate, control lifecycle, then pre-login gate. No I/O under locks.
func (cm *ControlManager) bindMux(g *preLoginGate, bind *msg.MuxBind, protocol string) bool {
	entry, ok := cm.lockCurrentRun(bind.RunID, false)
	if !ok {
		return false
	}
	defer entry.runMu.Unlock()
	ctl := entry.ctl
	ctl.lifecycleMu.Lock()
	defer ctl.lifecycleMu.Unlock()
	bindings := ctl.mux
	if ctl.state != controlStateRunning || bindings == nil || ctl.sessionCtx.WireProtocol != protocol ||
		len(bindings.sessions) >= v1.MaxTCPMuxConnections-1 || !util.ConstantTimeEqString(bindings.ticket, bind.Ticket) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// No other pre-login stream may already be executing on this session.
	if g.done || g.loggedIn || g.accepted != 1 {
		return false
	}
	if bindings.sessions == nil {
		bindings.sessions = make(map[*preLoginGate]struct{})
	}
	bindings.sessions[g] = struct{}{}
	g.owner = ctl
	g.load = transport.TrackTCPMux(g.muxConn, g.muxDone)
	g.loggedIn = true
	g.timer.Stop()
	return true
}

func (ctl *Control) closeMuxBindings() {
	ctl.lifecycleMu.Lock()
	bindings := ctl.mux
	ctl.mux = nil
	ctl.lifecycleMu.Unlock()
	if bindings != nil {
		for g := range bindings.sessions {
			g.closeConn()
		}
	}
}
