// Copyright 2023 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	libnet "github.com/fatedier/golib/net"
	fmux "github.com/fatedier/yamux"
	quic "github.com/quic-go/quic-go"
	"github.com/samber/lo"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	"github.com/fatedier/frp/pkg/transport"
	netpkg "github.com/fatedier/frp/pkg/util/net"
	"github.com/fatedier/frp/pkg/util/xlog"
)

// Connector is an interface for establishing connections to the server.
type Connector interface {
	Open() error
	Connect() (net.Conn, error)
	Close() error
}

type MessageConnector interface {
	Connect() (*msg.Conn, error)
	Close() error
}

type messageConnector struct {
	connector    Connector
	wireProtocol string
}

func newMessageConnector(connector Connector, wireProtocol string) *messageConnector {
	return &messageConnector{
		connector:    connector,
		wireProtocol: wireProtocol,
	}
}

func (c *messageConnector) Connect() (*msg.Conn, error) {
	conn, err := c.connector.Connect()
	if err != nil {
		return nil, err
	}
	if err = wire.WriteMagicIfV2(conn, c.wireProtocol); err != nil {
		conn.Close()
		return nil, err
	}
	work := msg.NewConn(conn, msg.NewReadWriter(conn, c.wireProtocol))
	if dc, ok := c.connector.(*defaultConnectorImpl); ok {
		work.TCPMuxTLS = dc.muxSession != nil && dc.cfg.Transport.Protocol == "tcp" && lo.FromPtr(dc.cfg.Transport.TLS.Enable)
	}
	return work, nil
}

func (c *messageConnector) Close() error {
	return c.connector.Close()
}

// defaultConnectorImpl is the default implementation of Connector for normal frpc.
type defaultConnectorImpl struct {
	ctx context.Context
	cfg *v1.ClientCommonConfig

	muxSession *fmux.Session
	muxConn    net.Conn
	pool       *muxPool
	muxBind    msg.MuxBind
	tcpTLS     *tls.Config
	cancel     context.CancelFunc
	quicConn   *quic.Conn
	closeOnce  sync.Once
}

func NewConnector(ctx context.Context, cfg *v1.ClientCommonConfig) Connector {
	return &defaultConnectorImpl{
		ctx: ctx,
		cfg: cfg,
	}
}

// Open establishes the control session. Additional TCP sessions are opened
// only when work or visitor streams need them.
func (c *defaultConnectorImpl) Open() error {
	xl := xlog.FromContextSafe(c.ctx)

	// special for quic
	if strings.EqualFold(c.cfg.Transport.Protocol, "quic") {
		var tlsConfig *tls.Config
		var err error
		sn := c.cfg.Transport.TLS.ServerName
		if sn == "" {
			sn = c.cfg.ServerAddr
		}
		if lo.FromPtr(c.cfg.Transport.TLS.Enable) {
			tlsConfig, err = transport.NewClientTLSConfigWithSystemCA(
				c.cfg.Transport.TLS.CertFile,
				c.cfg.Transport.TLS.KeyFile,
				c.cfg.Transport.TLS.TrustedCaFile,
				sn,
				c.cfg.Transport.TLS.UseSystemCa)
		} else {
			tlsConfig, err = transport.NewClientTLSConfig("", "", "", sn)
		}
		if err != nil {
			xl.Warnf("fail to build tls configuration, err: %v", err)
			return err
		}
		tlsConfig.NextProtos = []string{"frp"}

		conn, err := quic.DialAddr(
			c.ctx,
			net.JoinHostPort(c.cfg.ServerAddr, strconv.Itoa(c.cfg.ServerPort)),
			tlsConfig, &quic.Config{
				MaxIdleTimeout:     time.Duration(c.cfg.Transport.QUIC.MaxIdleTimeout) * time.Second,
				MaxIncomingStreams: int64(c.cfg.Transport.QUIC.MaxIncomingStreams),
				KeepAlivePeriod:    time.Duration(c.cfg.Transport.QUIC.KeepalivePeriod) * time.Second,
			})
		if err != nil {
			return err
		}
		c.quicConn = conn
		return nil
	}

	if !lo.FromPtr(c.cfg.Transport.TCPMux) {
		return nil
	}

	session, conn, err := c.dialMux()
	if err != nil {
		return err
	}
	c.muxSession = session
	c.muxConn = conn
	return nil
}

// Called after Login, before any worker can use the connector. Missing
// capability on a stock server must leave every stream on the login session.
func (c *defaultConnectorImpl) configureExtraMux(resp *msg.LoginResp) {
	if resp.TCPMuxTicket == "" {
		xlog.FromContextSafe(c.ctx).Infof("frps did not advertise multiple TCP sessions; using one")
		return
	}
	c.ctx, c.cancel = context.WithCancel(c.ctx)
	c.muxBind = msg.MuxBind{RunID: resp.RunID, Ticket: resp.TCPMuxTicket}
	c.pool = &muxPool{slots: make([]muxSlot, c.cfg.Transport.TCPMuxConnections)}
	c.pool.slots[0] = muxSlot{session: c.muxSession, load: transport.TrackTCPMux(c.muxConn, c.muxSession.CloseChan())}
}

func (c *defaultConnectorImpl) dialMux() (*fmux.Session, net.Conn, error) {
	conn, err := c.realConnect()
	if err != nil {
		return nil, nil, err
	}
	cfg := transport.MuxConfig(c.cfg.Transport.TCPMuxKeepaliveInterval, xlog.NewTraceWriter(xlog.FromContextSafe(c.ctx)))
	if c.cfg.Transport.Protocol == "tcp" {
		conn = transport.PrepareTCPMux(conn)
	}
	session, err := fmux.Client(conn, cfg)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	return session, conn, nil
}

// Connect returns a stream from the underlying connection, or a new TCP connection if TCPMux isn't enabled.
func (c *defaultConnectorImpl) Connect() (net.Conn, error) {
	if c.quicConn != nil {
		stream, err := c.quicConn.OpenStreamSync(context.Background())
		if err != nil {
			return nil, err
		}
		return netpkg.QuicStreamToNetConn(stream, c.quicConn), nil
	}
	if c.muxSession == nil {
		return c.realConnect()
	}
	if c.pool != nil {
		return c.openPooledStream()
	}
	return c.muxSession.Open()
}

// A secondary is not published until frps has authenticated its first stream.
// In particular, concurrent work requests cannot race the pre-login stream limit.
func (c *defaultConnectorImpl) bindMux(session *fmux.Session) error {
	stop := context.AfterFunc(c.ctx, func() { _ = session.Close() })
	defer stop()
	stream, err := session.OpenStream()
	if err != nil {
		return err
	}
	defer stream.Close()
	if err := stream.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	protocol := c.cfg.Transport.WireProtocol
	if err := wire.WriteMagicIfV2(stream, protocol); err != nil {
		return err
	}
	rw := msg.NewReadWriter(stream, protocol)
	if err := rw.WriteMsg(&c.muxBind); err != nil {
		return err
	}
	var resp msg.LoginResp
	if err := rw.ReadMsgInto(&resp); err != nil {
		return err
	}
	if resp.Error != "" || resp.RunID != c.muxBind.RunID {
		return errors.New("frps rejected secondary TCP session")
	}
	return nil
}

func (c *defaultConnectorImpl) realConnect() (net.Conn, error) {
	xl := xlog.FromContextSafe(c.ctx)
	tlsConfig := c.tcpTLS
	var err error
	tlsEnable := lo.FromPtr(c.cfg.Transport.TLS.Enable)
	if c.cfg.Transport.Protocol == "wss" {
		tlsEnable = true
	}
	if tlsEnable && tlsConfig == nil {
		sn := c.cfg.Transport.TLS.ServerName
		if sn == "" {
			sn = c.cfg.ServerAddr
		}

		tlsConfig, err = transport.NewClientTLSConfigWithSystemCA(
			c.cfg.Transport.TLS.CertFile,
			c.cfg.Transport.TLS.KeyFile,
			c.cfg.Transport.TLS.TrustedCaFile,
			sn,
			c.cfg.Transport.TLS.UseSystemCa)
		if err != nil {
			xl.Warnf("fail to build tls configuration, err: %v", err)
			return nil, err
		}
		// Open creates the primary before any workers run. Reuse its immutable
		// TLS state for secondaries only; reconnects load fresh trust material.
		if c.cfg.Transport.Protocol == "tcp" && lo.FromPtr(c.cfg.Transport.TCPMux) && c.cfg.Transport.TCPMuxConnections > 1 {
			tlsConfig.ClientSessionCache = tls.NewLRUClientSessionCache(1)
			c.tcpTLS = tlsConfig
		}
	}

	proxyType, addr, auth, err := libnet.ParseProxyURL(c.cfg.Transport.ProxyURL)
	if err != nil {
		xl.Errorf("fail to parse proxy url")
		return nil, err
	}
	dialOptions := []libnet.DialOption{}
	protocol := c.cfg.Transport.Protocol
	if algorithm := c.cfg.Transport.TCPCongestion; protocol == "tcp" && algorithm != "" {
		dialOptions = append(dialOptions, libnet.WithAfterHook(libnet.AfterHook{
			Hook: netpkg.DialHookTCPCongestion(algorithm),
		}))
	}
	if opts := c.cfg.Transport.KCP; protocol == "kcp" && opts != (v1.KCPOptions{}) {
		dialOptions = append(dialOptions, libnet.WithAfterHook(libnet.AfterHook{
			Hook: func(ctx context.Context, conn net.Conn, _ string) (context.Context, net.Conn, error) {
				return ctx, conn, transport.ApplyKCPOptions(conn, opts)
			},
		}))
	}
	switch protocol {
	case "websocket":
		protocol = "tcp"
		dialOptions = append(dialOptions, libnet.WithAfterHook(libnet.AfterHook{Hook: netpkg.DialHookWebsocket(protocol, "")}))
		dialOptions = append(dialOptions, libnet.WithAfterHook(libnet.AfterHook{
			Hook: netpkg.DialHookCustomTLSHeadByte(tlsConfig != nil, lo.FromPtr(c.cfg.Transport.TLS.DisableCustomTLSFirstByte)),
		}))
		dialOptions = append(dialOptions, libnet.WithTLSConfig(tlsConfig))
	case "wss":
		protocol = "tcp"
		dialOptions = append(dialOptions, libnet.WithTLSConfigAndPriority(100, tlsConfig))
		// Make sure that if it is wss, the websocket hook is executed after the tls hook.
		dialOptions = append(dialOptions, libnet.WithAfterHook(libnet.AfterHook{Hook: netpkg.DialHookWebsocket(protocol, tlsConfig.ServerName), Priority: 110}))
	default:
		dialOptions = append(dialOptions, libnet.WithAfterHook(libnet.AfterHook{
			Hook: netpkg.DialHookCustomTLSHeadByte(tlsConfig != nil, lo.FromPtr(c.cfg.Transport.TLS.DisableCustomTLSFirstByte)),
		}))
		dialOptions = append(dialOptions, libnet.WithTLSConfig(tlsConfig))
	}

	if c.cfg.Transport.ConnectServerLocalIP != "" {
		dialOptions = append(dialOptions, libnet.WithLocalAddr(c.cfg.Transport.ConnectServerLocalIP))
	}
	dialOptions = append(dialOptions,
		libnet.WithProtocol(protocol),
		libnet.WithTimeout(time.Duration(c.cfg.Transport.DialServerTimeout)*time.Second),
		libnet.WithKeepAlive(time.Duration(c.cfg.Transport.DialServerKeepAlive)*time.Second),
		libnet.WithProxy(proxyType, addr),
		libnet.WithProxyAuth(auth),
	)
	conn, err := libnet.DialContext(
		c.ctx,
		net.JoinHostPort(c.cfg.ServerAddr, strconv.Itoa(c.cfg.ServerPort)),
		dialOptions...,
	)
	return conn, err
}

func (c *defaultConnectorImpl) Close() error {
	c.closeOnce.Do(func() {
		if c.pool != nil {
			c.cancel()
			c.pool.closeSecondaries()
		}
		if c.quicConn != nil {
			_ = c.quicConn.CloseWithError(0, "")
		}
		if c.muxSession != nil {
			_ = c.muxSession.Close()
		}
	})
	return nil
}
