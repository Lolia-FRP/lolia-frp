package validation

import (
	"testing"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
)

func TestTransportTuningValidation(t *testing.T) {
	for _, tc := range []struct {
		transport v1.ClientTransportConfig
		field     string
	}{
		{v1.ClientTransportConfig{TCPMuxConnections: -1}, "tcpMuxConnections"},
		{v1.ClientTransportConfig{TCPMuxConnections: 9}, "tcpMuxConnections"},
		{v1.ClientTransportConfig{TCPMuxConnections: 2, TCPMux: new(false)}, "tcpMuxConnections"},
		{v1.ClientTransportConfig{TCPMuxConnections: 2, Protocol: "quic"}, "tcpMuxConnections"},
		{v1.ClientTransportConfig{TCPCongestion: "bbr", ProxyURL: "https://localhost"}, "tcpCongestion"},
		{v1.ClientTransportConfig{KCP: v1.KCPOptions{ImmediateFlush: true}}, "transport.kcp"},
	} {
		tc.transport.Complete()
		_, err := validateTransportConfig(&tc.transport)
		require.ErrorContains(t, err, tc.field)
	}
	for _, tc := range []struct {
		options v1.KCPOptions
		field   string
	}{
		{v1.KCPOptions{SendWindow: -1}, "sendWindow"},
		{v1.KCPOptions{ReceiveWindow: 4097}, "receiveWindow"},
		{v1.KCPOptions{Interval: 9}, "interval"},
		{v1.KCPOptions{Interval: 101}, "interval"},
		{v1.KCPOptions{MTU: 575}, "mtu"},
		{v1.KCPOptions{MTU: 1351}, "mtu"},
	} {
		client := v1.ClientTransportConfig{Protocol: "kcp", KCP: tc.options}
		client.Complete()
		_, err := validateTransportConfig(&client)
		require.ErrorContains(t, err, "transport.kcp."+tc.field)
		server := validServerConfigWithAuth(v1.AuthServerConfig{Method: v1.AuthMethodToken})
		server.Transport.KCP = tc.options
		_, err = NewConfigValidator(nil).ValidateServerConfig(server)
		require.ErrorContains(t, err, "transport.kcp."+tc.field)
	}
	require.ErrorContains(t, validateTransportTuning("unknown", v1.KCPOptions{}), "tcpCongestion")
	plain := v1.ClientTransportConfig{TCPMuxConnections: 2, TLS: v1.TLSClientConfig{Enable: new(false)}}
	plain.Complete()
	warning, err := validateTransportConfig(&plain)
	require.NoError(t, err)
	require.ErrorContains(t, warning, "using one session")
}
