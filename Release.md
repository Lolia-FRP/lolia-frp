## Features

* LoliaFRP v0.72.2 includes upstream frp v0.72.1. Existing configurations do not require migration.
* Set `transport.tcpMuxConnections` on Lolia frpc to spread concurrent streams across up to eight authenticated TCP sessions. The default is one. A stock server or a connection without TLS stays on one session. Individual streams are never split or replayed.
* Lolia clients and servers can tune KCP windows, update interval, MTU and flushing separately. Linux also supports a per-socket TCP congestion algorithm. Set these options only on endpoints that support them.

## Improvements

* New work avoids busy links when another session is available. Unused secondary sessions are reclaimed without closing pre-opened streams.
* TCP mux prioritizes keepalives, keeps the stock receive window on frpc and grows it on demand on frps.
* Reduced CPU and memory overhead when forwarding UDP packets with the binary codec.
* Reduced TLS writes during bulk TCP transfers. TCP mux relays over TLS release expanded copy buffers during idle periods without disconnecting users. Linux adapts the unsent-data threshold on busy TLS mux sockets without changing system settings.

## Fixes

* Fixed a port allocation race in frps where two proxies could be assigned the same port when a proxy reused its reserved port.
* frps now releases listeners that were already opened when service initialization fails.
* Fixed tcpmux and HTTP virtual-host listeners not closing their underlying listener when the muxer failed to start, and made WebSocket listener shutdown release the underlying listener.
* Fixed `pprof_enable` in the legacy server configuration being ignored unless dashboard TLS was enabled.
* xtcp now only serves QUIC connections from the peer address obtained during NAT hole punching.
* Fixed frps delaying new WebSocket and KCP client connections while it waited for the first byte of an idle connection.
* Fixed HTTP vhost requests that match no route being forwarded to the reverse proxy; they now receive a 404 response directly.
* frps now closes a multiplexed connection that opens more than two streams before login or that does not complete login within 30 seconds, and bounds the time it spends writing pre-login error replies.
* Fixed tcpmux httpconnect proxies ignoring `httpPassword` when `httpUser` was empty, so no authentication was performed; either configured field now enables authentication.
* A slow secondary TCP handshake no longer blocks a work request for the entire login timeout. Pending work from a lost session is discarded before assigning a user connection.
* The client dial timeout now includes proxy and TLS handshakes and KCP name resolution.
* Setting `log.level = "trace"` now shows diagnostic messages instead of falling back to `info`.
* Fixed xtcp visitor `allowUsers` not being enforced when the hole punching session was created directly.
