VPN dependency licenses

- github.com/pion/dtls/v3 v3.1.15: https://github.com/pion/dtls
- github.com/pion/logging v0.2.4: https://github.com/pion/logging
- github.com/pion/transport/v5 v5.0.0: https://github.com/pion/transport

License texts are copied unchanged from the pinned Go modules.

Linux TUN offload dependency:
- golang.zx2c4.com/wireguard v0.0.0-20250521234502-f333402bd9cb: https://git.zx2c4.com/wireguard-go/
  Uses the MIT-licensed TUN GSO splitter only; license text copied unchanged.
  Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.


Native datagram batching dependencies (pinned local copies):
- `third_party/pion-transport`: github.com/pion/transport/v5 v5.0.0, MIT.
- `third_party/pion-dtls`: github.com/pion/dtls/v3 v3.1.15, MIT.
  Local changes cover cancellation reuse, owned application-record delivery
  and bounded native datagram batching. Cryptographic implementations,
  authenticated wire formats and replay checks remain unchanged.
- `third_party/gorilla-websocket`: github.com/gorilla/websocket v1.5.3, BSD-style.
  License copied unchanged to gorilla-websocket.LICENSE. The only production
  extension reports a complete binary frame already buffered, without reading
  or consuming network bytes; masking and message read limits are unchanged.
- github.com/quic-go/quic-go v0.54.0 remains the unmodified upstream module;
  license copied unchanged to quic-go.LICENSE.

See the performance artifact manifest for exact modified and added files.

Standard ICE/STUN/TURN dependencies (unmodified upstream modules):
- github.com/pion/ice/v4 v4.4.9: license copied unchanged to pion-ice.LICENSE.
- github.com/pion/stun/v4 v4.0.1: license copied unchanged to pion-stun.LICENSE.
- github.com/pion/turn/v5 v5.1.2: license copied unchanged to pion-turn.LICENSE.
- github.com/pion/mdns/v2 v2.2.2: license copied unchanged to pion-mdns.LICENSE.
- github.com/pion/randutil v0.1.0: license copied unchanged to pion-randutil.LICENSE.
- github.com/google/uuid v1.6.0: license copied unchanged to google-uuid.LICENSE.

The module graph requests pion/transport v5.0.1; its local replacement continues
to use the documented v5.0.0 based batching implementation.

- github.com/wlynxg/anet v0.0.5: license copied unchanged to anet.LICENSE.

Linux UDP batching now continues only the unsent suffix after a successful
partial sendmmsg submission; it preserves submitted-prefix counts on errors
and rejects zero-progress writes. This avoids treating valid partial progress
as a DTLS fatal short write or replaying accepted datagrams.
