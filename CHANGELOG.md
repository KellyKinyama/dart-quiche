## Unreleased

- **Lost control frames are sent again** (RFC 9000 §13.3, Q3): MAX_DATA,
  MAX_STREAM_DATA and MAX_STREAMS (at their current values), RESET_STREAM,
  STOP_SENDING, NEW_CONNECTION_ID, RETIRE_CONNECTION_ID, NEW_TOKEN and
  HANDSHAKE_DONE. They were neither tracked nor repeated, so one lost
  credit update stalled a stream for good. Packets carrying only control
  frames are now ack-eliciting, as the RFC defines them.
- **Merge of `main` onto `fix/cpp-port-defects`** (protocol correctness
  wins): the review fixes D1-D29 are kept as they were; the features of
  `main` below are ported on top of them. Found on the way:
  - **Congestion window never grew**: a sender counted as
    application-limited whenever bytes in flight were below the window, but
    `send` stops a full packet short of it, so every packet was
    application-limited. Now only with room for another full packet.
  - **Active peer connection ID**: retire_prior_to moving off the active ID
    left `activePeerConnectionIdSeq` behind, so `switchPeerConnectionId`
    could pick an ID already retired.
  - **Mutual TLS with message reassembly**: the client's Certificate and
    CertificateVerify are read message by message (D6) like its Finished;
    an empty Certificate is reported as no certificate.
- **Client Initial padding when closing** (RFC 9000 §14.1, Q1): D17 pads
  the Initials `send` builds; the CONNECTION_CLOSE a client sends during
  the handshake is padded too.
- **Flow control windows auto-tune** (Q2): windows double, up to 16 MiB,
  when the peer uses one up within two RTTs, as quiche does (D10 seeds them
  from the advertised limits).
- **Connection ID rotation** (RFC 9000 §9.5): `issueSpareConnectionIds`
  keeps the peer supplied with unused IDs (up to its
  `active_connection_id_limit`, with random reset tokens);
  `switchPeerConnectionId` moves to one after a change of address and
  retires the old; `takeRetiredLocalConnectionIds` reports the IDs the
  peer retired, for routing tables. A NEW_CONNECTION_ID whose
  retire_prior_to retires the active ID moves to the oldest left (it kept
  sending to the retired one). `RoqSession` uses all of it.
- **Congestion state reset on a new path** (RFC 9000 §9.4):
  `Connection.resetCongestionForNewPath` restarts the congestion window
  and RTT estimate; `RoqSession` calls it when the client rebinds and
  when the server follows a client to a new IP (not a port-only NAT
  rebinding).
- **Congestion control is enforced**: new STREAM and DATAGRAM data waits
  while bytes in flight fill the congestion window (it was computed but
  never applied). DATAGRAM frames count as in flight and ack-eliciting
  (RFC 9221 §5.4) but aren't resent; queued datagrams beyond
  `maxQueuedDatagrams` drop the oldest (`dgramDropped`).
  `Connection.enforceCongestionWindow` turns it off.
- **Mutual TLS**: `TlsServerDriver(clientCertSha256:)` sends a
  CertificateRequest and accepts only that client certificate (its
  CertificateVerify checked); `TlsClientDriver(clientCertificate:)`
  answers one. `peerCertificate` on both.
- RoQ: `RoqSession.server(requireClientCertificate:, clientCertSha256:)`
  pins the client by its SDP fingerprint, holding its first packets
  until the pin is known; `RoqSession.client(clientCertificate:)`.
  `sendRateEstimate`, `rtt` and `datagramsDropped` for rate adaptation.
- RTP over QUIC (draft-ietf-avtcore-rtp-over-quic-14, ALPN `roq-14`):
  `package:dart_quiche/roq.dart` with the wire format (flow identifiers,
  DATAGRAM and stream framing, error codes) and `RoqSession`, an endpoint
  on its owner's UDP socket: server or client, certificate pinned by its
  SDP fingerprint (`roqFingerprint`, `roqFingerprintDigest`), connection
  migration with path validation and the 3x amplification limit.
- `TlsClientDriver(pinnedCertSha256:)` accepts the server certificate by
  its SHA-256 alone (as an SDP `a=fingerprint`); `peerCertificate`.
- DATAGRAM frames are packed within each packet's payload budget (with
  the STREAM frames); a burst no longer makes oversized packets.
- `Connection.ping()`: an ack-eliciting PING on the next 1-RTT packet
  (keep-alive, path probing).
- `Connection.readableStreamIds`: the streams with data, a FIN or a
  reset to read, so applications needn't scan `streamIds`.
- `Connection.isPathChallengeAnswered(challenge)`: per-challenge path
  validation, for connection migration (`isPathValidated` is sticky).
- Fix: a FIN written after a stream's data went out (`streamSend(id,
  empty, fin: true)`) was never sent; it is now sent on its own and
  retransmitted if lost. A stream is freed only once its FIN is acked.
- `loadSystemTrustStore()` / `loadSystemTrustStoreAsync()`: the OS
  root certificates as a `TrustStore`. `TrustStore` keeps several
  anchors per subject, ignores duplicates, and `addPem(skipInvalid:)`
  skips certificates it can't parse.
- `installInitialKeys` (`handshake_keys.dart`) is exported.
- The TLS internals no longer print: debug output goes through
  `quicheDebugLogging` (off by default).

## 0.1.0-dev.2

- Public API additions in response to xmppx_quic integration feedback
  (see [`doc/xmppx-feedback-response.md`](doc/xmppx-feedback-response.md)):
  - `TlsClientDriver` gains `alpns: List<String>` constructor param
    (default `['h3']`) plus a `negotiatedAlpn` getter parsed from the
    server's EncryptedExtensions ALPN extension (RFC 7301 §3.2).
  - `TlsServerDriver` gains `alpn: String` constructor param (default
    `'h3'`) that is now threaded into the EE flight, plus a
    `negotiatedAlpn` getter that returns the configured value once the
    handshake flight has staged.
  - `Connection.sendNext()` — single-call wrapper over
    `sendDatagram([Epoch.initial, Epoch.handshake, Epoch.application])`
    (RFC 9000 §12.2 ordering).
  - `Connection.closeApplication({appErrorCode, reason})` — ergonomic
    wrapper around the existing `Connection.close()` for app-level
    CONNECTION_CLOSE (RFC 9000 §10.2.1).
- Re-exports promoted to the top-level `package:dart_quiche/dart_quiche.dart`
  library: `tls_driver.dart`, `tls_handshake.dart`, `cert_utils.dart`
  (so `TlsClientDriver` / `TlsServerDriver` / `generateSelfSignedP256Cert`
  no longer require `import 'package:dart_quiche/src/...'`).
- 491 unit tests (5 new in `test/xmppx_feedback_surface_test.dart`).

## 0.1.0-dev.1

- First pre-release on pub.dev.
- Pure-Dart QUIC v1 transport: TLS 1.3 handshake (X25519, AES-GCM,
  ChaCha20-Poly1305), packet protection, loss recovery, congestion
  control (Reno, CUBIC, BBR), pacing, DPLPMTUD opt-in, anti-amplification,
  active connection-ID rotation, RFC 9000 §10.3 stateless-reset detector
  with seq-0 binding from peer `stateless_reset_token` TP, NEW_TOKEN
  round-trip (RFC 9000 §8.1.3), DATAGRAM frames, key update,
  resumption / 0-RTT (in-process end-to-end; public-Internet replay
  WIP).
- HTTP/3 + QPACK (static + proactive dynamic inserts), WebTransport
  capsules and per-session streams.
- qlog NDJSON emitter for `packet_sent` / `packet_received` /
  `packets_acked` / `metrics_updated` events.
- 486 unit tests + 9/9 public-Internet HTTP/3 interop.

## 1.0.0

- Initial version.
