// Copyright (C) 2018-2024, Cloudflare, Inc.
// SPDX-License-Identifier: BSD-2-Clause
//
// TLS-side driver wrappers that bind a `TlsServerHandshake` /
// `TlsClientHandshake` to a `Connection`. They poll each epoch's CRYPTO
// recv stream, feed bytes into the TLS state machine, install the keys
// the schedule produces, and stage outbound TLS messages onto the
// matching CRYPTO send stream — so callers only need to push/pull
// network packets through `Connection.recv` / `Connection.send`.

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'package:dart_quiche/src/_pdq/buffer.dart' show QuicBuffer;
import 'package:dart_quiche/src/_pdq/handshake/server_hello.dart'
    show ServerHello;

import 'cert_chain.dart' show TrustStore, validateCertChain;
import '_pdq/handshake/tls_server_builder.dart'
    as builder
    show CertificateEntry, buildCertificate, buildServerCertificateVerify;
import 'cert_utils.dart'
    show
        certIsCurrentlyValid,
        extractEcdsaPublicKeyFromCertificateDer,
        extractRsaPublicKeyFromCertificateDer,
        hostnameMatchesCert,
        verifyEcdsaP256,
        verifyRsaPssSha256;
import 'connection.dart';
import 'crypto.dart' show Algorithm;
import 'handshake_keys.dart';
import 'packet_type.dart';
import 'resumption.dart' show ResumptionState, SessionTicket;
import 'ticket_store.dart';
import 'tls_handshake.dart';
import 'transport_params.dart';

const int _groupX25519 = 0x001d;

// TLS 1.3 handshake message types (RFC 8446 §B.3).
const int _hsEncryptedExtensions = 0x08;
const int _hsCertificate = 0x0b;
const int _hsCertificateVerify = 0x0f;
const int _hsCertificateRequest = 0x0d;

// TLS 1.3 extension types relevant to ALPN extraction (RFC 7301 §3.1).
const int _extAlpn = 0x0010;

// SignatureScheme values (RFC 8446 §4.2.3).
const int _sigSchemeEcdsaP256Sha256 = 0x0403;
const int _sigSchemeRsaPssRsaeSha256 = 0x0804;

/// Server-side TLS driver. Consumes the ClientHello off the Initial
/// CRYPTO stream, runs the key schedule, installs handshake +
/// application keys, and stages the Handshake-epoch flight
/// (EncryptedExtensions || Certificate || CertificateVerify).
class TlsServerDriver {
  final Connection conn;
  final TlsServerHandshake tls;
  final EcdsaCert serverCert;

  /// The Original Destination CID the client used in its first Initial
  /// — echoed inside `original_destination_connection_id` transport
  /// parameter in EncryptedExtensions.
  final Uint8List originalDcid;

  /// ALPN protocol the server supports when [alpns] is not given
  /// (RFC 7301 §3.2). Defaults to `'h3'`. Use a non-`'h3'` value (e.g.
  /// `'xmpp-client'` per XEP-0467) for non-HTTP/3 deployments.
  final String alpn;

  /// The server's ALPN protocols in preference order ([alpn] alone when
  /// null). The first one the client also offers is selected; a client
  /// that offers none of them fails with `no_application_protocol`.
  final List<String>? alpns;

  List<String> get _preference => alpns ?? [alpn];

  bool _processedCh = false;
  bool _sentFlight = false;
  bool _completedHandshake = false;
  bool _failed = false;
  String? _selectedAlpn;
  // CRYPTO bytes received but not yet parsed, per epoch.
  final BytesBuilder _initialIn = BytesBuilder();
  final BytesBuilder _handshakeIn = BytesBuilder();

  // A client's Certificate and CertificateVerify (mutual TLS), as received,
  // its leaf, and whether its CertificateVerify checked out.
  final BytesBuilder _clientAuth = BytesBuilder();
  Uint8List? _clientLeaf;
  bool _clientVerified = false;
  bool _zeroRttAccepted = false;
  Algorithm? _earlyAlg;
  Uint8List? _earlyClientTrafficSecret;
  Uint8List? _shBytes;
  Uint8List? _flightBytes;
  Uint8List? _sharedSecret;
  HandshakeSecrets? secrets;

  /// Optional in-memory ticket store. When non-null, the server will
  /// attempt to accept 0-RTT by looking up the first `pre_shared_key`
  /// identity offered in the ClientHello, validating its binder, and
  /// installing early-data decryption keys via
  /// [Connection.enableZeroRttRecv]. Issuing NewSessionTicket and
  /// populating the store is the embedding application's job.
  final TicketStore? ticketStore;

  /// SHA-256 of the DER certificate the client must present (mutual TLS,
  /// RFC 8446 §4.3.2): the server sends a CertificateRequest and accepts
  /// only that certificate, whose CertificateVerify must hold (as an SDP
  /// `a=fingerprint` binds a DTLS-SRTP peer, RFC 8122). `null`: no client
  /// certificate is asked for.
  final Uint8List? clientCertSha256;

  /// The client's certificate (DER), once verified.
  Uint8List? get peerCertificate => _peerCertificate;
  Uint8List? _peerCertificate;

  TlsServerDriver({
    required this.conn,
    required this.serverCert,
    required this.originalDcid,
    this.alpn = 'h3',
    this.alpns,
    TlsServerHandshake? tls,
    this.ticketStore,
    this.clientCertSha256,
  }) : tls = tls ?? TlsServerHandshake();

  /// The ALPN protocol selected from the client's offer, once the server
  /// has staged its handshake flight; otherwise null.
  String? get negotiatedAlpn => _sentFlight ? _selectedAlpn : null;

  /// True when the handshake was refused (no common ALPN protocol); the
  /// connection has a CONNECTION_CLOSE queued.
  bool get failed => _failed;

  /// True once the server has finished installing handshake-traffic +
  /// application-traffic keys.
  bool get keysInstalled => _processedCh;

  /// True once the EE||Cert||CV flight has been staged.
  bool get flightStaged => _sentFlight;

  /// True once the client Finished has been verified and Initial keys
  /// have been dropped (RFC 9001 §4.9.1).
  bool get handshakeComplete => _completedHandshake;

  /// True if the server validated a PSK binder on the incoming
  /// ClientHello and installed early-data decryption keys.
  bool get zeroRttAccepted => _zeroRttAccepted;

  /// Advance the TLS state machine as far as available CRYPTO bytes
  /// permit. Returns true if any transition occurred.
  bool poll() {
    var advanced = false;

    if (!_processedCh && !_failed) {
      _drainCrypto(conn, Epoch.initial, _initialIn);
      final chBytes = _takeHandshakeMessage(_initialIn);
      if (chBytes != null) {
        {
          if (chBytes[0] != 0x01) {
            throw StateError('expected ClientHello (type 0x01), got 0x${chBytes[0].toRadixString(16)}');
          }
          final sh = tls.acceptClientHello(Uint8List.fromList(chBytes));
          // RFC 9001 §8.1 / RFC 7301 §3.2: pick the first protocol we
          // prefer that the client offered; with none (or no ALPN
          // extension at all) the handshake fails with
          // no_application_protocol, before any ServerHello is sent.
          final offered = tls.peerClientHello?.alpnProtocols ?? const <String>[];
          final selected = _preference.where(offered.contains).firstOrNull;
          if (selected == null) {
            _failed = true;
            conn.close(
              errorCode: 0x0100 + 120, // CRYPTO_ERROR(no_application_protocol)
              reason: Uint8List.fromList('no common ALPN; offered $offered'.codeUnits),
            );
            return true;
          }
          _selectedAlpn = selected;

          conn.spaces
              .crypto(Epoch.initial)
              .cryptoStream
              .send
              .write(sh.bytes, false);
          _shBytes = Uint8List.fromList(sh.bytes);

          final clientPub = tls.peerClientHello!.keyShares!
              .firstWhere((k) => k.group == _groupX25519)
              .pub;
          final shared = x25519ShareSecret(
            privateKey: tls.keyPair.privateKeyBytes,
            publicKey: clientPub,
          );
          _sharedSecret = shared;
          final transcriptAfterSh = HandshakeSecrets.transcriptHash(
            Uint8List.fromList([...tls.peerClientHelloBytes!, ...sh.bytes]),
          );
          // Handshake secrets only: application secrets need the
          // transcript through the server Finished (RFC 8446 §7.1) and are
          // derived and installed once the flight is built below (D8).
          final s = HandshakeSecrets.derive(
            sharedSecret: shared,
            transcriptHashAfterServerHello: transcriptAfterSh,
            transcriptHashAfterServerFinished: transcriptAfterSh,
          );
          secrets = s;
          conn.spaces.installHandshakeKeys(s, isServer: true);
          // RFC 9001 §5.7: replay any Handshake packets that arrived
          // before we had keys.
          conn.processBufferedPackets();

          // RFC 9000 §7.4: ingest the peer's quic_transport_parameters
          // extension from the ClientHello and seed the matching
          // peer-side state on the Connection.
          final peerTpRaw = tls.peerClientHello?.quicTransportParametersRaw;
          if (peerTpRaw != null) {
            final peerTp = TransportParams.decode(peerTpRaw, true);
            conn.applyPeerTransportParams(peerTp);
          }

          _maybeAcceptZeroRtt();

          _processedCh = true;
          advanced = true;
        }
      }
    }

    if (_processedCh && !_sentFlight) {
      final flight = tls.buildHandshakeFlight(
        serverCert: serverCert,
        originalDestinationCid: originalDcid,
        initialSourceCid: conn.localCid,
        alpn: _selectedAlpn!,
        requestClientCertificate: clientCertSha256 != null,
      );
      final flightThroughCv = Uint8List.fromList([
        ...flight.encryptedExtensions,
        ...?flight.certificateRequest,
        ...flight.certificate,
        ...flight.certificateVerify,
      ]);
      // RFC 8446 §4.4.4: server Finished is computed over
      // Transcript-Hash(ClientHello..CertificateVerify) keyed by the
      // server handshake-traffic secret.
      final transcriptAfterCv = HandshakeSecrets.transcriptHash(
        Uint8List.fromList([
          ...tls.peerClientHelloBytes!,
          ..._shBytes!,
          ...flightThroughCv,
        ]),
      );
      final serverVerifyData = secrets!.finishedVerifyData(
        trafficSecret: secrets!.sHandshakeTraffic,
        transcriptHash: transcriptAfterCv,
      );
      final serverFinished = buildFinishedMessage(serverVerifyData);
      final concatenated = Uint8List.fromList([
        ...flightThroughCv,
        ...serverFinished,
      ]);
      // RFC 8446 §7.1: c_ap_traffic / s_ap_traffic use a transcript
      // hash that INCLUDES server Finished; install application keys
      // derived from it.
      final transcriptAfterServerFinished = HandshakeSecrets.transcriptHash(
        Uint8List.fromList([
          ...tls.peerClientHelloBytes!,
          ..._shBytes!,
          ...concatenated,
        ]),
      );
      final transcriptAfterSh = HandshakeSecrets.transcriptHash(
        Uint8List.fromList([...tls.peerClientHelloBytes!, ..._shBytes!]),
      );
      final s2 = HandshakeSecrets.derive(
        sharedSecret: _sharedSecret!,
        transcriptHashAfterServerHello: transcriptAfterSh,
        transcriptHashAfterServerFinished: transcriptAfterServerFinished,
      );
      secrets = s2;
      conn.spaces.installApplicationKeys(s2, isServer: true);
      // RFC 9001 §4.6: keep the 0-RTT Open until the client's
      // Finished proves it has transitioned to 1-RTT, so re-apply the
      // early-data Open that the post-server-finished install just
      // clobbered. The 1-RTT Open is reinstalled when the client
      // Finished is processed below.
      if (_zeroRttAccepted) {
        conn.enableZeroRttRecv(
          alg: _earlyAlg!,
          clientEarlyTrafficSecret: _earlyClientTrafficSecret!,
        );
      }
      conn.processBufferedPackets();
      conn.spaces
          .crypto(Epoch.handshake)
          .cryptoStream
          .send
          .write(concatenated, false);
      _flightBytes = concatenated;
      _sentFlight = true;
      advanced = true;
    }

    if (_sentFlight && !_completedHandshake) {
      _drainCrypto(conn, Epoch.handshake, _handshakeIn);
      final transcriptPrefix = [
        ...tls.peerClientHelloBytes!,
        ..._shBytes!,
        ..._flightBytes!,
      ];
      final pin = clientCertSha256;
      Uint8List? msg;
      while (!_completedHandshake &&
          (msg = _takeHandshakeMessage(_handshakeIn)) != null) {
        final m = msg!;
        final type = m[0];
        final body = Uint8List.sublistView(m, 4);
        // Asked for one (RFC 8446 §4.4): the client's Certificate, then
        // its CertificateVerify over the transcript through it, then
        // Finished.
        if (pin != null && type == _hsCertificate && _clientLeaf == null) {
          // An empty certificate_list (RFC 8446 §4.4.2.4): it has none.
          final ctx = body.isEmpty ? 0 : body[0];
          if (body.length < 4 + ctx ||
              (body[1 + ctx] | body[2 + ctx] | body[3 + ctx]) == 0) {
            throw StateError('client did not present a certificate');
          }
          final leaf = _extractLeafCertDer(body);
          final got = Uint8List.fromList(crypto.sha256.convert(leaf).bytes);
          if (!_constantTimeEq(got, pin)) {
            throw StateError('client certificate does not match the pin');
          }
          _clientLeaf = leaf;
          _clientAuth.add(m);
          continue;
        }
        if (pin != null &&
            type == _hsCertificateVerify &&
            _clientLeaf != null &&
            !_clientVerified) {
          _checkCertificateVerify(
            leafDer: _clientLeaf!,
            cvBody: body,
            transcriptHash: HandshakeSecrets.transcriptHash(
              Uint8List.fromList([...transcriptPrefix, ..._clientAuth.toBytes()]),
            ),
            context: 'TLS 1.3, client CertificateVerify',
          );
          _clientVerified = true;
          _clientAuth.add(m);
          continue;
        }
        if (type != 0x14) {
          throw StateError('unexpected client handshake message (type $type)');
        }
        if (pin != null && !_clientVerified) {
          throw StateError('client did not present a certificate');
        }
        final received = FinishedMessage.parse(
          QuicBuffer(data: Uint8List.fromList(body)),
        ).verifyData;
        final transcriptAfterCV = HandshakeSecrets.transcriptHash(
          Uint8List.fromList([...transcriptPrefix, ..._clientAuth.toBytes()]),
        );
        final expected = secrets!.finishedVerifyData(
          trafficSecret: secrets!.cHandshakeTraffic,
          transcriptHash: transcriptAfterCV,
        );
        if (!_constantTimeEq(received, expected)) {
          throw StateError('client Finished verify_data mismatch');
        }
        _peerCertificate = _clientLeaf;
        // The server's handshake is confirmed on completion (RFC 9001
        // §4.1.2); Initial and Handshake keys go per §4.9.
        conn.confirmHandshake();
        _completedHandshake = true;
        advanced = true;
      }
    }

    // RFC 9001 §6: KeyUpdate is forbidden in QUIC, and a client sends no
    // other post-handshake message, so any 1-RTT CRYPTO data is an
    // unexpected_message connection error.
    if (_completedHandshake && !_failed) {
      final recv = conn.spaces.crypto(Epoch.application).cryptoStream.recv;
      if (recv.ready()) {
        _failed = true;
        conn.close(
          errorCode: 0x0100 + 10, // CRYPTO_ERROR(unexpected_message)
          reason: Uint8List.fromList('post-handshake TLS message from client'.codeUnits),
        );
        return true;
      }
    }

    return advanced;
  }

  /// Inspect the just-parsed ClientHello for a `pre_shared_key` +
  /// `early_data` offer. If [ticketStore] holds a matching, fresh
  /// entry and the first binder validates, derive the
  /// client_early_traffic_secret and install the early-data Open on
  /// the application epoch via [Connection.enableZeroRttRecv].
  ///
  /// Failures (missing store, identity miss, expired entry, binder
  /// mismatch) silently fall back to a full handshake — the peer
  /// will simply receive no EE `early_data` extension and discard
  /// its 0-RTT packets per RFC 9001 §4.6.
  void _maybeAcceptZeroRtt() {
    final store = ticketStore;
    if (store == null) return;
    final ch = tls.peerClientHello;
    if (ch == null) return;
    final ppsk = ch.parsedPreSharedKey;
    if (ppsk == null || ppsk.identities.isEmpty) return;
    if (!ch.offeredEarlyData) return;

    final entry = store.lookup(ppsk.identities.first.identity);
    if (entry == null || !entry.supportsEarlyData) return;

    final psk = HandshakeSecrets.pskFromResumptionSecret(
      entry.alg,
      entry.resumptionMasterSecret,
      entry.ticketNonce,
    );

    // RFC 8446 §4.2.11.2: binder transcript is the wire ClientHello
    // prefix that stops at the start of the binders_list_length field.
    final chWire = tls.peerClientHelloBytes!;
    final truncated = Uint8List.sublistView(
      chWire,
      0,
      4 + ppsk.bindersListOffsetInBody,
    );
    final expected = HandshakeSecrets.pskBinder(
      alg: entry.alg,
      psk: psk,
      truncatedClientHello: truncated,
    );
    if (!_constantTimeEq(ppsk.binders.first, expected)) return;

    // Early secret is HKDF-Extract(0, PSK); the full CH is in the
    // transcript when deriving c_e_traffic (RFC 8446 §7.1).
    final earlySecret = HandshakeSecrets.earlySecretFromPsk(entry.alg, psk);
    final transcriptAfterCh = HandshakeSecrets.transcriptHash(
      chWire,
      alg: entry.alg,
    );
    final cets = HandshakeSecrets.clientEarlyTrafficSecret(
      entry.alg,
      earlySecret,
      transcriptAfterCh,
    );
    conn.enableZeroRttRecv(alg: entry.alg, clientEarlyTrafficSecret: cets);
    _earlyAlg = entry.alg;
    _earlyClientTrafficSecret = cets;
    _zeroRttAccepted = true;
    // Anti-replay (RFC 8446 §8.1): burn the ticket now that it has been
    // accepted, so a replayed 0-RTT carrying the same identity misses the
    // lookup and is forced into a full 1-RTT handshake.
    store.consume(ppsk.identities.first.identity);
  }
}

bool _constantTimeEq(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var diff = 0;
  for (var i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

/// Client-side TLS driver. Stages the ClientHello, then on each `poll`
/// consumes whichever epoch's CRYPTO recv stream has fresh bytes:
/// Initial → ServerHello (derives shared secret, installs keys);
/// Handshake → EE||Cert||CV (computes Finished and stages it on the
/// Handshake send stream).
///
/// This driver validates the server `CertificateVerify` signature
/// (RFC 8446 §4.4.3) against the leaf certificate's SPKI public key
/// and — unless [verifyHostname] is `false` — that the leaf cert's
/// `subjectAltName` covers [hostname] (RFC 6125 §6). It does **not**
/// yet validate the certificate chain itself (no trust-store / issuer
/// check).
class TlsClientDriver {
  final Connection conn;
  final TlsClientHandshake tls;
  final String hostname;

  /// When true (default), the client verifies the server's leaf cert
  /// SAN covers [hostname]. Tests using self-signed certs whose SAN
  /// does not match the requested hostname can opt out by passing
  /// `false`.
  final bool verifyHostname;

  /// When true (default), the client rejects a leaf cert that is
  /// expired or not yet valid (RFC 5280 §4.1.2.5). Tests replaying a
  /// fixed cert fixture outside its window can opt out by passing
  /// `false`.
  final bool verifyValidity;

  /// Optional set of trust anchors. When provided, the client performs
  /// full chain-to-root path validation (RFC 5280 §6 subset) of the
  /// server's certificate_list in addition to the transcript-signature,
  /// hostname, and validity checks. When null, trust is pin/transcript
  /// based only (suitable behind a trusted TLS terminator).
  final TrustStore? trustStore;

  /// SHA-256 of the DER leaf certificate the server must present (a
  /// fingerprint learnt out of band, e.g. an SDP `a=fingerprint`, RFC
  /// 8122). When set, the certificate is accepted on that match alone:
  /// [hostname], validity and [trustStore] checks are skipped, as for
  /// DTLS-SRTP's self-signed certificates.
  final Uint8List? pinnedCertSha256;

  /// Presented when the server asks for a client certificate (mutual
  /// TLS, RFC 8446 §4.4.2): e.g. a self-signed one whose fingerprint the
  /// server learnt from SDP. Without it an empty Certificate is sent.
  final EcdsaCert? clientCertificate;

  /// The server's leaf certificate (DER), once its CertificateVerify has
  /// been checked.
  Uint8List? get peerCertificate => _peerCertificate;
  Uint8List? _peerCertificate;

  /// ALPN protocols offered in the ClientHello, in preference order.
  /// Defaults to `['h3']`. After the server's EncryptedExtensions has
  /// been processed, [negotiatedAlpn] holds the single protocol the
  /// server picked (or null if the server omitted ALPN).
  final List<String> alpns;

  String? _negotiatedAlpn;

  Uint8List? _chBytes;
  Uint8List? _shBytes;
  Uint8List? _sharedSecret;
  Algorithm? _negotiatedAlg;
  bool _started = false;
  bool _processedSh = false;
  bool _processedHandshakeFlight = false;
  bool _completedHandshake = false;
  HandshakeSecrets? secrets;

  /// Tickets parsed from server NewSessionTicket messages received on
  /// the application-epoch CRYPTO stream after the handshake.
  final List<SessionTicket> _receivedTickets = [];

  /// Snapshot of the most-recently received peer transport parameters,
  /// as the raw TLS extension blob. Replayed at 0-RTT attempt time per
  /// RFC 9001 §7.4. Populated alongside [secrets] when EE is parsed.
  Uint8List? _peerTransportParamsBlob;

  // Per-epoch CRYPTO reassembly buffers. The wire connection's
  // `RecvBuf` already gives us in-order bytes, but it does not know
  // about TLS-message framing — a single server flight (EE || Cert
  // || CV || Finished) routinely spans multiple coalesced packets
  // on real-world servers. We drain `recv.emit` greedily into these
  // accumulators and only try to parse once the byte stream contains
  // at least one complete TLS handshake message.
  final BytesBuilder _initialAccum = BytesBuilder(copy: false);
  final BytesBuilder _handshakeAccum = BytesBuilder(copy: false);
  final BytesBuilder _applicationAccum = BytesBuilder(copy: false);
  bool _postHandshakeFailed = false;

  /// Optional resumption bundle. When provided, [start] stages a
  /// ClientHello that carries the corresponding `pre_shared_key`
  /// extension (and `early_data` if the ticket allows it) instead of
  /// the vanilla full-handshake CH.
  final ResumptionState? resumption;

  TlsClientDriver({
    required this.conn,
    required this.hostname,
    this.verifyHostname = true,
    this.verifyValidity = true,
    this.trustStore,
    this.pinnedCertSha256,
    this.clientCertificate,
    this.alpns = const ['h3'],
    this.resumption,
    TlsClientHandshake? tls,
  }) : tls = tls ?? TlsClientHandshake(localCid: conn.localCid);

  /// True once the client has installed handshake + application keys.
  bool get keysInstalled => _processedSh;

  /// The ALPN protocol the server selected, surfaced once the
  /// EncryptedExtensions message has been parsed. Null until then, or
  /// if the server's EE did not include the ALPN extension (RFC 7301
  /// §3.2). Callers that require a specific ALPN should compare this
  /// against their expected protocol and tear the connection down on
  /// mismatch.
  String? get negotiatedAlpn => _negotiatedAlpn;

  /// True once the client has staged its Finished on the Handshake
  /// CRYPTO send stream.
  bool get finishedStaged => _processedHandshakeFlight;

  /// True once the client has staged Finished and dropped Initial keys
  /// (RFC 9001 §4.9.1). The handshake is complete from the client's
  /// point of view as soon as it sends Finished; the server confirms
  /// completion only after receiving and verifying it.
  bool get handshakeComplete => _completedHandshake;

  /// The exact ClientHello bytes this driver staged. Useful for tests
  /// that need to recompute the transcript hash.
  Uint8List? get clientHelloBytes => _chBytes;

  /// The exact ServerHello bytes this driver consumed from the Initial
  /// CRYPTO recv stream.
  Uint8List? get serverHelloBytes => _shBytes;

  /// TLS 1.3 NewSessionTickets the server has issued on this connection,
  /// in arrival order. Each ticket can be bundled with
  /// [HandshakeSecrets.resumptionMasterSecret] to build a
  /// [ResumptionState] for 0-RTT on a future connection.
  List<SessionTicket> get receivedTickets =>
      List.unmodifiable(_receivedTickets);

  /// Most recent peer-transport-params extension blob, captured at EE
  /// parse time. Stash this in [ResumptionState.remoteTransportParams]
  /// so a future 0-RTT attempt can honour the values the server
  /// previously advertised (RFC 9001 §7.4).
  Uint8List? get peerTransportParamsBlob => _peerTransportParamsBlob;

  /// Bundle the first received NewSessionTicket into a
  /// [ResumptionState] suitable for persisting and replaying on a
  /// future connection to the same `(host, port, alpn)`. Returns null
  /// if the handshake has not completed, no tickets have been
  /// received yet, or [secrets] does not carry a
  /// resumption_master_secret (e.g. derive() was called without the
  /// post-client-Finished transcript).
  ResumptionState? takeResumptionState({
    required String host,
    required int port,
    required String alpn,
  }) {
    if (!_completedHandshake) return null;
    if (_receivedTickets.isEmpty) return null;
    final rms = secrets?.resumptionMasterSecret;
    if (rms == null) return null;
    return ResumptionState(
      host: host,
      port: port,
      alpn: alpn,
      alg: _negotiatedAlg ?? Algorithm.aes128Gcm,
      ticket: _receivedTickets.first,
      resumptionMasterSecret: rms,
      remoteTransportParams: _peerTransportParamsBlob ?? Uint8List(0),
    );
  }

  /// Stage the ClientHello on the Initial CRYPTO send stream. Idempotent.
  void start() {
    if (_started) return;
    final ch = tls.buildClientHello(
      hostname: hostname,
      alpns: alpns,
      resumption: resumption,
    );
    _chBytes = ch;
    conn.spaces.crypto(Epoch.initial).cryptoStream.send.write(ch, false);
    _started = true;
  }

  /// Advance as far as available CRYPTO bytes permit. Returns true if
  /// any transition occurred.
  bool poll() {
    var advanced = false;

    if (_started && !_processedSh) {
      _drainRecvInto(Epoch.initial, _initialAccum);
      final pending = _initialAccum.toBytes();
      // ServerHello is a single TLS message: [type(1)|len(3)|body].
      if (pending.length >= 4) {
        final len = (pending[1] << 16) | (pending[2] << 8) | pending[3];
        if (pending.length >= 4 + len) {
          final shBytes = Uint8List.sublistView(pending, 0, 4 + len);
          final leftover = Uint8List.sublistView(
            pending,
            4 + len,
          ).toList(growable: false);
          _initialAccum
            ..clear()
            ..add(leftover);
          if (shBytes.isEmpty || shBytes[0] != 0x02) {
            throw StateError('expected ServerHello (handshake type 0x02)');
          }
          final bodyLen = (shBytes[1] << 16) | (shBytes[2] << 8) | shBytes[3];
          final body = Uint8List.sublistView(shBytes, 4, 4 + bodyLen);
          final sh = ServerHello.parse(QuicBuffer(data: body));
          // dart-quiche's key schedule now supports the three TLS 1.3
          // suites that share the QUIC AEAD set: SHA-256 with
          // AES-128-GCM (0x1301) or ChaCha20-Poly1305 (0x1303), and
          // SHA-384 with AES-256-GCM (0x1302).
          final Algorithm negotiatedAlg;
          switch (sh.cipherSuite) {
            case 0x1301:
              negotiatedAlg = Algorithm.aes128Gcm;
            case 0x1302:
              negotiatedAlg = Algorithm.aes256Gcm;
            case 0x1303:
              negotiatedAlg = Algorithm.chacha20Poly1305;
            default:
              throw StateError(
                'unsupported TLS cipher suite '
                '0x${sh.cipherSuite.toRadixString(16)} '
                '(only TLS_AES_128_GCM_SHA256 / 0x1301, '
                'TLS_AES_256_GCM_SHA384 / 0x1302 and '
                'TLS_CHACHA20_POLY1305_SHA256 / 0x1303 are implemented)',
              );
          }
          _negotiatedAlg = negotiatedAlg;
          final serverPub = sh.keyShareEntry!.pub;

          final shared = x25519ShareSecret(
            privateKey: tls.keyPair.privateKeyBytes,
            publicKey: serverPub,
          );
          _sharedSecret = shared;
          final transcriptAfterSh = HandshakeSecrets.transcriptHash(
            Uint8List.fromList([..._chBytes!, ...shBytes]),
            alg: negotiatedAlg,
          );
          final s = HandshakeSecrets.derive(
            sharedSecret: shared,
            transcriptHashAfterServerHello: transcriptAfterSh,
            transcriptHashAfterServerFinished: transcriptAfterSh,
            alg: negotiatedAlg,
          );
          secrets = s;
          // Handshake keys only: 1-RTT keys are derived from the
          // transcript through the server Finished, once it arrives (D8).
          conn.spaces.installHandshakeKeys(s, isServer: false);
          // RFC 9001 §5.7: replay any Handshake packets that were
          // stashed because they outran our key install.
          conn.processBufferedPackets();

          _shBytes = shBytes;
          _processedSh = true;
          advanced = true;
        }
      }
    }

    if (_processedSh && !_processedHandshakeFlight) {
      _drainRecvInto(Epoch.handshake, _handshakeAccum);
      final pending = _handshakeAccum.toBytes();
      final flightLen = _completeFlightLength(pending);
      if (flightLen != null) {
        final flightBytes = Uint8List.sublistView(pending, 0, flightLen);
        final leftover = Uint8List.sublistView(
          pending,
          flightLen,
        ).toList(growable: false);
        _handshakeAccum
          ..clear()
          ..add(leftover);
        // A CertificateRequest (after EncryptedExtensions) asks for our
        // certificate. The per-message checks below look at the flight
        // without it; transcripts keep it.
        final split = _splitHandshakeMessages(flightBytes);
        final certRequested =
            split.length > 1 && split[1].type == _hsCertificateRequest;
        final checkFlight = certRequested
            ? Uint8List.fromList([
                ...Uint8List.sublistView(
                  flightBytes,
                  0,
                  4 + split[0].body.length,
                ),
                ...Uint8List.sublistView(
                  flightBytes,
                  8 + split[0].body.length + split[1].body.length,
                ),
              ])
            : flightBytes;
        {
          // RFC 8446 §4.4.3 — verify the server CertificateVerify
          // signature over the transcript through the Certificate
          // message (CH || SH || EE || Cert), using the leaf cert's
          // SPKI public key. Throws StateError on any failure.
          _verifyServerCertificateVerify(
            flightBytes: flightBytes,
            chBytes: _chBytes!,
            shBytes: _shBytes!,
            alg: _negotiatedAlg!,
          );

          final cmsgs = _splitHandshakeMessages(checkFlight);
          if (cmsgs.length >= 2 && cmsgs[1].type == _hsCertificate) {
            final chain = _extractCertChainDer(cmsgs[1].body);
            if (chain.isNotEmpty) _peerCertificate = chain.first;
          }
          final pin = pinnedCertSha256;
          if (pin != null) {
            final leaf = _peerCertificate;
            final got = leaf == null
                ? null
                : Uint8List.fromList(crypto.sha256.convert(leaf).bytes);
            if (got == null || !_constantTimeEq(got, pin)) {
              throw StateError('server certificate does not match the pin');
            }
          }

          // RFC 6125 §6 — having authenticated the leaf cert, check
          // that its subjectAltName actually covers the hostname we
          // asked for. Skipped only when `verifyHostname` is false.
          if (pin == null && verifyHostname) {
            _verifyHostnameMatchesLeafCert(
              flightBytes: checkFlight,
              hostname: hostname,
            );
          }

          // RFC 5280 §4.1.2.5 — reject a leaf cert that is expired or not
          // yet valid. Independent of hostname; skipped only when
          // `verifyValidity` is false (e.g. replaying a fixed fixture).
          if (pin == null && verifyValidity) {
            _verifyLeafCertValidity(flightBytes: checkFlight);
          }

          // RFC 5280 §6 — when trust anchors are configured, validate the
          // full certificate_list to a trusted root (names chain, issuers
          // are CAs, every signature verifies, time-valid at now).
          final anchors = trustStore;
          if (pin == null && anchors != null) {
            _verifyCertChain(flightBytes: checkFlight, trust: anchors);
          }

          // RFC 9000 §7.4: ingest peer transport parameters from the
          // EncryptedExtensions message (the first handshake message
          // in the flight).
          final peerTpRaw = _extractPeerTpFromEncryptedExtensions(flightBytes);
          if (peerTpRaw != null) {
            _peerTransportParamsBlob = Uint8List.fromList(peerTpRaw);
            final peerTp = TransportParams.decode(peerTpRaw, false);
            conn.applyPeerTransportParams(peerTp);
          }

          // RFC 7301 §3.2: capture the single ALPN protocol the
          // server selected, if any. Exposed via [negotiatedAlpn] so
          // callers can compare it against [alpns] and reject mismatch.
          _negotiatedAlpn = _extractAlpnFromEncryptedExtensions(flightBytes);

          // RFC 8446 §4.4.4 — verify the server Finished against
          // expected = HMAC(s_hs_traffic, transcript-hash(CH..CV)),
          // then compute our own Finished over a transcript that
          // INCLUDES the server Finished.
          final msgs = _splitHandshakeMessages(flightBytes);
          if (msgs.isEmpty || msgs.last.type != 0x14) {
            throw StateError('handshake flight does not end with Finished');
          }
          final serverFinishedTotalLen = 4 + msgs.last.body.length;
          final cvEnd = flightBytes.length - serverFinishedTotalLen;
          final transcriptAfterCV = HandshakeSecrets.transcriptHash(
            Uint8List.fromList([
              ..._chBytes!,
              ..._shBytes!,
              ...Uint8List.sublistView(flightBytes, 0, cvEnd),
            ]),
            alg: _negotiatedAlg!,
          );
          final expectedServerFinished = secrets!.finishedVerifyData(
            trafficSecret: secrets!.sHandshakeTraffic,
            transcriptHash: transcriptAfterCV,
          );
          if (!_constantTimeEq(msgs.last.body, expectedServerFinished)) {
            throw StateError('server Finished verify_data mismatch');
          }
          final transcriptAfterServerFinished = HandshakeSecrets.transcriptHash(
            Uint8List.fromList([..._chBytes!, ..._shBytes!, ...flightBytes]),
            alg: _negotiatedAlg!,
          );
          // RFC 8446 §7.1: derive app secrets with the transcript hash
          // that INCLUDES server Finished, then install 1-RTT keys.
          final transcriptAfterShOnly = HandshakeSecrets.transcriptHash(
            Uint8List.fromList([..._chBytes!, ..._shBytes!]),
            alg: _negotiatedAlg!,
          );
          final s2 = HandshakeSecrets.derive(
            sharedSecret: _sharedSecret!,
            transcriptHashAfterServerHello: transcriptAfterShOnly,
            transcriptHashAfterServerFinished: transcriptAfterServerFinished,
            alg: _negotiatedAlg!,
          );
          secrets = s2;
          conn.spaces.installApplicationKeys(s2, isServer: false);
          conn.processBufferedPackets();
          // Mutual TLS: our Certificate (and CertificateVerify over the
          // transcript through it) before Finished.
          var clientAuth = Uint8List(0);
          if (certRequested) {
            final mine = clientCertificate;
            final certMsg = builder.buildCertificate([
              if (mine != null) builder.CertificateEntry(cert: mine.cert),
            ]);
            clientAuth = Uint8List.fromList([
              ...certMsg,
              if (mine != null)
                ...builder.buildServerCertificateVerify(
                  cert: mine,
                  client: true,
                  transcriptHash: HandshakeSecrets.transcriptHash(
                    Uint8List.fromList([
                      ..._chBytes!,
                      ..._shBytes!,
                      ...flightBytes,
                      ...certMsg,
                    ]),
                    alg: _negotiatedAlg!,
                  ),
                ),
            ]);
          }
          final verifyData = s2.finishedVerifyData(
            trafficSecret: s2.cHandshakeTraffic,
            transcriptHash: clientAuth.isEmpty
                ? transcriptAfterServerFinished
                : HandshakeSecrets.transcriptHash(
                    Uint8List.fromList([
                      ..._chBytes!,
                      ..._shBytes!,
                      ...flightBytes,
                      ...clientAuth,
                    ]),
                    alg: _negotiatedAlg!,
                  ),
          );
          final finishedBytes = buildFinishedMessage(verifyData);
          conn.spaces
              .crypto(Epoch.handshake)
              .cryptoStream
              .send
              .write(
                Uint8List.fromList([...clientAuth, ...finishedBytes]),
                false,
              );

          // RFC 8446 §7.1: derive resumption_master_secret from the
          // transcript hash that ALSO includes the client Finished.
          // We need this to mint a SessionTicket-backed ResumptionState
          // once the server sends NewSessionTicket on the application
          // epoch.
          final transcriptAfterClientFinished = HandshakeSecrets.transcriptHash(
            Uint8List.fromList([
              ..._chBytes!,
              ..._shBytes!,
              ...flightBytes,
              ...clientAuth,
              ...finishedBytes,
            ]),
            alg: _negotiatedAlg!,
          );
          secrets = HandshakeSecrets.derive(
            sharedSecret: _sharedSecret!,
            transcriptHashAfterServerHello: transcriptAfterShOnly,
            transcriptHashAfterServerFinished: transcriptAfterServerFinished,
            transcriptHashAfterClientFinished: transcriptAfterClientFinished,
            alg: _negotiatedAlg!,
          );

          _processedHandshakeFlight = true;
          conn.discardEpoch(Epoch.initial);
          _completedHandshake = true;
          advanced = true;
        }
      }
    }

    // Post-handshake: drain any application-epoch CRYPTO stream bytes.
    // RFC 9001 §6: a server may send only NewSessionTicket (0x04); a
    // KeyUpdate (0x18) or anything else is an unexpected_message error.
    if (_completedHandshake && !_postHandshakeFailed) {
      _drainRecvInto(Epoch.application, _applicationAccum);
      if (_applicationAccum.isNotEmpty) {
        final buf = _applicationAccum.toBytes();
        var off = 0;
        while (off + 4 <= buf.length) {
          final type = buf[off];
          final len = (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3];
          if (off + 4 + len > buf.length) break;
          final bodyEnd = off + 4 + len;
          if (type != 0x04) {
            _postHandshakeFailed = true;
            conn.close(
              errorCode: 0x0100 + 10, // CRYPTO_ERROR(unexpected_message)
              reason: Uint8List.fromList('unexpected post-handshake TLS message $type'.codeUnits),
            );
            _applicationAccum.clear();
            return true;
          }
          if (type == 0x04) {
            try {
              _receivedTickets.add(
                SessionTicket.parse(
                  Uint8List.sublistView(buf, off + 4, bodyEnd),
                ),
              );
              advanced = true;
            } on FormatException {
              // Malformed ticket: skip but keep parsing — the peer's
              // CRYPTO stream is otherwise valid.
            }
          }
          off = bodyEnd;
        }
        // Re-seed the accumulator with any tail bytes that weren't a
        // complete message yet.
        _applicationAccum.clear();
        if (off < buf.length) {
          _applicationAccum.add(Uint8List.sublistView(buf, off));
        }
      }
    }

    return advanced;
  }

  /// Greedily drain whatever in-order bytes the per-epoch recv buffer
  /// has into [accum]. RecvBuf only emits contiguous bytes so the
  /// concatenation is always a valid prefix of the peer's CRYPTO
  /// stream.
  void _drainRecvInto(Epoch epoch, BytesBuilder accum) {
    final recv = conn.spaces.crypto(epoch).cryptoStream.recv;
    final scratch = Uint8List(16384);
    while (recv.ready()) {
      final (n, _) = recv.emit(scratch);
      if (n == 0) break;
      accum.add(Uint8List.sublistView(scratch, 0, n));
    }
  }
}

/// Largest handshake message the server accepts (a ClientHello with
/// post-quantum key shares is about 1.5 KiB; this leaves room for large
/// PSK and extension lists while bounding what a peer can make us buffer).
const int _maxHandshakeMessage = 64 * 1024;

/// Moves every contiguous CRYPTO byte received in [epoch] into [into].
void _drainCrypto(Connection conn, Epoch epoch, BytesBuilder into) {
  final recv = conn.spaces.crypto(epoch).cryptoStream.recv;
  final scratch = Uint8List(16384);
  while (recv.ready()) {
    final (n, _) = recv.emit(scratch);
    if (n == 0) break;
    into.add(Uint8List.sublistView(scratch, 0, n));
  }
}

/// Removes and returns the first complete handshake message (header and
/// body, RFC 8446 §4) buffered in [buf], or null while it is still
/// incomplete: a message can span several CRYPTO frames and packets (a
/// ClientHello with an X25519MLKEM768 share does not fit in one Initial).
Uint8List? _takeHandshakeMessage(BytesBuilder buf) {
  if (buf.length < 4) return null;
  final bytes = buf.toBytes();
  final len = (bytes[1] << 16) | (bytes[2] << 8) | bytes[3];
  if (len > _maxHandshakeMessage) {
    throw StateError('TLS handshake message of $len bytes exceeds $_maxHandshakeMessage');
  }
  if (bytes.length < 4 + len) return null;
  buf.clear();
  if (bytes.length > 4 + len) buf.add(Uint8List.sublistView(bytes, 4 + len));
  return Uint8List.sublistView(bytes, 0, 4 + len);
}

/// Walks a TLS-message-concatenated buffer ([bytes]) and returns one
/// `(type, body)` per message. Each TLS handshake message is framed as
/// `[type(1) | length(3, big-endian) | body]` (RFC 8446 §4).
List<({int type, Uint8List body})> _splitHandshakeMessages(Uint8List bytes) {
  final out = <({int type, Uint8List body})>[];
  var off = 0;
  while (off < bytes.length) {
    if (off + 4 > bytes.length) {
      throw StateError('truncated TLS handshake message header at $off');
    }
    final type = bytes[off];
    final len = (bytes[off + 1] << 16) | (bytes[off + 2] << 8) | bytes[off + 3];
    final start = off + 4;
    final end = start + len;
    if (end > bytes.length) {
      throw StateError(
        'TLS handshake message at $off truncated: need $len bytes, '
        'have ${bytes.length - start}',
      );
    }
    out.add((type: type, body: Uint8List.sublistView(bytes, start, end)));
    off = end;
  }
  return out;
}

/// Pulls the `quic_transport_parameters` extension (id 0x0039, RFC
/// 9001 §8.2) out of an EncryptedExtensions message that prefixes
/// [flightBytes]. Returns the raw TP extension payload, or null if
/// no EE/no TP extension was found.
Uint8List? _extractPeerTpFromEncryptedExtensions(Uint8List flightBytes) {
  final msgs = _splitHandshakeMessages(flightBytes);
  if (msgs.isEmpty || msgs[0].type != _hsEncryptedExtensions) return null;
  final body = msgs[0].body;
  if (body.length < 2) return null;
  final extsLen = (body[0] << 8) | body[1];
  if (extsLen + 2 > body.length) return null;
  var off = 2;
  final end = off + extsLen;
  while (off + 4 <= end) {
    final extType = (body[off] << 8) | body[off + 1];
    final extLen = (body[off + 2] << 8) | body[off + 3];
    off += 4;
    if (off + extLen > end) return null;
    if (extType == 0x0039) {
      return Uint8List.fromList(Uint8List.sublistView(body, off, off + extLen));
    }
    off += extLen;
  }
  return null;
}

/// Pulls the single ALPN protocol the server selected from the
/// `application_layer_protocol_negotiation` extension (id 0x0010,
/// RFC 7301 §3.1) of the EncryptedExtensions message that prefixes
/// [flightBytes]. Returns null if no EE / no ALPN ext / empty
/// protocol list is present.
String? _extractAlpnFromEncryptedExtensions(Uint8List flightBytes) {
  final msgs = _splitHandshakeMessages(flightBytes);
  if (msgs.isEmpty || msgs[0].type != _hsEncryptedExtensions) return null;
  final body = msgs[0].body;
  if (body.length < 2) return null;
  final extsLen = (body[0] << 8) | body[1];
  if (extsLen + 2 > body.length) return null;
  var off = 2;
  final end = off + extsLen;
  while (off + 4 <= end) {
    final extType = (body[off] << 8) | body[off + 1];
    final extLen = (body[off + 2] << 8) | body[off + 3];
    off += 4;
    if (off + extLen > end) return null;
    if (extType == _extAlpn) {
      // ProtocolNameList: uint16 list_length, then opaque name<1..255>+.
      if (extLen < 3) return null;
      final listLen = (body[off] << 8) | body[off + 1];
      if (listLen + 2 > extLen) return null;
      final nameLen = body[off + 2];
      if (nameLen == 0 || nameLen + 3 > extLen) return null;
      final nameStart = off + 3;
      return String.fromCharCodes(
        Uint8List.sublistView(body, nameStart, nameStart + nameLen),
      );
    }
    off += extLen;
  }
  return null;
}

/// Extracts the leaf certificate DER from a TLS 1.3 Certificate message
/// body (RFC 8446 §4.4.2):
///   opaque certificate_request_context<0..2^8-1>;
///   CertificateEntry certificate_list<0..2^24-1>;
///   struct CertificateEntry { opaque cert_data<1..2^24-1>;
///                             Extension extensions<0..2^16-1>; };
Uint8List _extractLeafCertDer(Uint8List certBody) {
  if (certBody.isEmpty) {
    throw StateError('empty Certificate body');
  }
  final ctxLen = certBody[0];
  var off = 1 + ctxLen;
  if (off + 3 > certBody.length) {
    throw StateError('truncated certificate_list length');
  }
  // Skip 3-byte certificate_list length.
  off += 3;
  if (off + 3 > certBody.length) {
    throw StateError('truncated leaf cert_data length');
  }
  final certLen =
      (certBody[off] << 16) | (certBody[off + 1] << 8) | certBody[off + 2];
  off += 3;
  if (off + certLen > certBody.length) {
    throw StateError('leaf cert_data exceeds Certificate body');
  }
  return Uint8List.sublistView(certBody, off, off + certLen);
}

/// Extracts every certificate DER (leaf first) from a TLS 1.3 Certificate
/// message body, walking the `certificate_list` of `CertificateEntry`s.
List<Uint8List> _extractCertChainDer(Uint8List certBody) {
  if (certBody.isEmpty) throw StateError('empty Certificate body');
  final ctxLen = certBody[0];
  var off = 1 + ctxLen;
  if (off + 3 > certBody.length) {
    throw StateError('truncated certificate_list length');
  }
  final listLen =
      (certBody[off] << 16) | (certBody[off + 1] << 8) | certBody[off + 2];
  off += 3;
  final end = off + listLen;
  if (end > certBody.length) {
    throw StateError('certificate_list exceeds Certificate body');
  }
  final out = <Uint8List>[];
  while (off + 3 <= end) {
    final certLen =
        (certBody[off] << 16) | (certBody[off + 1] << 8) | certBody[off + 2];
    off += 3;
    if (off + certLen > end) {
      throw StateError('cert_data exceeds certificate_list');
    }
    out.add(Uint8List.sublistView(certBody, off, off + certLen));
    off += certLen;
    if (off + 2 > end) break;
    final extLen = (certBody[off] << 8) | certBody[off + 1];
    off += 2 + extLen;
  }
  return out;
}

///
/// 1. Splits [flightBytes] into EncryptedExtensions, Certificate,
///    CertificateVerify.
/// 2. Extracts the leaf cert DER and its uncompressed P-256 SPKI.
/// 3. Builds the "signed content" = 64 × 0x20 || ASCII context-string
///    || 0x00 || transcript_hash(CH || SH || EE || Cert).
/// 4. SHA-256s it and ECDSA-verifies against the CV signature.
///
/// Throws `StateError` on any structural or cryptographic failure.
///
/// Exposed under `@visibleForTesting` so the CV-validation logic can
/// be exercised in isolation with hand-crafted flights.
void verifyServerCertificateVerifyForTesting({
  required Uint8List flightBytes,
  required Uint8List chBytes,
  required Uint8List shBytes,
  Algorithm alg = Algorithm.aes128Gcm,
}) => _verifyServerCertificateVerify(
  flightBytes: flightBytes,
  chBytes: chBytes,
  shBytes: shBytes,
  alg: alg,
);

void _verifyServerCertificateVerify({
  required Uint8List flightBytes,
  required Uint8List chBytes,
  required Uint8List shBytes,
  required Algorithm alg,
}) {
  final msgs = _splitHandshakeMessages(flightBytes);
  if (msgs.length < 3) {
    throw StateError(
      'server Handshake flight has ${msgs.length} messages; '
      'expected at least EE, Certificate, CertificateVerify',
    );
  }
  if (msgs[0].type != _hsEncryptedExtensions) {
    throw StateError(
      'expected EncryptedExtensions (0x08) first; got 0x${msgs[0].type.toRadixString(16)}',
    );
  }
  // An optional CertificateRequest sits between EE and Certificate.
  final c = msgs[1].type == _hsCertificateRequest ? 2 : 1;
  final crLen = c == 2 ? 4 + msgs[1].body.length : 0;
  if (msgs.length < c + 2) {
    throw StateError('server Handshake flight is missing Certificate/CV');
  }
  if (msgs[c].type != _hsCertificate) {
    throw StateError(
      'expected Certificate (0x0b); got 0x${msgs[c].type.toRadixString(16)}',
    );
  }
  if (msgs[c + 1].type != _hsCertificateVerify) {
    throw StateError(
      'expected CertificateVerify (0x0f); got 0x${msgs[c + 1].type.toRadixString(16)}',
    );
  }

  final certBody = msgs[c].body;
  final cvBody = msgs[c + 1].body;

  // Length of the EE (+ CertificateRequest) + Cert messages (each
  // including their 4-byte handshake header) inside flightBytes:
  // the offset of the CV's 4-byte header in flightBytes.
  final eeLen = 4 + msgs[0].body.length;
  final certLen = 4 + certBody.length;
  final throughCert = Uint8List.sublistView(
    flightBytes,
    0,
    eeLen + crLen + certLen,
  );

  final transcriptThroughCert = HandshakeSecrets.transcriptHash(
    Uint8List.fromList([...chBytes, ...shBytes, ...throughCert]),
    alg: alg,
  );
  _checkCertificateVerify(
    leafDer: _extractLeafCertDer(certBody),
    cvBody: cvBody,
    transcriptHash: transcriptThroughCert,
    context: 'TLS 1.3, server CertificateVerify',
  );
}

/// RFC 8446 §4.4.3: [cvBody] is a valid signature by [leafDer]'s key over
/// [transcriptHash] with [context]. Throws `StateError` otherwise.
void _checkCertificateVerify({
  required Uint8List leafDer,
  required Uint8List cvBody,
  required Uint8List transcriptHash,
  required String context,
}) {
  final transcriptThroughCert = transcriptHash;
  final ctx = context;
  final signed = Uint8List.fromList([
    ...List<int>.filled(64, 0x20),
    ...ctx.codeUnits,
    0x00,
    ...transcriptThroughCert,
  ]);
  final signedHash = HandshakeSecrets.transcriptHash(signed);

  // CV body: SignatureScheme(2) || signature<0..2^16-1>.
  if (cvBody.length < 4) {
    throw StateError('CertificateVerify body too short (${cvBody.length})');
  }
  final scheme = (cvBody[0] << 8) | cvBody[1];
  final sigLen = (cvBody[2] << 8) | cvBody[3];
  if (4 + sigLen != cvBody.length) {
    throw StateError(
      'CertificateVerify signature length mismatch: declared $sigLen, '
      'have ${cvBody.length - 4}',
    );
  }
  final sig = Uint8List.sublistView(cvBody, 4, 4 + sigLen);

  bool ok;
  switch (scheme) {
    case _sigSchemeEcdsaP256Sha256:
      ok = verifyEcdsaP256(
        rawPublicKey: extractEcdsaPublicKeyFromCertificateDer(leafDer),
        message: signedHash,
        signature: sig,
      );
    case _sigSchemeRsaPssRsaeSha256:
      // RFC 8446 §4.4.3: RSA-PSS signs the *unhashed* content (the
      // PSS scheme hashes internally), not the prehash used by ECDSA.
      ok = verifyRsaPssSha256(
        pubKey: extractRsaPublicKeyFromCertificateDer(leafDer),
        message: signed,
        signature: sig,
      );
    default:
      throw StateError(
        'unsupported CertificateVerify signature scheme: '
        '0x${scheme.toRadixString(16).padLeft(4, '0')}',
      );
  }
  if (!ok) {
    throw StateError('$ctx signature failed verification');
  }
}

/// RFC 6125 §6 — checks that the leaf certificate's subjectAltName
/// covers [hostname]. Pulls the Certificate message out of
/// [flightBytes], extracts the leaf cert DER, and delegates to
/// [hostnameMatchesCert]. Throws `StateError` on mismatch.
///
/// Exposed under a public name for testing.
void verifyHostnameMatchesLeafCertForTesting({
  required Uint8List flightBytes,
  required String hostname,
}) => _verifyHostnameMatchesLeafCert(
  flightBytes: flightBytes,
  hostname: hostname,
);

void _verifyHostnameMatchesLeafCert({
  required Uint8List flightBytes,
  required String hostname,
}) {
  final msgs = _splitHandshakeMessages(flightBytes);
  if (msgs.length < 2 || msgs[1].type != _hsCertificate) {
    throw StateError(
      'hostname check: server flight does not contain a Certificate message',
    );
  }
  final leafDer = _extractLeafCertDer(msgs[1].body);
  final ok = hostnameMatchesCert(hostname: hostname, certDer: leafDer);
  if (!ok) {
    throw StateError(
      'server certificate SAN does not cover hostname "$hostname"',
    );
  }
}

/// RFC 5280 §4.1.2.5 — rejects a leaf certificate whose validity window
/// does not include the current time. Throws `StateError` when expired or
/// not yet valid.
///
/// Exposed under a public name for testing.
void verifyLeafCertValidityForTesting({
  required Uint8List flightBytes,
  DateTime? now,
}) => _verifyLeafCertValidity(flightBytes: flightBytes, now: now);

void _verifyLeafCertValidity({required Uint8List flightBytes, DateTime? now}) {
  final msgs = _splitHandshakeMessages(flightBytes);
  if (msgs.length < 2 || msgs[1].type != _hsCertificate) {
    throw StateError(
      'validity check: server flight does not contain a Certificate message',
    );
  }
  final leafDer = _extractLeafCertDer(msgs[1].body);
  if (!certIsCurrentlyValid(leafDer, now: now)) {
    throw StateError('server certificate is expired or not yet valid');
  }
}

/// RFC 5280 §6 — validates the server's full certificate chain to a trust
/// anchor in [trust]. Throws `StateError` (handshake abort) on any failure.
///
/// Exposed under a public name for testing.
void verifyCertChainForTesting({
  required Uint8List flightBytes,
  required TrustStore trust,
  DateTime? now,
}) => _verifyCertChain(flightBytes: flightBytes, trust: trust, now: now);

void _verifyCertChain({
  required Uint8List flightBytes,
  required TrustStore trust,
  DateTime? now,
}) {
  final msgs = _splitHandshakeMessages(flightBytes);
  if (msgs.length < 2 || msgs[1].type != _hsCertificate) {
    throw StateError(
      'chain check: server flight does not contain a Certificate message',
    );
  }
  final chain = _extractCertChainDer(msgs[1].body);
  try {
    validateCertChain(chain: chain, trust: trust, now: now);
  } on Object catch (e) {
    throw StateError('server certificate chain validation failed: $e');
  }
}

/// Returns the number of bytes that make up the smallest sequence
/// of consecutive complete TLS handshake messages in [buf] that
/// ends with a Finished (0x14), or `null` if no such sequence is
/// yet available. Per RFC 8446 §4.4.4, the client Finished is
/// computed over a transcript that includes the server Finished,
/// so we must wait until Finished arrives before responding.
/// The handshake-message framing is [type(1)|len(3)|body]
/// (RFC 8446 §4).
int? _completeFlightLength(Uint8List buf) {
  var off = 0;
  while (off < buf.length) {
    if (off + 4 > buf.length) return null;
    final type = buf[off];
    final len = (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3];
    final end = off + 4 + len;
    if (end > buf.length) return null;
    off = end;
    if (type == 0x14) return off;
  }
  return null;
}
