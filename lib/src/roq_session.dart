// A RoQ endpoint (draft-ietf-avtcore-rtp-over-quic-14) on one QUIC
// connection, without a socket of its own: the owner feeds it the UDP
// datagrams it receives ([RoqSession.receive]) and sends the ones it
// hands out ([RoqSession.send]). A PBX media leg and a phone's media
// session each bring their socket.

import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

import 'cert_chain.dart' show TrustStore;
import 'cert_utils.dart' show EcdsaCert;
import 'connection.dart';
import 'handshake_keys.dart';
import 'octets.dart';
import 'packet.dart';
import 'packet_type.dart';
import 'roq.dart';
import 'tls_driver.dart';

/// Where a [RoqSession]'s peer is.
typedef RoqAddress = ({InternetAddress address, int port});

/// The SHA-256 fingerprint of [cert] as SDP writes it (RFC 8122 §5):
/// `sha-256 AB:CD:...`.
String roqFingerprint(EcdsaCert cert) =>
    'sha-256 ${crypto.sha256.convert(cert.cert).bytes.map((b) => b.toRadixString(16).padLeft(2, '0').toUpperCase()).join(':')}';

/// The digest of an SDP `a=fingerprint` value (`sha-256 AB:CD:...`), or
/// `null` when it isn't SHA-256.
Uint8List? roqFingerprintDigest(String fingerprint) {
  final parts = fingerprint.trim().split(RegExp(r'\s+'));
  if (parts.length != 2 || parts[0].toLowerCase() != 'sha-256') return null;
  final hex = parts[1].split(':');
  if (hex.length != 32) return null;
  try {
    return Uint8List.fromList([for (final h in hex) int.parse(h, radix: 16)]);
  } on FormatException {
    return null;
  }
}

/// RTP and RTCP over one QUIC connection, as RoQ (draft-14) maps them:
/// each packet goes in a DATAGRAM after its flow identifier; one too
/// large for a datagram goes on a unidirectional stream of its own.
/// Packets arrive on [onPacket] from datagrams and streams alike.
///
/// **Server** ([RoqSession.server]): accepts one connection; a new one
/// only after it ends. With a client certificate pin ([clientCertSha256],
/// the peer's SDP `a=fingerprint`) only the client holding that
/// certificate gets in (mutual TLS); until the pin is known
/// ([requireClientCertificate]) its first packets wait. Without, whoever
/// completes the handshake first (like latching symmetric RTP). It follows the client to a new address
/// (RFC 9000 §9): a newer authenticated packet from elsewhere moves the
/// connection there, validated by a PATH_CHALLENGE, sending at most
/// three times what the address sent until it answers; one that doesn't
/// answer within [pathValidationTimeout] is dropped for the last
/// validated one.
///
/// **Client** ([RoqSession.client]): connects to the server, accepting
/// its certificate by a pinned SHA-256 (an SDP `a=fingerprint`), or a
/// name and the OS roots; keeps the connection alive with a PING every
/// [keepAliveInterval]. After moving its socket (a network change), the
/// owner calls [pathChanged].
final class RoqSession {
  RoqSession.server({
    required EcdsaCert certificate,
    required this.send,
    this.requireClientCertificate = false,
    Uint8List? clientCertSha256,
    this.idleTimeout = const Duration(seconds: 60),
    this.pathValidationTimeout = const Duration(seconds: 3),
    this.maxDatagramPayload = 1100,
  }) : _certificate = certificate,
       _clientPin = clientCertSha256,
       _clientCertificate = null,
       isServer = true,
       keepAliveInterval = null,
       _pin = null,
       _hostname = null,
       _trustStore = null,
       _verify = false;

  RoqSession.client({
    required RoqAddress server,
    required this.send,
    Uint8List? pinnedCertSha256,
    String? hostname,
    TrustStore? trustStore,
    bool verifyCertificate = true,
    EcdsaCert? clientCertificate,
    this.idleTimeout = const Duration(seconds: 60),
    this.keepAliveInterval = const Duration(seconds: 15),
    this.pathValidationTimeout = const Duration(seconds: 3),
    this.maxDatagramPayload = 1100,
  }) : _certificate = null,
       _clientCertificate = clientCertificate,
       requireClientCertificate = false,
       isServer = false,
       _pin = pinnedCertSha256,
       _hostname = hostname,
       _trustStore = trustStore,
       _verify = verifyCertificate,
       _peer = server;

  final bool isServer;

  /// Hands a UDP datagram to the owner's socket.
  final void Function(Uint8List data, InternetAddress address, int port) send;
  final Duration idleTimeout;
  final Duration? keepAliveInterval;
  final Duration pathValidationTimeout;

  /// Largest RTP packet sent as a DATAGRAM; longer ones go on a stream.
  final int maxDatagramPayload;

  final EcdsaCert? _certificate;

  /// Client: presented when the server asks (mutual TLS).
  final EcdsaCert? _clientCertificate;

  /// Server: accept only a client with the certificate [clientCertSha256]
  /// names; packets wait while it isn't known yet.
  final bool requireClientCertificate;
  Uint8List? _clientPin;
  final List<(Uint8List, InternetAddress, int)> _waiting = [];

  /// Server: the client certificate's SHA-256 (its SDP `a=fingerprint`).
  /// Applies to the next connection; setting it replays packets that
  /// waited for it.
  Uint8List? get clientCertSha256 => _clientPin;
  set clientCertSha256(Uint8List? pin) {
    _clientPin = pin;
    if (pin == null || _waiting.isEmpty) return;
    final waiting = List.of(_waiting);
    _waiting.clear();
    for (final (d, a, p) in waiting) {
      receive(d, a, p);
    }
  }

  final Uint8List? _pin;
  final String? _hostname;
  final TrustStore? _trustStore;
  final bool _verify;

  /// An RTP or RTCP packet of flow [flowId] arrived.
  void Function(int flowId, Uint8List packet)? onPacket;

  /// The handshake completed: packets flow.
  void Function()? onConnected;

  /// The connection ended (closed by either side, idle, failed).
  void Function(String reason)? onClosed;

  /// The peer moved ([RoqPathState]).
  void Function(RoqAddress from, RoqAddress to, RoqPathState state)?
  onPathChange;

  static const _cidLength = 8;
  final Random _rng = Random.secure();

  Connection? _conn;
  TlsServerDriver? _server;
  TlsClientDriver? _client;
  RoqAddress? _peer;
  Uint8List? _localCid;
  var _connected = false;
  var _closed = false;
  int _largestPn = -1;
  int _nextStream = 0;
  Timer? _timer;
  Timer? _keepAlive;
  final Map<int, RoqStreamReader> _readers = {};
  final Set<String> _validated = {};
  _Check? _check;
  final List<Uint8List> _held = [];

  int datagramsIn = 0;
  int datagramsOut = 0;
  int streamPacketsIn = 0;
  int streamPacketsOut = 0;

  /// Datagrams that weren't this connection's, or failed to decrypt.
  int rejected = 0;

  /// The handshake is done: [sendPacket] sends.
  bool get connected => _connected;

  /// What QUIC's congestion control allows now, in bits per second
  /// (congestion window / smoothed RTT): the input for rate adaptation of
  /// the media (draft-14 §8.2). `null` before the connection is up.
  int? get sendRateEstimate {
    final conn = _conn;
    if (conn == null || !_connected) return null;
    final rtt = conn.recovery.rtt().inMicroseconds;
    if (rtt <= 0) return null;
    return conn.recovery.cwnd() * 8 * 1000000 ~/ rtt;
  }

  /// The smoothed round-trip time, once measured.
  Duration? get rtt => _connected ? _conn?.recovery.rtt() : null;

  /// Packets dropped while the congestion window was full (stale media
  /// is dropped, not queued without bound).
  int get datagramsDropped => _droppedBefore + (_conn?.dgramDropped ?? 0);
  int _droppedBefore = 0;

  /// Where the peer is now (`null` before a server's first client).
  RoqAddress? get peer => _peer;

  /// Why the last connection failed, if it did.
  String? failure;

  /// Client: starts the handshake.
  void start() {
    if (isServer) throw StateError('a server waits for its client');
    if (_conn != null) return;
    final peer = _peer!;
    final dcid = _cid();
    final localCid = _localCid = _cid();
    final conn = Connection(localCid: localCid, isServer: false, peerCid: dcid)
      ..spaces.installInitialKeys(
        cid: dcid,
        version: protocolVersionV1,
        isServer: false,
      );
    conn.setLocalMaxIdleTimeout(idleTimeout.inMilliseconds);
    final pin = _pin;
    _client = TlsClientDriver(
      conn: conn,
      hostname: _hostname ?? peer.address.address,
      verifyHostname: pin == null && _verify && _hostname != null,
      verifyValidity: pin == null && _verify,
      trustStore: pin == null && _verify ? _trustStore : null,
      pinnedCertSha256: pin,
      clientCertificate: _clientCertificate,
      alpns: const [roqAlpn],
    )..start();
    _conn = conn;
    _nextStream = 2; // client-initiated unidirectional
    _validated.add(_key(peer));
    _drive();
  }

  /// A UDP datagram from [address]:[port] on the owner's socket.
  void receive(Uint8List data, InternetAddress address, int port) {
    if (_closed || data.isEmpty) return;
    final from = (address: address, port: port);
    var conn = _conn;
    if (conn == null && requireClientCertificate && _clientPin == null) {
      // The client's certificate isn't known yet (its SDP is on its way).
      if (_waiting.length < 16) _waiting.add((data, address, port));
      return;
    }
    if (conn == null) {
      if (!isServer || !_accept(data, from)) {
        rejected++;
        return;
      }
      conn = _conn!;
    } else if (!_ours(data)) {
      rejected++;
      return;
    }
    final List<ConnectionRecvInfo> got;
    try {
      got = conn.recvDatagram(data);
    } on Object {
      rejected++;
      return _drive();
    }
    _onPath(from, got, data.length);
    _drive();
  }

  /// Sends [packet] (RTP or RTCP) on flow [flowId]: in a DATAGRAM, or on
  /// a stream of its own when longer than [maxDatagramPayload]. False
  /// before the handshake completes.
  bool sendPacket(int flowId, Uint8List packet) {
    final conn = _conn;
    if (!_connected || conn == null) return false;
    try {
      if (packet.length <= maxDatagramPayload) {
        conn.dgramSend(encodeRoqDatagram(flowId, packet));
        datagramsOut++;
      } else {
        final id = _nextStream;
        _nextStream += 4;
        conn.streamSend(
          id,
          Uint8List.fromList([
            ...encodeRoqStreamHeader(flowId),
            ...encodeRoqStreamPacket(packet),
          ]),
          fin: true,
        );
        streamPacketsOut++;
      }
    } on Object {
      return false;
    }
    _flush();
    _arm();
    return true;
  }

  /// Client: the owner moved to a new socket (a network change). A PING
  /// from it makes the server follow.
  /// A new connection ID too (RFC 9000 §9.5), so the old address and the
  /// new can't be linked by it.
  void pathChanged() {
    _conn?.switchPeerConnectionId();
    _conn?.resetCongestionForNewPath();
    _ping();
  }

  void _ping() {
    final conn = _conn;
    if (conn == null || !_connected) return;
    conn.ping();
    _flush();
    _arm();
  }

  /// Ends the connection with [code] (a [RoqError]).
  void close({int code = RoqError.noError, String reason = ''}) {
    if (_closed) return;
    _closed = true;
    try {
      _conn?.closeApplication(appErrorCode: code, reason: reason);
      _flush();
    } on Object {
      // Already closing.
    }
    _end(reason.isEmpty ? 'closed' : reason, notify: false);
  }

  // ------------------------------------------------------------- server

  bool _accept(Uint8List d, RoqAddress from) {
    final cert = _certificate;
    if (cert == null || (d[0] & 0x80) == 0) return false;
    try {
      if (Connection.unsupportedInitialVersion(d) != null) return false;
      final hdr = Header.fromBytes(Octets.withSlice(d), _cidLength);
      if (hdr.ty != PacketType.initial) return false;
      final odcid = hdr.dcid.bytes;
      final localCid = _localCid = _cid();
      final conn =
          Connection(
              localCid: localCid,
              isServer: true,
              peerCid: hdr.scid.bytes,
            )
            ..spaces.installInitialKeys(
              cid: odcid,
              version: protocolVersionV1,
              isServer: true,
            );
      conn.setLocalMaxIdleTimeout(idleTimeout.inMilliseconds);
      _server = TlsServerDriver(
        conn: conn,
        serverCert: cert,
        originalDcid: odcid,
        alpn: roqAlpn,
        clientCertSha256: _clientPin,
      );
      _conn = conn;
      _odcid = odcid;
      _peer = from;
      _validated
        ..clear()
        ..add(_key(from));
      _largestPn = -1;
      _nextStream = 3; // server-initiated unidirectional
      return true;
    } on Object {
      return false;
    }
  }

  Uint8List? _odcid;

  /// Every connection ID of ours the peer may use (hex).
  final Set<String> _myCids = {};

  /// Keeps the peer supplied with spare connection IDs of ours, and
  /// forgets the ones it retired.
  void _topUpCids(Connection conn) {
    for (final id in conn.takeRetiredLocalConnectionIds()) {
      _myCids.remove(_hexOf(id));
    }
    for (final id in conn.issueSpareConnectionIds(_cid)) {
      _myCids.add(_hexOf(id));
    }
  }

  static String _hexOf(Uint8List b) =>
      b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

  /// [d] is addressed to this connection: a short header with our ID, or
  /// a long header to our ID (or, early on, the client's original one).
  bool _ours(Uint8List d) {
    final mine = _localCid;
    if (mine == null) return false;
    if ((d[0] & 0x80) == 0) {
      return d.length > _cidLength &&
          (_eq(d, 1, mine) ||
              _myCids.contains(
                _hexOf(Uint8List.sublistView(d, 1, 1 + _cidLength)),
              ));
    }
    if (d.length < 6) return false;
    final n = d[5];
    if (d.length < 6 + n) return false;
    if (n == mine.length && _eq(d, 6, mine)) return true;
    final o = _odcid;
    return o != null && n == o.length && _eq(d, 6, o);
  }

  static bool _eq(Uint8List d, int at, Uint8List cid) {
    for (var i = 0; i < cid.length; i++) {
      if (d[at + i] != cid[i]) return false;
    }
    return true;
  }

  void _onPath(RoqAddress from, List<ConnectionRecvInfo> got, int bytes) {
    var newest = -1;
    for (final i in got) {
      if (i.epoch == Epoch.application && i.pktNum > newest) {
        newest = i.pktNum;
      }
    }
    final newer = newest > _largestPn;
    if (newer) _largestPn = newest;
    final peer = _peer;
    if (peer != null && _same(from, peer)) {
      final check = _check;
      if (check != null) {
        check.budget += 3 * bytes;
        _release();
      }
      return;
    }
    // Only the client moves, only once established, only on a packet
    // newer than any before (a replay from elsewhere moves nothing).
    if (!isServer || !newer || !_connected || peer == null) return;
    _migrate(peer, from, bytes);
  }

  void _migrate(RoqAddress from, RoqAddress to, int bytes) {
    final pending = _check;
    pending?.timer.cancel();
    _check = null;
    _peer = to;
    // Toward a new address, a connection ID of the client's not used on
    // the old one (RFC 9000 §9.5).
    _conn!.switchPeerConnectionId();
    // A port-only change is a NAT rebinding on the same path (§9.4).
    if (from.address != to.address) _conn!.resetCongestionForNewPath();
    if (_validated.contains(_key(to))) {
      _release();
      onPathChange?.call(from, to, RoqPathState.validated);
      return;
    }
    final challenge = Uint8List.fromList(
      List.generate(8, (_) => _rng.nextInt(256)),
    );
    _conn!.sendPathChallenge(challenge);
    _check = _Check(
      challenge: challenge,
      fallback: pending?.fallback ?? from,
      budget: 3 * bytes,
      timer: Timer(pathValidationTimeout, _pathFailed),
    );
    onPathChange?.call(from, to, RoqPathState.validating);
  }

  void _pathFailed() {
    final check = _check;
    if (check == null || _closed) return;
    _check = null;
    final failed = _peer!;
    _peer = check.fallback;
    onPathChange?.call(failed, check.fallback, RoqPathState.failed);
    _release();
    _drive();
  }

  // -------------------------------------------------------------- drive

  void _drive() {
    final conn = _conn;
    if (conn == null) return;
    try {
      final server = _server;
      final client = _client;
      if (server != null) {
        while (server.poll()) {}
      } else {
        while (client!.poll()) {}
      }
    } on Object catch (e) {
      failure = '$e';
      try {
        conn.closeApplication(appErrorCode: RoqError.generalError);
        _flush();
      } on Object {
        // Already closing.
      }
      return _end('handshake failed: $e');
    }
    final done = _server?.handshakeComplete ?? _client!.handshakeComplete;
    if (done && !_connected) {
      final alpn = _client?.negotiatedAlpn;
      if (_client != null && alpn != roqAlpn) {
        failure = 'server ALPN "$alpn", not "$roqAlpn"';
        conn.closeApplication(appErrorCode: RoqError.expectationUnmet);
        _flush();
        return _end(failure!);
      }
      _connected = true;
      final every = keepAliveInterval;
      if (every != null) {
        _keepAlive = Timer.periodic(every, (_) => _ping());
      }
      onConnected?.call();
    }
    if (_connected) {
      _read(conn);
      _topUpCids(conn);
    }
    final check = _check;
    if (check != null && conn.isPathChallengeAnswered(check.challenge)) {
      check.timer.cancel();
      _check = null;
      _validated.add(_key(_peer!));
      onPathChange?.call(check.fallback, _peer!, RoqPathState.validated);
      _release();
    }
    _flush();
    if (conn.isDraining || conn.isClosing) return _end('closed by peer');
    _arm();
  }

  void _read(Connection conn) {
    while (true) {
      final d = conn.dgramRecv();
      if (d == null) break;
      final p = decodeRoqDatagram(d);
      if (p == null) {
        rejected++;
        continue;
      }
      datagramsIn++;
      onPacket?.call(p.$1, p.$2);
    }
    final scratch = Uint8List(4096);
    for (final id in conn.readableStreamIds.toList(growable: false)) {
      // RoQ is unidirectional streams only (draft-14 §5.2).
      if ((id & 0x2) == 0) {
        failure = 'peer opened bidirectional stream $id';
        conn.closeApplication(appErrorCode: RoqError.streamCreationError);
        _flush();
        return _end(failure!);
      }
      final reader = _readers[id] ??= RoqStreamReader();
      try {
        while (conn.streamReadable(id)) {
          final (n, fin) = conn.streamRecv(id, scratch);
          if (n > 0) {
            for (final p in reader.add(Uint8List.sublistView(scratch, 0, n))) {
              streamPacketsIn++;
              onPacket?.call(reader.flowId!, p);
            }
          }
          if (fin) _readers.remove(id);
          if (n == 0) break;
        }
      } on FormatException {
        conn.streamStopSending(id, RoqError.packetError);
        _readers.remove(id);
      } on Object {
        // Reset by the peer (a cancelled frame).
        _readers.remove(id);
      }
    }
  }

  void _flush() {
    final conn = _conn;
    if (conn == null) return;
    while (true) {
      final Uint8List? d;
      try {
        d = conn.sendNext();
      } on Object {
        return;
      }
      if (d == null) return;
      _emit(d);
    }
  }

  void _emit(Uint8List d) {
    final check = _check;
    if (check != null) {
      if (_held.isNotEmpty || d.length > check.budget) {
        _held.add(d);
        if (_held.length > 64) _held.removeAt(0);
        return;
      }
      check.budget -= d.length;
    }
    final peer = _peer;
    if (peer != null) send(d, peer.address, peer.port);
  }

  void _release() {
    if (_held.isEmpty) return;
    final held = List.of(_held);
    _held.clear();
    held.forEach(_emit);
  }

  void _arm() {
    _timer?.cancel();
    final conn = _conn;
    if (conn == null || _closed) return;
    final times = [
      conn.recovery.lossDetectionTimer,
      conn.idleTimeoutDeadline(),
    ].whereType<DateTime>();
    if (times.isEmpty) return;
    final at = times.reduce((a, b) => a.isBefore(b) ? a : b);
    var wait = at.difference(DateTime.now());
    if (wait.isNegative) wait = Duration.zero;
    _timer = Timer(wait, () {
      if (!identical(_conn, conn)) return;
      conn.onTimeout(DateTime.now());
      _drive();
    });
  }

  /// Forgets the connection; a server accepts a new one after.
  void _end(String reason, {bool notify = true}) {
    final was = _conn != null;
    _timer?.cancel();
    _keepAlive?.cancel();
    _check?.timer.cancel();
    _check = null;
    _held.clear();
    _readers.clear();
    _waiting.clear();
    _myCids.clear();
    _droppedBefore += _conn?.dgramDropped ?? 0;
    _conn = null;
    _server = null;
    _client = null;
    _localCid = null;
    _odcid = null;
    _connected = false;
    if (isServer) _peer = null;
    if (was && notify) onClosed?.call(reason);
  }

  Uint8List _cid() =>
      Uint8List.fromList(List.generate(_cidLength, (_) => _rng.nextInt(256)));

  static bool _same(RoqAddress a, RoqAddress b) =>
      a.port == b.port && a.address.address == b.address.address;

  static String _key(RoqAddress a) => '${a.address.address}:${a.port}';
}

/// How a client's address change went ([RoqSession.onPathChange]).
enum RoqPathState {
  /// The connection moved to the new address and is checking it.
  validating,

  /// The new address answered (or had before): the connection is there.
  validated,

  /// The new address didn't answer: back on the last validated one.
  failed,
}

final class _Check {
  _Check({
    required this.challenge,
    required this.fallback,
    required this.budget,
    required this.timer,
  });

  final Uint8List challenge;
  final RoqAddress fallback;
  int budget;
  final Timer timer;
}
