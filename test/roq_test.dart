// RTP over QUIC (draft-ietf-avtcore-rtp-over-quic-14): wire format and
// RoqSession over loopback UDP.

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart' show generateSelfSignedP256Cert;
import 'package:dart_quiche/roq.dart';
import 'package:test/test.dart';

final _lo = InternetAddress.loopbackIPv4;

Uint8List _rtp(int seq, [int payload = 160]) {
  final p = Uint8List(12 + payload);
  p[0] = 0x80;
  p[2] = seq >> 8;
  p[3] = seq & 0xff;
  for (var i = 12; i < p.length; i++) {
    p[i] = i & 0xff;
  }
  return p;
}

/// A UDP socket driving a [RoqSession]; [sent] records datagram sizes.
final class _Peer {
  _Peer._(this.socket);

  RawDatagramSocket socket;
  late RoqSession session;
  final List<(int, Uint8List)> got = [];
  final List<int> sent = [];

  static Future<_Peer> bind() async =>
      _Peer._(await RawDatagramSocket.bind(_lo, 0));

  RoqAddress get address => (address: _lo, port: socket.port);

  void attach(RoqSession s) {
    session = s..onPacket = (flow, p) => got.add((flow, p));
    _listen();
  }

  void _listen() {
    final sock = socket;
    sock.listen((e) {
      if (e != RawSocketEvent.read) return;
      Datagram? d;
      while ((d = sock.receive()) != null) {
        session.receive(d!.data, d.address, d.port);
      }
    });
  }

  void out(Uint8List d, InternetAddress a, int port) {
    sent.add(d.length);
    socket.send(d, a, port);
  }

  /// A new socket, as after a network change.
  Future<void> rebind() async {
    final old = socket;
    socket = await RawDatagramSocket.bind(_lo, 0);
    old.close();
    _listen();
    session.pathChanged();
  }
}

Future<void> _until(bool Function() ok, [String what = 'condition']) async {
  final end = DateTime.now().add(const Duration(seconds: 10));
  while (!ok()) {
    if (DateTime.now().isAfter(end)) throw TimeoutException(what);
    await Future<void>.delayed(const Duration(milliseconds: 5));
  }
}

void main() {
  group('wire format', () {
    test('varints at each length boundary', () {
      for (final v in [0, 63, 64, 16383, 16384, 1073741823, 1073741824]) {
        final b = Uint8List(8);
        final end = roqWriteVarint(b, 0, v);
        expect(end, roqVarintLength(v));
        expect(roqReadVarint(b, 0), (v, end));
      }
    });

    test('a datagram is its flow identifier, then the packet', () {
      final d = encodeRoqDatagram(300, _rtp(1));
      expect(d.sublist(0, 2), [0x41, 0x2c]); // 300 as a 2-byte varint
      final (flow, p) = decodeRoqDatagram(d)!;
      expect(flow, 300);
      expect(p, _rtp(1));
      expect(decodeRoqDatagram(Uint8List.fromList([0x05])), isNull);
    });

    test('a stream is read across any chunking', () {
      final bytes = [
        ...encodeRoqStreamHeader(2),
        ...encodeRoqStreamPacket(_rtp(1)),
        ...encodeRoqStreamPacket(_rtp(2, 1300)),
      ];
      for (final size in [1, 3, 100, bytes.length]) {
        final r = RoqStreamReader();
        final got = <Uint8List>[];
        for (var i = 0; i < bytes.length; i += size) {
          final end = i + size > bytes.length ? bytes.length : i + size;
          got.addAll(r.add(Uint8List.fromList(bytes.sublist(i, end))));
        }
        expect(r.flowId, 2);
        expect(got, [_rtp(1), _rtp(2, 1300)]);
        expect(r.hasPartial, isFalse);
      }
    });

    test('an oversized packet length is an error', () {
      final r = RoqStreamReader(maxPacketBytes: 100);
      expect(
        () => r.add(
          Uint8List.fromList([
            ...encodeRoqStreamHeader(0),
            ...encodeRoqStreamPacket(_rtp(1)),
          ]),
        ),
        throwsFormatException,
      );
    });

    test('SDP fingerprints', () {
      final cert = generateSelfSignedP256Cert();
      final fp = roqFingerprint(cert);
      expect(fp, startsWith('sha-256 '));
      expect(roqFingerprintDigest(fp), hasLength(32));
      expect(roqFingerprintDigest('sha-1 AB:CD'), isNull);
    });
  });

  group('session', () {
    final cert = generateSelfSignedP256Cert();
    late _Peer server;
    late _Peer client;
    late List<(RoqAddress, RoqAddress, RoqPathState)> moves;

    Future<void> connect({Uint8List? pin}) async {
      server = await _Peer.bind();
      client = await _Peer.bind();
      moves = [];
      server.attach(
        RoqSession.server(certificate: cert, send: server.out)
          ..onPathChange = (a, b, s) => moves.add((a, b, s)),
      );
      client.attach(
        RoqSession.client(
          server: server.address,
          send: client.out,
          pinnedCertSha256: pin ?? roqFingerprintDigest(roqFingerprint(cert)),
        ),
      );
      client.session.start();
    }

    tearDown(() {
      server.session.close();
      client.session.close();
      server.socket.close();
      client.socket.close();
    });

    test('RTP both ways in datagrams, flows kept apart', () async {
      await connect();
      await _until(
        () => client.session.connected && server.session.connected,
        'handshake',
      );
      for (var i = 0; i < 20; i++) {
        client.session.sendPacket(0, _rtp(i));
        server.session.sendPacket(i.isEven ? 0 : 1, _rtp(100 + i));
      }
      await _until(() => server.got.length == 20 && client.got.length == 20);
      expect(server.got.map((g) => g.$1).toSet(), {0});
      expect(client.got.where((g) => g.$1 == 1), hasLength(10));
      expect(server.got.first.$2, _rtp(0));
      expect(server.session.datagramsIn, 20);
      expect(
        client.sent.every((n) => n <= 1252),
        isTrue,
        reason: 'datagrams are packed within the QUIC MTU',
      );
    });

    test('a packet too large for a datagram goes on a stream', () async {
      await connect();
      await _until(() => client.session.connected, 'handshake');
      client.session.sendPacket(4, _rtp(7, 3000));
      await _until(() => server.got.isNotEmpty);
      expect(server.got.single.$1, 4);
      expect(server.got.single.$2, _rtp(7, 3000));
      expect(server.session.streamPacketsIn, 1);
    });

    test('a certificate other than the pinned one is refused', () async {
      final other = generateSelfSignedP256Cert();
      await connect(pin: roqFingerprintDigest(roqFingerprint(other)));
      await _until(() => client.session.failure != null, 'refusal');
      expect(client.session.failure, contains('pin'));
      expect(client.session.connected, isFalse);
    });

    test('the server follows a client that changes socket', () async {
      await connect();
      await _until(
        () => client.session.connected && server.session.connected,
        'handshake',
      );
      final before = client.socket.port;
      await client.rebind();
      expect(client.socket.port, isNot(before));
      await _until(
        () => moves.any((m) => m.$3 == RoqPathState.validated),
        'migration',
      );
      expect(server.session.peer!.port, client.socket.port);

      // Media still flows both ways after the move.
      client.session.sendPacket(0, _rtp(1));
      server.session.sendPacket(0, _rtp(2));
      await _until(() => server.got.isNotEmpty && client.got.isNotEmpty);
      expect(client.got.single.$2, _rtp(2));
    });

    test('a server takes a new client after the first one leaves', () async {
      await connect();
      await _until(() => server.session.connected, 'handshake');
      client.session.close();
      await _until(() => !server.session.connected, 'close');
      final again = await _Peer.bind();
      addTearDown(again.socket.close);
      again.attach(
        RoqSession.client(
          server: server.address,
          send: again.out,
          pinnedCertSha256: roqFingerprintDigest(roqFingerprint(cert)),
        ),
      );
      again.session.start();
      await _until(() => again.session.connected, 'second handshake');
      again.session.sendPacket(0, _rtp(9));
      await _until(() => server.got.isNotEmpty);
      again.session.close();
    });
  });
}
