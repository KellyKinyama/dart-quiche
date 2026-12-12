// Copyright (C) 2018-2026, Cloudflare, Inc.
// SPDX-License-Identifier: BSD-2-Clause
//
// Application-facing helpers on Connection: PING, readable-stream
// discovery and FIN-only stream ends.

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

({Connection client, Connection server}) _handshake() {
  final dcid = Uint8List.fromList(const [
    0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, //
  ]);
  final clientScid = Uint8List.fromList(const [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, //
  ]);
  final serverScid = Uint8List.fromList(const [
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, //
  ]);
  final cert = generateSelfSignedP256Cert();
  final client =
      Connection(localCid: clientScid, isServer: false, peerCid: dcid)
        ..spaces.installInitialKeys(
          cid: dcid,
          version: protocolVersionV1,
          isServer: false,
        );
  final server = Connection(localCid: serverScid, isServer: true)
    ..spaces.installInitialKeys(
      cid: dcid,
      version: protocolVersionV1,
      isServer: true,
    );
  final cd = TlsClientDriver(conn: client, hostname: 'localhost');
  final sd = TlsServerDriver(
    conn: server,
    serverCert: cert,
    originalDcid: dcid,
  );
  cd.start();
  final rxCh = server.recv(client.send(Epoch.initial)!);
  server.peerCid = rxCh.sourceCid!.bytes;
  sd.poll();
  client.recv(server.send(Epoch.initial)!);
  cd.poll();
  client.recv(server.send(Epoch.handshake)!);
  cd.poll();
  server.recv(client.send(Epoch.handshake)!);
  sd.poll();
  final serverHsAck = server.send(Epoch.handshake);
  if (serverHsAck != null) client.recv(serverHsAck);
  final clientHsAck = client.send(Epoch.handshake);
  if (clientHsAck != null) server.recv(clientHsAck);
  return (client: client, server: server);
}

int _ship(Connection from, Connection to) {
  var n = 0;
  while (true) {
    final p = from.send(Epoch.application);
    if (p == null) break;
    to.recv(p);
    n++;
  }
  return n;
}

/// Ships packets both ways until neither side has anything to send.
void _settle(({Connection client, Connection server}) h) {
  for (var i = 0; i < 8; i++) {
    if (_ship(h.client, h.server) + _ship(h.server, h.client) == 0) return;
  }
}

void main() {
  test('a FIN written after the data went out is sent on its own', () {
    final h = _handshake();
    h.client.streamSend(0, Uint8List.fromList([1, 2, 3]));
    _ship(h.client, h.server);
    final out = Uint8List(100);
    expect(h.server.streamRecv(0, out), (3, false));
    expect(h.server.readableStreamIds, isEmpty);

    h.client.streamSend(0, Uint8List(0), fin: true);
    expect(_ship(h.client, h.server), 1);
    expect(h.server.readableStreamIds, [0]);
    expect(h.server.streamRecv(0, out), (0, true));
  });

  test('a stream is freed only once its FIN-only frame is acked', () {
    final h = _handshake();
    h.client.streamSend(0, Uint8List.fromList([1]));
    _settle(h);
    h.server.streamRecv(0, Uint8List(8));
    h.server.streamSend(0, Uint8List.fromList([2]), fin: true);
    _settle(h);
    h.client.streamRecv(0, Uint8List(8));
    // Data acked both ways, server's FIN in: not complete without ours.
    expect(h.client.streamIds, contains(0));

    h.client.streamSend(0, Uint8List(0), fin: true);
    _settle(h);
    h.server.streamRecv(0, Uint8List(8));
    _settle(h);
    expect(h.client.streamIds, isNot(contains(0)));
    expect(h.server.streamIds, isNot(contains(0)));
  });

  test('readableStreamIds lists only streams with something to read', () {
    final h = _handshake();
    h.client.streamSend(0, Uint8List.fromList([1]));
    h.client.streamSend(4, Uint8List.fromList([2]), fin: true);
    h.client.streamSend(8, Uint8List.fromList([3]));
    _ship(h.client, h.server);
    h.server.streamRecv(4, Uint8List(8));
    expect(h.server.readableStreamIds.toList()..sort(), [0, 8]);
  });

  test('ping() sends an ack-eliciting packet the peer acknowledges', () {
    final h = _handshake();
    _settle(h);
    expect(h.client.send(Epoch.application), isNull);
    h.client.ping();
    final p = h.client.send(Epoch.application);
    expect(p, isNotNull);
    expect(h.client.send(Epoch.application), isNull, reason: 'one PING');
    h.server.recv(p!);
    expect(h.server.send(Epoch.application), isNotNull, reason: 'its ACK');
  });

  test('data lost after the handshake comes back on a PTO', () {
    final h = _handshake();
    _settle(h);
    h.server.streamSend(1, Uint8List.fromList([1, 2, 3]), fin: true);
    expect(h.server.send(Epoch.application), isNotNull); // lost
    final out = Uint8List(8);
    for (var i = 0; i < 4 && !h.client.streamReadable(1); i++) {
      final at = h.server.recovery.lossDetectionTimer;
      expect(at, isNotNull, reason: 'a PTO is armed');
      h.server.onTimeout(at!.add(const Duration(milliseconds: 1)));
      _settle(h);
    }
    expect(h.client.streamRecv(1, out), (3, true));
  });

  test('switching to a spare connection ID retires the old one', () {
    final h = _handshake();
    _settle(h);
    var n = 0;
    Uint8List fresh() => Uint8List.fromList(List.filled(8, 0xc0 + n++));
    final issued = h.server.issueSpareConnectionIds(fresh);
    expect(issued, hasLength(3), reason: "up to the client's limit of 4");
    expect(
      h.client.switchPeerConnectionId(),
      isFalse,
      reason: 'nothing received yet',
    );
    _settle(h);
    final before = h.client.peerCid!;
    expect(h.client.switchPeerConnectionId(), isTrue);
    expect(h.client.peerCid, issued.first);

    h.client.streamSend(0, Uint8List.fromList([1, 2]), fin: true);
    final p = h.client.send(Epoch.application)!;
    expect(p.sublist(1, 9), issued.first, reason: 'short header DCID');
    h.server.recv(p);
    expect(h.server.streamRecv(0, Uint8List(8)), (2, true));
    _settle(h);
    expect(h.server.takeRetiredLocalConnectionIds().single, before);
    // A replacement keeps the client's pool full.
    expect(h.server.issueSpareConnectionIds(fresh), hasLength(1));
  });

  test('a new path starts congestion control and RTT afresh', () {
    final h = _handshake();
    _settle(h);
    final initialCwnd = h.client.recovery.cwnd();
    final handshakeRtt = h.client.recovery.rtt();
    h.client.streamSend(0, Uint8List(60000), fin: true);
    for (var i = 0; i < 50; i++) {
      _settle(h);
      try {
        h.server.streamRecv(0, Uint8List(65536));
      } on QuicError {
        // Nothing new this round.
      }
    }
    expect(h.client.recovery.cwnd(), greaterThan(initialCwnd));
    expect(h.client.recovery.rtt(), lessThan(handshakeRtt));

    h.client.resetCongestionForNewPath();
    expect(h.client.recovery.cwnd(), initialCwnd);
    expect(h.client.recovery.rtt(), const RecoveryConfig().initialRtt);
  });

  test('isPathChallengeAnswered tracks each challenge', () {
    final h = _handshake();
    _settle(h);
    final a = Uint8List.fromList(List.filled(8, 7));
    final b = Uint8List.fromList(List.filled(8, 9));
    h.server.sendPathChallenge(a);
    expect(h.server.isPathChallengeAnswered(a), isFalse);
    _settle(h);
    expect(h.server.isPathChallengeAnswered(a), isTrue);
    expect(h.server.isPathChallengeAnswered(b), isFalse);
  });

  group('TrustStore', () {
    final a = generateSelfSignedP256Cert().cert;
    final b = generateSelfSignedP256Cert().cert;
    String pem(Uint8List der) =>
        '-----BEGIN CERTIFICATE-----\n'
        '${base64.encode(der)}\n-----END CERTIFICATE-----\n';

    test('adds a certificate once', () {
      final t = TrustStore()
        ..addDer(a)
        ..addDer(a);
      expect(t.length, 1);
    });

    test('a bundle with a broken certificate: skipped on request', () {
      final bundle =
          '${pem(a)}${pem(Uint8List.fromList([0x30, 1, 2]))}'
          '${pem(b)}';
      expect(() => TrustStore().addPem(bundle), throwsA(anything));
      final t = TrustStore();
      expect(t.addPem(bundle, skipInvalid: true), 2);
      expect(t.length, 2);
    });
  });

  test('the OS trust store loads', () async {
    final t = await loadSystemTrustStoreAsync();
    expect(t, isNotNull);
    expect(t!.length, greaterThan(20));
    expect(loadSystemTrustStore(), same(t));
  }, testOn: 'windows || linux || mac-os');
}
