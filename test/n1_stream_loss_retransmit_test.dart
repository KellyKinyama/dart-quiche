// N1 (dart-apache docs/25): a STREAM packet lost in the middle of a response
// must be retransmitted once later packets are acknowledged.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/handshake_keys.dart';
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
    serverCert: generateSelfSignedP256Cert(),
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
  _exchange(client, server, drop: const {});
  return (client: client, server: server);
}

/// Delivers everything both sides want to send until both are idle.
/// [drop] holds indexes (in send order) of server packets to discard.
List<int> _exchange(
  Connection client,
  Connection server, {
  required Set<int> drop,
  int rounds = 200,
}) {
  final sent = <int>[];
  var serverIndex = 0;
  for (var round = 0; round < rounds; round++) {
    var moved = false;
    for (final epoch in const [Epoch.handshake, Epoch.application]) {
      while (true) {
        final packet = server.send(epoch);
        if (packet == null) break;
        moved = true;
        if (epoch == Epoch.application) {
          sent.add(packet.length);
          if (drop.contains(serverIndex++)) continue;
        }
        client.recv(packet);
      }
      while (true) {
        final packet = client.send(epoch);
        if (packet == null) break;
        moved = true;
        server.recv(packet);
      }
    }
    if (!moved) break;
  }
  return sent;
}

Uint8List _readAll(Connection conn, int streamId) {
  final out = BytesBuilder();
  final scratch = Uint8List(65536);
  while (true) {
    final int n;
    try {
      (n, _) = conn.streamRecv(streamId, scratch);
    } on QuicError {
      break;
    }
    if (n == 0) break;
    out.add(Uint8List.sublistView(scratch, 0, n));
  }
  return out.toBytes();
}

void main() {
  test('a STREAM packet lost mid-response is retransmitted after later '
      'packets are acknowledged', () {
    final (:client, :server) = _handshake();

    // Client opens stream 0 so the server has a peer-initiated stream to
    // answer on, as Edge does for GET /.
    client.streamSend(0, Uint8List.fromList('GET /'.codeUnits), fin: true);
    _exchange(client, server, drop: const {});
    expect(_readAll(server, 0).length, 5);

    // A 17,627-byte response, the size of the hung todo page in Edge.
    final body = Uint8List.fromList(List<int>.generate(17627, (i) => i % 251));
    server.streamSend(0, body, fin: true);

    // Drop the 4th application packet; deliver everything else and let the
    // client's ACKs flow back so packet-threshold loss detection applies.
    _exchange(client, server, drop: const {3});

    final received = _readAll(client, 0);
    expect(
      received.length,
      body.length,
      reason: 'the dropped range must be retransmitted without a timer',
    );
    expect(received, orderedEquals(body));
  });

  test('a lost final STREAM packet is only recovered by the loss-detection '
      'timer', () {
    final (:client, :server) = _handshake();
    client.streamSend(0, Uint8List.fromList('GET /'.codeUnits), fin: true);
    _exchange(client, server, drop: const {});
    _readAll(server, 0);

    final body = Uint8List.fromList(List<int>.generate(17627, (i) => i % 251));
    server.streamSend(0, body, fin: true);
    final sent = _exchange(client, server, drop: const {});
    final last = sent.length - 1;

    // Same response again on a new stream, dropping its last packet: no
    // later packet is acknowledged, so packet-threshold detection cannot fire.
    client.streamSend(4, Uint8List.fromList('GET /'.codeUnits), fin: true);
    _exchange(client, server, drop: const {});
    _readAll(server, 4);
    server.streamSend(4, body, fin: true);
    _exchange(client, server, drop: {last});
    final partial = _readAll(client, 4).length;
    expect(partial, lessThan(body.length));
    final deadline = server.recovery.lossDetectionTimer;
    expect(
      deadline,
      isNotNull,
      reason: 'the server must have a loss-detection deadline to honour',
    );

    server.onTimeout(deadline!.add(const Duration(milliseconds: 1)));
    expect(
      server.recovery.hasLostFrames(Epoch.application),
      isTrue,
      reason: 'the PTO must probe the space that holds the lost data',
    );
    _exchange(client, server, drop: const {});
    expect(partial + _readAll(client, 4).length, body.length);
  });

  test('D19: completing the handshake discards Initial and Handshake state '
      'from recovery', () {
    final (:client, :server) = _handshake();
    for (final conn in [client, server]) {
      expect(conn.isEpochDiscarded(Epoch.initial), isTrue);
      expect(
        conn.isEpochDiscarded(Epoch.handshake),
        isTrue,
        reason: conn.isServer
            ? 'the server confirms on completion'
            : 'the client confirms on HANDSHAKE_DONE',
      );
      expect(conn.recovery.hasLostFrames(Epoch.initial), isFalse);
      expect(conn.recovery.hasLostFrames(Epoch.handshake), isFalse);
    }
    // Nothing is left in flight once the final ACKs are exchanged, so no
    // PTO is armed for a space that can no longer send.
    expect(server.recovery.bytesInFlight(), 0);
  });
}
