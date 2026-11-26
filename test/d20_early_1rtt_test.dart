// Regression test for dart-quiche defect D20: the server processed 1-RTT
// packets (for example an HTTP/3 request) before it had verified the
// client Finished (RFC 9001 §5.7).

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/cert_utils.dart';
import 'package:dart_quiche/src/handshake_keys.dart';
import 'package:dart_quiche/src/tls_driver.dart';
import 'package:test/test.dart';

void main() {
  test('1-RTT data waits for the client Finished, then is processed', () {
    final dcid = Uint8List.fromList(const [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
    final client = Connection(
        localCid: Uint8List.fromList(const [1, 2, 3, 4, 5, 6, 7, 8]), isServer: false, peerCid: dcid)
      ..spaces.installInitialKeys(cid: dcid, version: protocolVersionV1, isServer: false);
    final server = Connection(localCid: Uint8List.fromList(const [9, 9, 9, 9, 9, 9, 9, 9]), isServer: true)
      ..spaces.installInitialKeys(cid: dcid, version: protocolVersionV1, isServer: true);
    final cd = TlsClientDriver(conn: client, hostname: 'localhost');
    final sd = TlsServerDriver(conn: server, serverCert: generateSelfSignedP256Cert(), originalDcid: dcid);
    cd.start();
    final rx = server.recv(client.send(Epoch.initial)!);
    server.peerCid = rx.sourceCid!.bytes;
    sd.poll();
    client.recv(server.send(Epoch.initial)!);
    cd.poll();
    client.recv(server.send(Epoch.handshake)!);
    cd.poll(); // the client has its Finished staged and 1-RTT keys

    final finished = client.send(Epoch.handshake)!;
    client.streamSend(0, Uint8List.fromList('GET /'.codeUnits), fin: true);
    final request = client.send(Epoch.application)!;

    // The request overtakes the Finished (reordering, or the Finished lost).
    expect(() => server.recv(request), throwsA(QuicError.done));
    expect(server.streamReadable(0), isFalse, reason: 'not processed before the Finished');

    // The Finished arrives but is not yet verified: still held.
    server.recv(finished);
    expect(server.streamReadable(0), isFalse);

    sd.poll();
    expect(sd.handshakeComplete, isTrue);
    expect(server.streamReadable(0), isTrue, reason: 'replayed once the handshake completed');
    final (n, fin) = server.streamRecv(0, Uint8List(16));
    expect((n, fin), (5, true));
  });
  test('HANDSHAKE_DONE waits for the client Finished (RFC 9001 §4.1.2)', () {
    final dcid = Uint8List.fromList(const [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
    final client = Connection(
        localCid: Uint8List.fromList(const [1, 2, 3, 4, 5, 6, 7, 8]), isServer: false, peerCid: dcid)
      ..spaces.installInitialKeys(cid: dcid, version: protocolVersionV1, isServer: false);
    final server = Connection(localCid: Uint8List.fromList(const [9, 9, 9, 9, 9, 9, 9, 9]), isServer: true)
      ..spaces.installInitialKeys(cid: dcid, version: protocolVersionV1, isServer: true);
    final cd = TlsClientDriver(conn: client, hostname: 'localhost');
    final sd = TlsServerDriver(conn: server, serverCert: generateSelfSignedP256Cert(), originalDcid: dcid);
    cd.start();
    final rx = server.recv(client.send(Epoch.initial)!);
    server.peerCid = rx.sourceCid!.bytes;
    sd.poll();
    expect(server.spaces.crypto(Epoch.application).cryptoSeal, isNotNull);
    expect(server.send(Epoch.application), isNull, reason: 'nothing to send yet, not even HANDSHAKE_DONE');
    client.recv(server.send(Epoch.initial)!);
    cd.poll();
    client.recv(server.send(Epoch.handshake)!);
    cd.poll();
    server.recv(client.send(Epoch.handshake)!);
    sd.poll();
    expect(sd.handshakeComplete, isTrue);
    final done = server.send(Epoch.application);
    expect(done, isNotNull, reason: 'HANDSHAKE_DONE once the Finished is verified');
  });
}
