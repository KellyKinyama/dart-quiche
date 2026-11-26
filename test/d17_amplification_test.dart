// Regression test for dart-quiche defect D17: before the client's address
// is validated, a server's last datagram could overrun the 3x
// anti-amplification limit (RFC 9000 §8.1) by up to a full datagram.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/cert_utils.dart';
import 'package:dart_quiche/src/handshake_keys.dart';
import 'package:dart_quiche/src/tls_driver.dart';
import 'package:test/test.dart';

void main() {
  test('a client pads its Initial datagram to 1200 bytes (RFC 9000 §14.1)', () {
    final dcid = Uint8List.fromList(const [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
    final client = Connection(
        localCid: Uint8List.fromList(const [1, 2, 3, 4, 5, 6, 7, 8]), isServer: false, peerCid: dcid)
      ..spaces.installInitialKeys(cid: dcid, version: protocolVersionV1, isServer: false);
    TlsClientDriver(conn: client, hostname: 'localhost').start();
    final initial = client.send(Epoch.initial)!;
    expect(initial.length, greaterThanOrEqualTo(1200));
    expect(initial.length, lessThanOrEqualTo(1210));
  });

  test('a server never sends more than 3x what it received before validation', () {
    final dcid = Uint8List.fromList(const [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
    final client = Connection(
        localCid: Uint8List.fromList(const [1, 2, 3, 4, 5, 6, 7, 8]), isServer: false, peerCid: dcid)
      ..spaces.installInitialKeys(cid: dcid, version: protocolVersionV1, isServer: false);
    final server = Connection(localCid: Uint8List.fromList(const [9, 9, 9, 9, 9, 9, 9, 9]), isServer: true)
      ..spaces.installInitialKeys(cid: dcid, version: protocolVersionV1, isServer: true);
    // A long chain, so the server's flight is far larger than 3x one
    // Initial and the limit is what stops it.
    final cert = generateSelfSignedP256Cert()..chain = [for (var i = 0; i < 4; i++) Uint8List(1500)];
    final cd = TlsClientDriver(conn: client, hostname: 'localhost');
    final sd = TlsServerDriver(conn: server, serverCert: cert, originalDcid: dcid);
    cd.start();
    final initial = client.send(Epoch.initial)!;
    final rx = server.recv(initial);
    server.peerCid = rx.sourceCid!.bytes;
    sd.poll();

    var sent = 0;
    var datagrams = 0;
    for (var i = 0; i < 20; i++) {
      for (final epoch in [Epoch.initial, Epoch.handshake]) {
        final p = server.send(epoch);
        if (p == null) continue;
        sent += p.length;
        datagrams += 1;
      }
    }
    expect(datagrams, greaterThan(1));
    expect(sent, lessThanOrEqualTo(3 * initial.length));
    // The allowance is used, not abandoned early.
    expect(sent, greaterThan(3 * initial.length - 400));
  });
}
