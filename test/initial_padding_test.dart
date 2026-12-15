// Q1 - RFC 9000 §14.1: a client pads datagrams carrying Initial packets to
// 1200 bytes; a server needn't.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

Uint8List _id(int b) => Uint8List.fromList(List.filled(8, b));

(Connection, TlsClientDriver) _client() {
  final conn = Connection(localCid: _id(1), isServer: false, peerCid: _id(2))
    ..spaces.installInitialKeys(
      cid: _id(2),
      version: protocolVersionV1,
      isServer: false,
    );
  final driver = TlsClientDriver(
    conn: conn,
    hostname: 'localhost',
    pinnedCertSha256: Uint8List(32),
  );
  return (conn, driver);
}

void main() {
  test('a client\'s first Initial datagram is 1200 bytes', () {
    final (conn, driver) = _client();
    driver.start();
    final d = conn.sendNext()!;
    expect(d.length, Connection.minInitialDatagramSize);
    expect(d[0] & 0xf0, 0xc0); // long header, Initial
  });

  test('a client closing during the handshake still pads its Initial', () {
    final (conn, driver) = _client();
    driver.start();
    conn.sendNext();
    conn.close(errorCode: 0);
    final d = conn.sendNext()!;
    expect(d.length, greaterThanOrEqualTo(Connection.minInitialDatagramSize));
  });

  test('a server accepts the padded Initial; its own Initial is unpadded', () {
    final (client, driver) = _client();
    driver.start();
    final cert = generateSelfSignedP256Cert();
    final server = Connection(localCid: _id(3), isServer: true, peerCid: _id(1))
      ..spaces.installInitialKeys(
        cid: _id(2),
        version: protocolVersionV1,
        isServer: true,
      );
    final sd = TlsServerDriver(
      conn: server,
      serverCert: cert,
      originalDcid: _id(2),
    );
    server.recvDatagram(client.sendNext()!);
    while (sd.poll()) {}
    final initial = server.send(Epoch.initial)!;
    expect(initial.length, lessThan(300));
  });
}
