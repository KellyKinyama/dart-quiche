// Q2 - the receive windows a connection enforces match the limits it
// advertises. They didn't: 256 KiB per stream and 1 MiB per connection
// were advertised, but credit was only granted once half of a 16 MiB window
// was used up - which a peer held to the advertised limits never does, so
// any transfer stopped dead at 256 KiB.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/local_limits.dart';
import 'package:test/test.dart';

Uint8List _id(int b) => Uint8List.fromList(List.filled(8, b));

/// A client and a server connection after a full handshake, and a
/// function moving every pending datagram across until both are quiet.
/// [dropToClient] decides, per datagram the server sends once the
/// handshake is done, whether it is lost.
(Connection, Connection, void Function()) _pair({
  bool Function()? dropToClient,
}) {
  final cert = generateSelfSignedP256Cert();
  final client = Connection(localCid: _id(1), isServer: false, peerCid: _id(9))
    ..spaces.installInitialKeys(
      cid: _id(9),
      version: protocolVersionV1,
      isServer: false,
    );
  final server = Connection(localCid: _id(2), isServer: true, peerCid: _id(1))
    ..spaces.installInitialKeys(
      cid: _id(9),
      version: protocolVersionV1,
      isServer: true,
    );
  final cd = TlsClientDriver(
    conn: client,
    hostname: 'x',
    pinnedCertSha256: cert.fingerPrint,
  );
  final sd = TlsServerDriver(
    conn: server,
    serverCert: cert,
    originalDcid: _id(9),
  );
  cd.start();
  var established = false;
  void pump() {
    for (var round = 0; round < 10000; round++) {
      var moved = false;
      while (cd.poll()) {}
      while (sd.poll()) {}
      Uint8List? d;
      while ((d = client.sendNext()) != null) {
        server.recvDatagram(d!);
        moved = true;
      }
      while (sd.poll()) {}
      while ((d = server.sendNext()) != null) {
        moved = true;
        if (established && (dropToClient?.call() ?? false)) continue;
        client.recvDatagram(d!);
      }
      if (!moved) {
        // Quiet: let loss detection run, as its timer would.
        final later = DateTime.now().add(const Duration(seconds: 5));
        final c = client.recovery.lossDetectionTimer != null;
        final s = server.recovery.lossDetectionTimer != null;
        if (!c && !s) return;
        if (c) client.onTimeout(later);
        if (s) server.onTimeout(later);
      }
    }
  }

  pump();
  expect(cd.handshakeComplete && sd.handshakeComplete, isTrue);
  established = true;
  return (client, server, pump);
}

/// Sends [total] bytes on stream [id] from [from] while [to] reads them,
/// writing whatever flow control accepts; returns the bytes read.
int _transfer(
  Connection from,
  Connection to,
  void Function() pump,
  int id,
  int total,
) {
  final chunk = Uint8List(16384);
  final buf = Uint8List(65536);
  var sent = 0, read = 0;
  var fin = false;
  for (var i = 0; i < 100000 && !fin; i++) {
    if (sent < total) {
      final n = total - sent < chunk.length ? total - sent : chunk.length;
      sent += from.streamSend(
        id,
        Uint8List.sublistView(chunk, 0, n),
        fin: sent + n == total,
      );
    }
    pump();
    while (to.streamReadable(id)) {
      final (n, f) = to.streamRecv(id, buf);
      read += n;
      if (f) fin = true;
      if (n == 0) break;
    }
  }
  return read;
}

void main() {
  test('a stream carries more than its initial window', () {
    final (client, server, pump) = _pair();
    const total = localInitialMaxStreamData * 4;
    expect(_transfer(client, server, pump, 2, total), total);
  });

  test('a connection carries more than its initial window', () {
    final (client, server, pump) = _pair();
    var read = 0;
    for (var i = 0; i < 3; i++) {
      read += _transfer(client, server, pump, 2 + 4 * i, localInitialMaxData);
    }
    expect(read, 3 * localInitialMaxData);
  });

  test('credit still arrives when the packets granting it are lost', () {
    var n = 0;
    final (client, server, pump) = _pair(dropToClient: () => ++n % 3 == 0);
    const total = localInitialMaxStreamData * 4;
    expect(_transfer(client, server, pump, 2, total), total);
    expect(n, greaterThan(10));
  });
}
