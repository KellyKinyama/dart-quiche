// A client and server Connection after a full TLS handshake, for tests.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/cert_utils.dart';
import 'package:dart_quiche/src/handshake_keys.dart';
import 'package:dart_quiche/src/tls_driver.dart';

({Connection client, Connection server}) handshakePair() {
  final p = handshakeDrivers();
  return (client: p.client, server: p.server);
}

/// [handshakePair] with the TLS drivers, for tests that drive TLS after
/// the handshake.
({Connection client, TlsClientDriver cd, Connection server, TlsServerDriver sd}) handshakeDrivers() {
  final dcid = Uint8List.fromList(const [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
  final clientScid = Uint8List.fromList(const [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
  final serverScid = Uint8List.fromList(const [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11]);
  final client = Connection(localCid: clientScid, isServer: false, peerCid: dcid)
    ..spaces.installInitialKeys(cid: dcid, version: protocolVersionV1, isServer: false);
  final server = Connection(localCid: serverScid, isServer: true)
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
  cd.poll();
  server.recv(client.send(Epoch.handshake)!);
  sd.poll();
  return (client: client, cd: cd, server: server, sd: sd);
}

/// Delivers every application packet [from] has to send to [to].
int pump(Connection from, Connection to) {
  var n = 0;
  for (var p = from.send(Epoch.application); p != null; p = from.send(Epoch.application)) {
    to.recv(p);
    n += 1;
  }
  return n;
}
