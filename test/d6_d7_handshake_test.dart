// Regression tests for dart-quiche defects D6 (a ClientHello split across
// CRYPTO frames was parsed before it was complete) and D7 (the server
// echoed its configured ALPN instead of negotiating it).

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/cert_utils.dart';
import 'package:dart_quiche/src/handshake_keys.dart';
import 'package:dart_quiche/src/range_buf.dart';
import 'package:dart_quiche/src/tls_driver.dart';
import 'package:test/test.dart';

final _dcid = Uint8List.fromList(const [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08]);
final _clientScid = Uint8List.fromList(const [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
final _serverScid = Uint8List.fromList(const [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11]);

({Connection client, TlsClientDriver cd, Connection server, TlsServerDriver sd}) _endpoints({
  List<String> clientAlpns = const ['h3'],
  List<String>? serverAlpns,
}) {
  final client = Connection(localCid: _clientScid, isServer: false, peerCid: _dcid)
    ..spaces.installInitialKeys(cid: _dcid, version: protocolVersionV1, isServer: false);
  final server = Connection(localCid: _serverScid, isServer: true)
    ..spaces.installInitialKeys(cid: _dcid, version: protocolVersionV1, isServer: true);
  final cd = TlsClientDriver(conn: client, hostname: 'localhost', alpns: clientAlpns);
  final sd = TlsServerDriver(
      conn: server, serverCert: generateSelfSignedP256Cert(), originalDcid: _dcid, alpns: serverAlpns);
  return (client: client, cd: cd, server: server, sd: sd);
}

void _deliverCrypto(Connection to, Epoch epoch, Uint8List data, int offset) {
  to.spaces.crypto(epoch).cryptoStream.recv.write(RangeBuf.from(data, offset, false));
}

void main() {
  group('D6: ClientHello reassembly', () {
    test('a ClientHello delivered in pieces is parsed only once complete', () {
      final e = _endpoints();
      e.cd.start();
      final ch = e.cd.clientHelloBytes!;
      e.server.peerCid = _clientScid;
      // The first part alone (as when the second Initial is late or lost).
      for (final cut in [3, 4, 100, ch.length - 1]) {
        final e2 = _endpoints();
        e2.server.peerCid = _clientScid;
        _deliverCrypto(e2.server, Epoch.initial, Uint8List.sublistView(ch, 0, cut), 0);
        expect(e2.sd.poll(), isFalse, reason: 'cut at $cut: nothing to parse yet');
        expect(e2.sd.keysInstalled, isFalse);
        _deliverCrypto(e2.server, Epoch.initial, Uint8List.sublistView(ch, cut), cut);
        expect(e2.sd.poll(), isTrue, reason: 'cut at $cut: the whole ClientHello arrived');
        expect(e2.sd.keysInstalled, isTrue);
        expect(e2.sd.flightStaged, isTrue);
      }
    });

    test('the second part arriving first is held until the gap fills', () {
      final e = _endpoints();
      e.cd.start();
      final ch = e.cd.clientHelloBytes!;
      e.server.peerCid = _clientScid;
      final cut = ch.length ~/ 2;
      _deliverCrypto(e.server, Epoch.initial, Uint8List.sublistView(ch, cut), cut);
      expect(e.sd.poll(), isFalse);
      _deliverCrypto(e.server, Epoch.initial, Uint8List.sublistView(ch, 0, cut), 0);
      expect(e.sd.poll(), isTrue);
      expect(e.sd.keysInstalled, isTrue);
    });

    test('a declared length over the limit fails instead of buffering', () {
      final e = _endpoints();
      e.server.peerCid = _clientScid;
      _deliverCrypto(e.server, Epoch.initial, Uint8List.fromList([0x01, 0x10, 0x00, 0x00]), 0);
      expect(() => e.sd.poll(), throwsStateError);
    });

    test('a handshake through the normal packet path still completes', () {
      final e = _endpoints();
      e.cd.start();
      final rx = e.server.recv(e.client.send(Epoch.initial)!);
      e.server.peerCid = rx.sourceCid!.bytes;
      e.sd.poll();
      e.client.recv(e.server.send(Epoch.initial)!);
      e.cd.poll();
      e.client.recv(e.server.send(Epoch.handshake)!);
      e.cd.poll();
      e.server.recv(e.client.send(Epoch.handshake)!);
      e.sd.poll();
      expect(e.sd.handshakeComplete, isTrue);
    });
  });

  group('D7: ALPN negotiation', () {
    void runToFlight(({Connection client, TlsClientDriver cd, Connection server, TlsServerDriver sd}) e) {
      e.cd.start();
      final rx = e.server.recv(e.client.send(Epoch.initial)!);
      e.server.peerCid = rx.sourceCid!.bytes;
      e.sd.poll();
    }

    test('the server selects its most preferred protocol the client offered', () {
      final e = _endpoints(clientAlpns: ['h3-29', 'h3'], serverAlpns: ['h3', 'h3-29']);
      runToFlight(e);
      expect(e.sd.negotiatedAlpn, 'h3');
      e.client.recv(e.server.send(Epoch.initial)!);
      e.cd.poll();
      e.client.recv(e.server.send(Epoch.handshake)!);
      e.cd.poll();
      expect(e.cd.negotiatedAlpn, 'h3');
    });

    test('a client offering only another protocol gets no_application_protocol', () {
      final e = _endpoints(clientAlpns: ['h3-29']);
      runToFlight(e);
      expect(e.sd.failed, isTrue);
      expect(e.sd.keysInstalled, isFalse);
      expect(e.sd.negotiatedAlpn, isNull);
      // The close goes out in an Initial packet: no ServerHello first.
      final pkt = e.server.send(Epoch.initial);
      expect(pkt, isNotNull);
      e.client.recv(pkt!);
      expect(e.client.peerCloseErrorCode, 0x0178);
      expect(e.client.peerCloseIsApp, isFalse);
      expect(e.server.spaces.crypto(Epoch.initial).cryptoStream.send.isEmpty, isTrue,
          reason: 'no ServerHello was staged');
    });
  });

  // D8: 1-RTT keys were installed from the ServerHello transcript, before
  // the server Finished they must be derived from (RFC 8446 §7.1).
  test('D8: a client has no 1-RTT keys until it has the server Finished', () {
    final e = _endpoints();
    e.cd.start();
    final rx = e.server.recv(e.client.send(Epoch.initial)!);
    e.server.peerCid = rx.sourceCid!.bytes;
    e.sd.poll();
    e.client.recv(e.server.send(Epoch.initial)!); // ServerHello only
    e.cd.poll();
    expect(e.cd.keysInstalled, isTrue, reason: 'Handshake keys from the ServerHello');
    final app = e.client.spaces.crypto(Epoch.application);
    expect(app.cryptoSeal, isNull);
    expect(app.cryptoOpen, isNull);
    e.client.recv(e.server.send(Epoch.handshake)!); // through the server Finished
    e.cd.poll();
    expect(app.cryptoSeal, isNotNull);
    expect(app.cryptoOpen, isNotNull);
  });
}
