// Regression tests for dart-quiche defect D25: TLS KeyUpdate and other
// post-handshake messages in 1-RTT CRYPTO data were skipped. RFC 9001 §6
// forbids KeyUpdate in QUIC (unexpected_message, CRYPTO_ERROR 0x010a).

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/range_buf.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

// KeyUpdate(update_not_requested): type 0x18, length 1, body 0.
final _keyUpdate = Uint8List.fromList(const [0x18, 0x00, 0x00, 0x01, 0x00]);

void main() {
  test('a server closes with unexpected_message on a client KeyUpdate', () {
    final p = handshakeDrivers();
    pump(p.server, p.client);
    p.client.queueFrameForTest(CryptoFrame(RangeBuf.from(_keyUpdate, 0, false)));
    pump(p.client, p.server);
    p.sd.poll();
    expect(p.sd.failed, isTrue);
    pump(p.server, p.client);
    expect(p.client.peerCloseErrorCode, 0x010a);
    expect(p.client.peerCloseIsApp, isFalse);
  });

  test('a client closes with unexpected_message on a server KeyUpdate', () {
    final p = handshakeDrivers();
    pump(p.server, p.client);
    p.cd.poll();
    p.server.queueFrameForTest(CryptoFrame(RangeBuf.from(_keyUpdate, 0, false)));
    pump(p.server, p.client);
    p.cd.poll();
    pump(p.client, p.server);
    expect(p.server.peerCloseErrorCode, 0x010a);
    expect(p.server.peerCloseIsApp, isFalse);
  });

  test('without 1-RTT CRYPTO data the connection stays open', () {
    final p = handshakeDrivers();
    pump(p.server, p.client);
    p.cd.poll();
    p.sd.poll();
    pump(p.client, p.server);
    expect(p.sd.failed, isFalse);
    expect(p.server.peerCloseErrorCode, isNull);
    expect(p.client.peerCloseErrorCode, isNull);
  });
}
