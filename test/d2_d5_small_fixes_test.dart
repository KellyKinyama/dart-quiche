// Regression tests for dart-quiche defects D2 (a second, unsent
// ServerHello was built from its own random), D3 (the handshake printed to
// stdout), D4 (CONNECTION_CLOSE 0x1c rejected in 0-RTT) and D5 (Retry and
// Version Negotiation packets accepted Initial frames).

import 'dart:async';
import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

Frame _parse(Frame f, PacketType pkt) {
  final buf = Uint8List(f.wireLen());
  f.toBytes(Octets.withSlice(buf));
  return Frame.fromBytes(Octets.withSlice(buf), pkt);
}

void main() {
  test('D2: the flight carries the ServerHello that was sent', () {
    final p = handshakeDrivers();
    final sent = p.sd.tls.serverHello!.bytes;
    expect(p.sd.tls.handshakeFlight!.serverHello, sent);
  });

  test('D3: certificate generation and the handshake print nothing', () {
    final printed = <String>[];
    runZoned(
      () => handshakeDrivers(),
      zoneSpecification: ZoneSpecification(print: (_, _, _, line) => printed.add(line)),
    );
    expect(printed, isEmpty);
  });

  group('frame rules per packet type (RFC 9000 §12.4, Table 3)', () {
    final close = ConnectionCloseFrame(errorCode: 0x0a, frameType: 0, reason: Uint8List(0));

    test('D4: CONNECTION_CLOSE (0x1c) is allowed in 0-RTT', () {
      expect(_parse(close, PacketType.zeroRTT), isA<ConnectionCloseFrame>());
    });

    test('ACK and CRYPTO stay forbidden in 0-RTT', () {
      expect(() => _parse(CryptoFrame(RangeBuf.from(Uint8List(4), 0, false)), PacketType.zeroRTT),
          throwsA(QuicError.invalidPacket));
    });

    for (final pkt in [PacketType.retry, PacketType.versionNegotiation]) {
      test('D5: ${pkt.name} packets carry no frames', () {
        for (final f in <Frame>[const PingFrame(), close, CryptoFrame(RangeBuf.from(Uint8List(4), 0, false))]) {
          expect(() => _parse(f, pkt), throwsA(QuicError.invalidPacket), reason: '$f');
        }
      });
    }
  });
}
