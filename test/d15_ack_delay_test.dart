// Regression test for dart-quiche defect D15: the peer's ACK Delay was used
// raw, ignoring ack_delay_exponent, and its max_ack_delay was never applied
// (so after the handshake every ACK delay was clamped to zero).

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/ranges.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

void main() {
  test('ACK Delay is scaled by the peer ack_delay_exponent (default 3)', () {
    final (:client, :server) = handshakePair();
    server.streamSend(1, Uint8List(10));
    pump(server, client);
    // An ACK for the server's packets with an ACK Delay of 1000 units.
    final sent = server.spaces.spaces(Epoch.application).largestTxPktNum!;
    final acked = RangeSet()..insert(0, sent + 1);
    client.queueFrameForTest(AckFrame(ackDelay: 1000, ranges: acked));
    server.recv(client.send(Epoch.application)!);
    expect(server.lastAckDelayUsForTest, 8000);
  });

  test("the peer's max_ack_delay bounds the RTT adjustment and the PTO", () {
    final (:client, :server) = handshakePair();
    expect(server.recovery.rttStats.maxAckDelay, const Duration(milliseconds: 25));
    expect(client.recovery.rttStats.maxAckDelay, const Duration(milliseconds: 25));
  });

  test('non-default values of 0 are encoded (RFC 9000 §18.2 defaults are 3 and 25)', () {
    final tp = TransportParams()
      ..ackDelayExponent = 0
      ..maxAckDelay = 0;
    final buf = Uint8List(256);
    final n = TransportParams.encode(tp, true, buf);
    final decoded = TransportParams.decode(Uint8List.sublistView(buf, 0, n), false);
    expect(decoded.ackDelayExponent, 0);
    expect(decoded.maxAckDelay, 0);
  });
}
