// Regression test for the D10 follow-up: connection receive credit leaked
// when the application stopped reading a stream (STOP_SENDING), so every
// cancelled upload lowered MAX_DATA for the rest of the connection.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';
import '_packet_test_helpers.dart';

void main() {
  test('bytes dropped by STOP_SENDING give their connection credit back', () {
    final (:client, :server) = handshakePair();
    client.streamSend(0, Uint8List(3000));
    pump(client, server);
    expect(server.receiveConsumedForTest, 0, reason: 'nothing read yet');

    // The server stops reading: the 3000 unread bytes are discarded.
    server.streamStopSending(0, 0x10c);
    expect(server.receiveConsumedForTest, 3000);

    // More data the client sent before it saw STOP_SENDING is discarded
    // on arrival, and credited too.
    client.streamSend(0, Uint8List(2000));
    pump(client, server);
    expect(server.receiveConsumedForTest, 5000);
  });

  test('stopping a stream repeatedly does not credit twice', () {
    final (:client, :server) = handshakePair();
    client.streamSend(0, Uint8List(1000));
    pump(client, server);
    server.streamStopSending(0, 0x10c);
    server.streamStopSending(0, 0x10c);
    expect(server.receiveConsumedForTest, 1000);
  });

  for (final viaStopSending in [false, true]) {
    test('RESET_STREAM carries the offset sent, not the bytes written (stopSending=$viaStopSending)', () {
      final (:client, :server) = handshakePair();
      client.streamSend(0, Uint8List(200 * 1000));
      final first = client.send(Epoch.application)!;
      final sent = client.sentTotalForTest;
      expect(sent, lessThan(200 * 1000));
      server.recv(first);
      if (viaStopSending) {
        server.streamStopSending(0, 0x10c);
        pump(server, client); // the client answers STOP_SENDING with a reset
      } else {
        client.streamReset(0, 0x10c);
      }
      final resets = <ResetStreamFrame>[];
      for (var p = client.send(Epoch.application); p != null; p = client.send(Epoch.application)) {
        final d = decryptShortHeaderPacket(
            wire: p, dcidLen: server.localCid.length, open: server.spaces.crypto(Epoch.application).cryptoOpen!);
        final cursor = Octets.withSlice(d.payload);
        while (cursor.cap > 0) {
          final f = Frame.fromBytes(cursor, PacketType.short);
          if (f is ResetStreamFrame) resets.add(f);
        }
      }
      expect(resets, hasLength(1));
      expect(resets.single.finalSize, client.sentTotalForTest);
      expect(client.sentTotalForTest, sent, reason: 'nothing more was sent after the reset');
    });
  }
}
