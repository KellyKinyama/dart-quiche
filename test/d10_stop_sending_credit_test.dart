// Regression test for the D10 follow-up: connection receive credit leaked
// when the application stopped reading a stream (STOP_SENDING), so every
// cancelled upload lowered MAX_DATA for the rest of the connection.

import 'dart:typed_data';

import 'package:test/test.dart';

import '_handshake_helper.dart';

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
}
