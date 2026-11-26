// The D9/D10 follow-up: flow-control and stream-limit violations threw a
// QuicError, but the connection stayed open and no CONNECTION_CLOSE with
// the transport error code (RFC 9000 §20.1) was sent.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/range_buf.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

/// Sends [frame] from [client] in its own packet, delivers it to [server]
/// (which must reject it), then returns the transport error code the
/// server's CONNECTION_CLOSE carries back.
int _closeCodeFor(Connection client, Connection server, Frame frame, QuicError thrown) {
  client.queueFrameForTest(frame);
  final packet = client.send(Epoch.application)!;
  expect(() => server.recv(packet), throwsA(equals(thrown)));
  final close = server.send(Epoch.application);
  expect(close, isNotNull, reason: 'a CONNECTION_CLOSE must be sent');
  client.recv(close!);
  expect(client.peerCloseIsApp, isFalse);
  return client.peerCloseErrorCode!;
}

void main() {
  test('data beyond the connection or stream limit closes with FLOW_CONTROL_ERROR', () {
    final (:client, :server) = handshakePair();
    final frame = StreamFrame(streamId: 0, data: RangeBuf.from(Uint8List(10), 1 << 40, false));
    expect(_closeCodeFor(client, server, frame, QuicError.flowControl), 0x03);
  });

  test('a stream beyond MAX_STREAMS closes with STREAM_LIMIT_ERROR', () {
    final (:client, :server) = handshakePair();
    final frame = StreamFrame(streamId: 4 * 100000, data: RangeBuf.from(Uint8List(1), 0, false));
    expect(_closeCodeFor(client, server, frame, QuicError.streamLimit), 0x04);
  });

  test('a final size that changes closes with FINAL_SIZE_ERROR', () {
    final (:client, :server) = handshakePair();
    client.streamSend(0, Uint8List(10), fin: true);
    pump(client, server);
    final frame = StreamFrame(streamId: 0, data: RangeBuf.from(Uint8List(5), 10, true));
    expect(_closeCodeFor(client, server, frame, QuicError.finalSize), 0x06);
  });
}
