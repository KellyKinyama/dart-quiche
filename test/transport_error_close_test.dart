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

  group('stream initiator rules close with STREAM_STATE_ERROR (RFC 9000 §19.8)', () {
    // Stream 1 is server-initiated bidi, 3 server-initiated uni, 2
    // client-initiated uni. The client sends; the server rejects.
    for (final (name, frame) in <(String, Frame)>[
      ('STREAM on a server stream the server never opened',
          StreamFrame(streamId: 1, data: RangeBuf.from(Uint8List(1), 0, false))),
      ('STREAM on a server-initiated unidirectional stream',
          StreamFrame(streamId: 3, data: RangeBuf.from(Uint8List(1), 0, false))),
      ('RESET_STREAM on a server stream the server never opened',
          const ResetStreamFrame(streamId: 5, errorCode: 0, finalSize: 0)),
      ('STOP_SENDING on the client\'s own unidirectional stream',
          const StopSendingFrame(streamId: 2, errorCode: 0)),
      ('MAX_STREAM_DATA on the client\'s own unidirectional stream',
          const MaxStreamDataFrame(streamId: 2, max: 1000)),
    ]) {
      test(name, () {
        final (:client, :server) = handshakePair();
        if (frame is StopSendingFrame || frame is MaxStreamDataFrame) {
          client.streamSend(2, Uint8List(1)); // the client's uni stream exists
          pump(client, server);
        }
        final thrown = QuicError.invalidStreamState((frame as dynamic).streamId as int);
        expect(_closeCodeFor(client, server, frame, thrown), 0x05);
      });
    }

    test('frames on a stream the server opened are accepted', () {
      final (:client, :server) = handshakePair();
      server.streamSend(1, Uint8List(4));
      pump(server, client);
      client.streamSend(1, Uint8List(4), fin: true);
      expect(() => pump(client, server), returnsNormally);
    });
  });

  test('MAX_STREAMS gives back a slot per closed peer stream, not per stream opened', () {
    final (:client, :server) = handshakePair();
    // 128 concurrent streams are allowed: open them all without closing.
    for (var i = 0; i < 128; i++) {
      client.streamSend(4 * i, Uint8List(1));
    }
    pump(client, server);
    pump(server, client);
    final open = StreamFrame(streamId: 4 * 128, data: RangeBuf.from(Uint8List(1), 0, false));
    expect(_closeCodeFor(client, server, open, QuicError.streamLimit), 0x04,
        reason: 'opening streams does not raise the limit');
  });

  test('closed peer streams raise MAX_STREAMS', () {
    final (:client, :server) = handshakePair();
    // 40 request/response exchanges that complete on both sides.
    for (var i = 0; i < 40; i++) {
      client.streamSend(4 * i, Uint8List(1), fin: true);
    }
    pump(client, server);
    for (var i = 0; i < 40; i++) {
      server.streamRecv(4 * i, Uint8List(8));
      server.streamSend(4 * i, Uint8List(1), fin: true);
    }
    for (var round = 0; round < 4; round++) {
      pump(server, client);
      pump(client, server);
    }
    expect(client.peerMaxStreamsBidiForTest, greaterThanOrEqualTo(128 + 32));
  });
}
