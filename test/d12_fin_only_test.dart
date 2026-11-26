// Regression test for dart-quiche defect D12: a FIN-only write on an idle
// or fully acknowledged stream was never sent, so the stream never ended.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/send_buf.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';
import '_packet_test_helpers.dart';

/// The (stream id, offset, length, fin) of every STREAM frame in [packet].
List<(int, int, int, bool)> _streamFrames(Connection receiver, Uint8List packet) {
  final decrypted = decryptShortHeaderPacket(
    wire: packet,
    dcidLen: receiver.localCid.length,
    open: receiver.spaces.crypto(Epoch.application).cryptoOpen!,
  );
  final cursor = Octets.withSlice(decrypted.payload);
  final out = <(int, int, int, bool)>[];
  while (cursor.cap > 0) {
    final f = Frame.fromBytes(cursor, PacketType.short);
    if (f is StreamFrame) out.add((f.streamId, f.data.offset, f.data.len, f.data.fin));
  }
  return out;
}

void main() {
  group('SendBuf FIN delivery (D12)', () {
    test('a FIN-only write on an idle stream is to be sent', () {
      final s = SendBuf(maxData: 1000);
      s.write(Uint8List(0), true);
      expect(s.finToSend(), isTrue);
      final (n, fin) = s.emit(Uint8List(16));
      expect((n, fin), (0, true));
      expect(s.finToSend(), isFalse);
      expect(s.isComplete(), isFalse);
      s.ackAndDrop(0, 0, fin: true);
      expect(s.isComplete(), isTrue);
    });

    test('a lost FIN goes again alone once its data was acknowledged', () {
      final s = SendBuf(maxData: 1000);
      s.write(Uint8List(5), false);
      s.emit(Uint8List(16));
      s.ackAndDrop(0, 5);
      s.write(Uint8List(0), true);
      expect(s.finToSend(), isTrue);
      s.emit(Uint8List(16));
      expect(s.finToSend(), isFalse);
      s.retransmit(5, 0, fin: true);
      expect(s.finToSend(), isTrue, reason: 'the FIN-only frame was lost');
      s.emit(Uint8List(16));
      s.ackAndDrop(5, 0, fin: true);
      expect(s.isComplete(), isTrue);
    });

    test('data acknowledged without its FIN does not complete the stream', () {
      final s = SendBuf(maxData: 1000);
      s.write(Uint8List(5), true);
      s.emit(Uint8List(16));
      s.ackAndDrop(0, 5);
      expect(s.isComplete(), isFalse);
      s.retransmit(0, 5, fin: true);
      expect(s.finToSend(), isTrue);
    });

    test('a reset stream completes without a FIN', () {
      final s = SendBuf(maxData: 1000);
      s.write(Uint8List(5), false);
      s.emit(Uint8List(16));
      s.reset();
      expect(s.isComplete(), isTrue);
      expect(s.finToSend(), isFalse);
    });
  });

  test('a connection sends a FIN-only frame after the data was acknowledged', () {
    final (:client, :server) = handshakePair();
    server.streamSend(1, Uint8List(10)); // server-initiated bidi stream 1
    final first = server.send(Epoch.application)!;
    expect(_streamFrames(client, first), [(1, 0, 10, false)]);
    client.recv(first);
    // The client's ACK reaches the server; the data is fully acknowledged.
    server.recv(client.send(Epoch.application)!);

    server.streamSend(1, Uint8List(0), fin: true);
    final finPacket = server.send(Epoch.application);
    expect(finPacket, isNotNull, reason: 'the FIN must be sent');
    expect(_streamFrames(client, finPacket!), [(1, 10, 0, true)]);
    client.recv(finPacket);
    final (n, fin) = client.streamRecv(1, Uint8List(64));
    expect((n, fin), (10, true), reason: 'the client sees the data and the end of the stream');
  });
}
