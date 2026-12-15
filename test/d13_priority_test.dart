// Regression test for dart-quiche defect D13: the scheduler ignored the
// RFC 9218 incremental flag (and sorted every stream, idle or not, per
// packet). Non-incremental streams of one urgency are sent one at a time
// in stream-ID order; incremental ones share the wire.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

/// Sends 20 KB on server streams 1 and 5 and returns how many bytes of
/// stream 1 the client had when the first byte of stream 5 arrived.
int _stream1BytesWhen5Starts({required bool incremental}) {
  final (:client, :server) = handshakePair();
  pump(server, client);
  const size = 20000;
  for (final id in [1, 5]) {
    server.setStreamPriority(id, urgency: 3, incremental: incremental);
    server.streamSend(id, Uint8List(size), fin: true);
  }
  // Idle streams are skipped, whatever their priority.
  for (final id in [9, 13]) {
    server.setStreamPriority(id, urgency: 0);
  }
  final got = {1: 0, 5: 0};
  final scratch = Uint8List(65536);
  for (var round = 0; round < 200; round++) {
    final p = server.send(Epoch.application);
    if (p == null) {
      pump(client, server);
      if (got[1] == size && got[5] == size) break;
      continue;
    }
    client.recv(p);
    for (final id in [1, 5]) {
      while (client.streamReadable(id)) {
        final (n, _) = client.streamRecv(id, scratch);
        if (n == 0) break;
        got[id] = got[id]! + n;
      }
    }
    if (got[5]! > 0) return got[1]!;
  }
  fail('stream 5 never received data');
}

void main() {
  test('non-incremental streams are sent one at a time, in ID order', () {
    expect(_stream1BytesWhen5Starts(incremental: false), 20000);
  });

  test('incremental streams share the wire', () {
    expect(_stream1BytesWhen5Starts(incremental: true), lessThan(20000));
  });
}
