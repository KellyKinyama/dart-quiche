// Regression tests for dart-quiche defect D26: CANCEL_PUSH, GOAWAY and
// MAX_PUSH_ID payloads and IDs were not validated (RFC 9114 §5.2, §7.1,
// §7.2.3, §7.2.7).

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

const _settings = [0x04, 0x00]; // an empty SETTINGS frame

/// Sends [frames] after SETTINGS on a raw control stream from one peer to
/// the other's HTTP/3 layer and returns the HTTP/3 error code the receiver
/// closed the connection with (null if it did not).
int? _closeCode(List<int> frames, {required bool toServer}) {
  final (:client, :server) = handshakePair();
  final (sender, receiver) = toServer ? (client, server) : (server, client);
  final h3 = toServer ? H3Connection.server(server) : H3Connection.client(client);
  pump(receiver, sender);
  // The first uni stream the sender may open: 2 for a client, 3 for a server.
  sender.streamSend(toServer ? 2 : 3, Uint8List.fromList([0x00, ..._settings, ...frames]));
  pump(sender, receiver);
  try {
    while (h3.pollEvent() != null) {}
  } on H3Error {
    // Raised along with the close.
  }
  pump(receiver, sender);
  if (sender.peerCloseErrorCode == null) return null;
  expect(sender.peerCloseIsApp, isTrue);
  return sender.peerCloseErrorCode;
}

void main() {
  group('frame length: H3_FRAME_ERROR', () {
    for (final (name, type) in [('CANCEL_PUSH', 0x03), ('GOAWAY', 0x07), ('MAX_PUSH_ID', 0x0d)]) {
      test('$name with bytes after its ID', () {
        expect(_closeCode([0x0d, 0x01, 0x10, type, 0x02, 0x00, 0x00], toServer: true), 0x106);
      });
    }
  });

  group('on a server', () {
    test('MAX_PUSH_ID that decreases: H3_ID_ERROR', () {
      expect(_closeCode([0x0d, 0x01, 0x0a, 0x0d, 0x01, 0x05], toServer: true), 0x108);
    });
    test('MAX_PUSH_ID that stays or grows is accepted', () {
      expect(_closeCode([0x0d, 0x01, 0x05, 0x0d, 0x01, 0x05, 0x0d, 0x01, 0x0a], toServer: true), isNull);
    });
    test('CANCEL_PUSH before any MAX_PUSH_ID: H3_ID_ERROR', () {
      expect(_closeCode([0x03, 0x01, 0x00], toServer: true), 0x108);
    });
    test('CANCEL_PUSH beyond MAX_PUSH_ID: H3_ID_ERROR', () {
      expect(_closeCode([0x0d, 0x01, 0x03, 0x03, 0x01, 0x04], toServer: true), 0x108);
    });
    test('CANCEL_PUSH within MAX_PUSH_ID is accepted', () {
      expect(_closeCode([0x0d, 0x01, 0x03, 0x03, 0x01, 0x03], toServer: true), isNull);
    });
    test('a client GOAWAY that increases: H3_ID_ERROR', () {
      expect(_closeCode([0x07, 0x01, 0x08, 0x07, 0x01, 0x09], toServer: true), 0x108);
    });
  });

  group('on a client', () {
    test('GOAWAY with a stream ID that is not client bidirectional: H3_ID_ERROR', () {
      expect(_closeCode([0x07, 0x01, 0x01], toServer: false), 0x108);
    });
    test('GOAWAY that increases: H3_ID_ERROR', () {
      expect(_closeCode([0x07, 0x01, 0x08, 0x07, 0x01, 0x0c], toServer: false), 0x108);
    });
    test('GOAWAY that decreases is accepted', () {
      expect(_closeCode([0x07, 0x01, 0x08, 0x07, 0x01, 0x04], toServer: false), isNull);
    });
    test('MAX_PUSH_ID from a server: H3_FRAME_UNEXPECTED', () {
      expect(_closeCode([0x0d, 0x01, 0x01], toServer: false), 0x105);
    });
  });
}
