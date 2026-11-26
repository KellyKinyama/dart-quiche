// Regression tests for dart-quiche defects D21 (HTTP/3 stream and frame
// rules not enforced), D22 (request headers not validated) and D23 (eager
// reads defeated flow control).

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

Uint8List _b(String s) => Uint8List.fromList(s.codeUnits);
H3Header _h(String n, String v) => H3Header(_b(n), _b(v));

/// Writes raw stream bytes from the client, lets the server's HTTP/3 layer
/// process them, and returns the HTTP/3 error code the server closed the
/// connection with (null if it did not).
int? _serverCloseCode(Map<int, (List<int>, bool)> streams) {
  final (:client, :server) = handshakePair();
  final h3 = H3Connection.server(server);
  pump(server, client);
  streams.forEach((id, s) => client.streamSend(id, Uint8List.fromList(s.$1), fin: s.$2));
  pump(client, server);
  try {
    while (h3.pollEvent() != null) {}
  } on H3Error {
    // Raised along with the close.
  }
  pump(server, client);
  if (client.peerCloseErrorCode == null) return null;
  expect(client.peerCloseIsApp, isTrue);
  return client.peerCloseErrorCode;
}

const _settings = [0x04, 0x00]; // an empty SETTINGS frame

void main() {
  group('D21: connection errors (RFC 9114 §6.2, §7)', () {
    test('a valid control stream is accepted', () {
      expect(_serverCloseCode({2: ([0x00, ..._settings], false)}), isNull);
    });
    test('first control frame not SETTINGS: H3_MISSING_SETTINGS', () {
      expect(_serverCloseCode({2: ([0x00, 0x07, 0x01, 0x00], false)}), 0x10a);
    });
    test('second SETTINGS: H3_FRAME_UNEXPECTED', () {
      expect(_serverCloseCode({2: ([0x00, ..._settings, ..._settings], false)}), 0x105);
    });
    test('DATA on the control stream: H3_FRAME_UNEXPECTED', () {
      expect(_serverCloseCode({2: ([0x00, ..._settings, 0x00, 0x00], false)}), 0x105);
    });
    test('an HTTP/2 frame type on the control stream: H3_FRAME_UNEXPECTED', () {
      expect(_serverCloseCode({2: ([0x00, ..._settings, 0x06, 0x00], false)}), 0x105);
    });
    test('a second control stream: H3_STREAM_CREATION_ERROR', () {
      expect(_serverCloseCode({2: ([0x00, ..._settings], false), 6: ([0x00], false)}), 0x103);
    });
    test('a push stream sent to a server: H3_STREAM_CREATION_ERROR', () {
      expect(_serverCloseCode({2: ([0x00, ..._settings], false), 6: ([0x01, 0x00], false)}), 0x103);
    });
    test('closing the control stream: H3_CLOSED_CRITICAL_STREAM', () {
      expect(_serverCloseCode({2: ([0x00, ..._settings], true)}), 0x104);
    });
    test('closing a QPACK stream: H3_CLOSED_CRITICAL_STREAM', () {
      expect(_serverCloseCode({2: ([0x00, ..._settings], false), 6: ([0x02], true)}), 0x104);
    });
    test('an HTTP/2 setting identifier: H3_SETTINGS_ERROR', () {
      expect(_serverCloseCode({2: ([0x00, 0x04, 0x02, 0x02, 0x00], false)}), 0x109);
    });
    test('a repeated setting identifier: H3_SETTINGS_ERROR', () {
      expect(_serverCloseCode({2: ([0x00, 0x04, 0x04, 0x06, 0x10, 0x06, 0x10], false)}), 0x109);
    });
    test('DATA before HEADERS on a request stream: H3_FRAME_UNEXPECTED', () {
      expect(_serverCloseCode({0: ([0x00, 0x01, 0x61], false)}), 0x105);
    });
    test('SETTINGS on a request stream: H3_FRAME_UNEXPECTED', () {
      expect(_serverCloseCode({0: (_settings, false)}), 0x105);
    });
    test('a request stream that ends inside a frame: H3_FRAME_ERROR', () {
      expect(_serverCloseCode({0: ([0x01, 0x0a, 0x00], true)}), 0x106);
    });
  });

  group('D22: malformed requests are reset with H3_MESSAGE_ERROR (RFC 9114 §4.2-§4.4)', () {
    /// Sends [headers] as a request and returns (server saw it, the
    /// error code the server reset the stream with).
    (bool, int?) send(List<H3Header> headers) {
      final (:client, :server) = handshakePair();
      final c = H3Connection.client(client);
      final s = H3Connection.server(server);
      for (var i = 0; i < 3; i++) {
        pump(client, server);
        pump(server, client);
      }
      while (c.pollEvent() != null) {}
      while (s.pollEvent() != null) {}
      final id = c.sendRequest(headers);
      var seen = false;
      int? reset;
      for (var i = 0; i < 3; i++) {
        pump(client, server);
        for (var ev = s.pollEvent(); ev != null; ev = s.pollEvent()) {
          if (ev is H3HeadersEvent) seen = true;
        }
        pump(server, client);
        // Read before the client's next send() collects the reset stream.
        reset ??= client.streamRecvError(id);
      }
      return (seen, reset);
    }

    final base = [_h(':method', 'GET'), _h(':scheme', 'https'), _h(':authority', 'a.example'), _h(':path', '/')];
    for (final (name, headers) in <(String, List<H3Header>)>[
      ('a normal GET', base),
      ('Host instead of :authority', [_h(':method', 'GET'), _h(':scheme', 'https'), _h(':path', '/'), _h('host', 'a')]),
      ('CONNECT with :authority only', [_h(':method', 'CONNECT'), _h(':authority', 'a.example:443')]),
      ('Extended CONNECT (RFC 9220)', [...base.map((h) => String.fromCharCodes(h.name) == ':method' ? _h(':method', 'CONNECT') : h), _h(':protocol', 'webtransport')]),
      ('te: trailers', [...base, _h('te', 'trailers')]),
    ]) {
      test('accepted: $name', () {
        final (seen, reset) = send(headers);
        expect(seen, isTrue);
        expect(reset, isNull);
      });
    }

    for (final (name, headers) in <(String, List<H3Header>)>[
      ('a pseudo-header after a regular field', [_h(':method', 'GET'), _h('accept', '*/*'), _h(':scheme', 'https'), _h(':authority', 'a'), _h(':path', '/')]),
      ('an unknown pseudo-header', [...base.take(4), _h(':foo', 'x')]),
      ('a repeated :path', [...base, _h(':path', '/again')].toList()..sort((a, b) => (b.name[0] == 0x3a ? 1 : 0) - (a.name[0] == 0x3a ? 1 : 0))),
      ('no :method', base.skip(1).toList()),
      ('no :scheme', [base[0], base[2], base[3]]),
      ('an empty :path', [base[0], base[1], base[2], _h(':path', '')]),
      ('https with neither :authority nor Host', [base[0], base[1], base[3]]),
      ('a connection-specific field', [...base, _h('connection', 'keep-alive')]),
      ('transfer-encoding', [...base, _h('transfer-encoding', 'chunked')]),
      ('te other than trailers', [...base, _h('te', 'gzip')]),
      ('CONNECT with :path', [_h(':method', 'CONNECT'), _h(':authority', 'a:443'), _h(':path', '/')]),
      ('a CR in a value', [...base, _h('x-a', 'b\rc')]),
    ]) {
      test('rejected: $name', () {
        final (seen, reset) = send(headers);
        expect(seen, isFalse, reason: 'not delivered to the application');
        expect(reset, 0x10e);
      });
    }

    test('rejected: an upper-case field name', () {
      // Built by hand: the QPACK encoder lower-cases names. Static
      // :method GET (17), :scheme https (23), :path / (1), :authority (0)
      // with value "a", then a literal name "X-A" with value "1".
      final section = [0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, 0x61, 0x23, ..._b('X-A'), 0x01, ..._b('1')];
      final (:client, :server) = handshakePair();
      final s = H3Connection.server(server);
      pump(server, client);
      client.streamSend(0, Uint8List.fromList([0x01, section.length, ...section]), fin: true);
      pump(client, server);
      var seen = false;
      for (var ev = s.pollEvent(); ev != null; ev = s.pollEvent()) {
        if (ev is H3HeadersEvent) seen = true;
      }
      pump(server, client);
      expect(seen, isFalse);
      expect(client.streamRecvError(0), 0x10e);
    });

    test('a request stream that ends before HEADERS: H3_REQUEST_INCOMPLETE', () {
      final (:client, :server) = handshakePair();
      final s = H3Connection.server(server);
      pump(server, client);
      client.streamSend(0, Uint8List(0), fin: true);
      pump(client, server);
      while (s.pollEvent() != null) {}
      pump(server, client);
      expect(client.streamRecvError(0), 0x10d);
    });
  });

  group('review follow-ups', _reviewFollowUps);

  test('D23: request bodies are read only as the application polls them', () {
    final (:client, :server) = handshakePair();
    final c = H3Connection.client(client);
    final s = H3Connection.server(server);
    for (var i = 0; i < 3; i++) {
      pump(client, server);
      pump(server, client);
    }
    while (c.pollEvent() != null) {}
    while (s.pollEvent() != null) {}
    // More than the 64 KiB we queue per stream, within the 256 KiB stream
    // window (sendRequest writes only what the window allows).
    final body = Uint8List(200 * 1024);
    for (var i = 0; i < body.length; i++) {
      body[i] = i & 0xff;
    }
    final consumedBefore = server.receiveConsumedForTest;
    final id = c.sendRequest([..._baseRequest()], body: body);
    // The client sends what flow control allows. The application polls
    // one event per round, so QUIC credit may run ahead of what it took
    // by at most the per-stream queue (plus the frame headers).
    final received = BytesBuilder();
    var fin = false;
    var maxAhead = 0;
    for (var i = 0; i < 40; i++) {
      pump(client, server);
      final ev = s.pollEvent();
      if (ev is H3DataEvent && ev.streamId == id) {
        received.add(ev.data);
        fin = fin || ev.fin;
      }
      final ahead = server.receiveConsumedForTest - consumedBefore - received.length;
      if (ahead > maxAhead) maxAhead = ahead;
      expect(s.bufferedBytesForTest(id), lessThanOrEqualTo(64 * 1024 + 8192));
      pump(server, client);
    }
    expect(maxAhead, lessThanOrEqualTo(64 * 1024 + 8192 + 256),
        reason: 'unpolled data stays in the QUIC receive buffer');
    // Polling everything delivers the whole body, in order.
    for (var round = 0; round < 2000 && !fin; round++) {
      for (var ev = s.pollEvent(); ev != null; ev = s.pollEvent()) {
        if (ev is H3DataEvent && ev.streamId == id) {
          received.add(ev.data);
          fin = fin || ev.fin;
        }
        if (ev is H3FinishedEvent && ev.streamId == id) fin = true;
      }
      pump(client, server);
      pump(server, client);
    }
    expect(fin, isTrue);
    expect(received.toBytes(), body);
  });
}

/// Review follow-ups to c581c47: interim responses and frames larger than
/// the per-stream read cap.
void _reviewFollowUps() {
  test('a client accepts interim (1xx) responses before the final one', () {
    final (:client, :server) = handshakePair();
    final c = H3Connection.client(client);
    final s = H3Connection.server(server);
    for (var i = 0; i < 3; i++) {
      pump(client, server);
      pump(server, client);
    }
    while (c.pollEvent() != null) {}
    while (s.pollEvent() != null) {}
    final id = c.sendRequest([_h(':method', 'GET'), _h(':scheme', 'https'), _h(':authority', 'a'), _h(':path', '/')]);
    pump(client, server);
    while (s.pollEvent() != null) {}
    s.sendResponse(id, [_h(':status', '103'), _h('link', '</a.css>')], fin: false);
    s.sendResponse(id, [_h(':status', '200')], body: _b('ok'));
    final events = <H3Event>[];
    for (var i = 0; i < 3; i++) {
      pump(server, client);
      for (var ev = c.pollEvent(); ev != null; ev = c.pollEvent()) {
        events.add(ev);
      }
      pump(client, server);
    }
    final headers = events.whereType<H3HeadersEvent>().toList();
    expect(headers, hasLength(2));
    expect(headers.every((h) => !h.trailers), isTrue);
    expect(events.whereType<H3DataEvent>().map((d) => String.fromCharCodes(d.data)).join(), 'ok');
    expect(server.peerCloseErrorCode, isNull);
  });

  test('an unknown control frame larger than the read cap is skipped', () {
    final (:client, :server) = handshakePair();
    final h3 = H3Connection.server(server);
    pump(server, client);
    // SETTINGS, a 100000-byte reserved frame (type 0x21), then a second
    // SETTINGS: closing with H3_FRAME_UNEXPECTED shows the parser got past
    // the large frame.
    client.streamSend(2, Uint8List.fromList([0x00, ..._settings, 0x21, 0x80, 0x01, 0x86, 0xa0]));
    client.streamSend(2, Uint8List(100000));
    client.streamSend(2, Uint8List.fromList(_settings));
    for (var i = 0; i < 60 && client.peerCloseErrorCode == null; i++) {
      pump(client, server);
      try {
        while (h3.pollEvent() != null) {}
      } on H3Error {
        // Raised along with the close.
      }
      pump(server, client);
    }
    expect(client.peerCloseErrorCode, 0x105);
  });
}

List<H3Header> _baseRequest() =>
    [_h(':method', 'POST'), _h(':scheme', 'https'), _h(':authority', 'a.example'), _h(':path', '/upload')];
