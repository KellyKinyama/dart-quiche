// Regression tests for dart-quiche defect D28: GOAWAY did not stop
// request processing (RFC 9114 §5.2). Requests at or above the ID must
// not reach the application and are reset with H3_REQUEST_REJECTED once
// the client has the GOAWAY, so it can retry them safely.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

Uint8List _b(String s) => Uint8List.fromList(s.codeUnits);
H3Header _h(String n, String v) => H3Header(_b(n), _b(v));
final _get = [_h(':method', 'GET'), _h(':scheme', 'https'), _h(':authority', 'a'), _h(':path', '/')];

({Connection client, Connection server, H3Connection c, H3Connection s}) _pair() {
  final (:client, :server) = handshakePair();
  final c = H3Connection.client(client);
  final s = H3Connection.server(server);
  for (var i = 0; i < 3; i++) {
    pump(client, server);
    pump(server, client);
  }
  while (c.pollEvent() != null) {}
  while (s.pollEvent() != null) {}
  return (client: client, server: server, c: c, s: s);
}

List<int> _requestsSeen(H3Connection s) => [
      for (var ev = s.pollEvent(); ev != null; ev = s.pollEvent())
        if (ev is H3HeadersEvent) ev.streamId,
    ];

void main() {
  test('requests at or above the GOAWAY ID are rejected, not delivered', () {
    final p = _pair();
    final first = p.c.sendRequest(_get); // 0
    pump(p.client, p.server);
    expect(_requestsSeen(p.s), [first]);
    p.s.sendGoAway(4);
    pump(p.server, p.client); // the client has the GOAWAY
    pump(p.client, p.server); // and acknowledges it
    final second = p.c.sendRequest(_get); // 4
    final third = p.c.sendRequest(_get); // 8
    final rejected = <int, int?>{};
    for (var i = 0; i < 3; i++) {
      pump(p.client, p.server);
      expect(_requestsSeen(p.s), isEmpty);
      pump(p.server, p.client);
      for (final id in [second, third]) {
        rejected[id] ??= p.client.streamRecvError(id);
      }
    }
    expect(rejected, {second: 0x10b, third: 0x10b});
  });

  test('a request below the ID is still served; drained follows its response', () {
    final p = _pair();
    final id = p.c.sendRequest(_get);
    pump(p.client, p.server);
    expect(_requestsSeen(p.s), [id]);
    expect(p.s.drained, isFalse, reason: 'no GOAWAY yet');
    p.s.sendGoAway(4);
    expect(p.s.drained, isFalse, reason: 'request 0 has no response yet');
    p.s.sendResponse(id, [_h(':status', '200')], body: _b('ok'));
    for (var i = 0; i < 4; i++) {
      pump(p.server, p.client);
      while (p.c.pollEvent() != null) {}
      pump(p.client, p.server);
      p.s.pollEvent();
    }
    expect(p.s.drained, isTrue);
  });

  test('requests are held, not rejected, until the GOAWAY is acknowledged', () {
    final p = _pair();
    p.s.sendGoAway(0);
    final id = p.c.sendRequest(_get);
    pump(p.client, p.server); // the request arrives before the GOAWAY leaves
    expect(_requestsSeen(p.s), isEmpty);
    expect(p.server.streamRecvError(id), isNull);
    pump(p.server, p.client);
    expect(p.client.streamRecvError(id), isNull, reason: 'not rejected yet');
    int? code;
    for (var i = 0; i < 3 && code == null; i++) {
      pump(p.client, p.server);
      expect(_requestsSeen(p.s), isEmpty);
      pump(p.server, p.client);
      code = p.client.streamRecvError(id);
    }
    expect(code, 0x10b);
  });

  test('the GOAWAY ID is validated', () {
    final p = _pair();
    expect(() => p.s.sendGoAway(2), throwsArgumentError, reason: 'not a client bidi stream');
    p.s.sendGoAway(8);
    expect(() => p.s.sendGoAway(12), throwsArgumentError, reason: 'may not increase');
    p.s.sendGoAway(4);
    expect(p.s.goAwaySent, 4);
  });
}
