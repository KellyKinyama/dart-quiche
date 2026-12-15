// The D9 follow-up gives MAX_STREAMS credit back only as peer streams
// close. A long-lived HTTP/3 connection must therefore have its finished
// request streams collected, or it would stop after 128 requests.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

Uint8List _b(String s) => Uint8List.fromList(s.codeUnits);

void main() {
  test('300 sequential HTTP/3 requests on one connection all complete', () {
    final (:client, :server) = handshakePair();
    final h3c = H3Connection.client(client);
    final h3s = H3Connection.server(server);
    void exchange() {
      for (var i = 0; i < 4; i++) {
        H3Connection.pump(client, server);
        H3Connection.pump(server, client);
      }
    }

    exchange();
    var completed = 0;
    for (var i = 0; i < 300; i++) {
      final id = h3c.sendRequest([
        H3Header(_b(':method'), _b('GET')),
        H3Header(_b(':scheme'), _b('https')),
        H3Header(_b(':authority'), _b('example.com')),
        H3Header(_b(':path'), _b('/r$i')),
      ]);
      exchange();
      for (var ev = h3s.pollEvent(); ev != null; ev = h3s.pollEvent()) {
        if (ev is H3HeadersEvent) {
          h3s.sendResponse(ev.streamId, [H3Header(_b(':status'), _b('200'))], body: _b('ok'));
        }
      }
      exchange();
      for (var ev = h3c.pollEvent(); ev != null; ev = h3c.pollEvent()) {
        if (ev.streamId == id && ((ev is H3DataEvent && ev.fin) || ev is H3FinishedEvent)) completed += 1;
      }
    }
    expect(completed, 300);
    expect(client.isDraining, isFalse);
    expect(server.isDraining, isFalse);
  });
}
