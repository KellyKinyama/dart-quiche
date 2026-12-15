// Copyright (C) 2018-2026, Cloudflare, Inc.
// SPDX-License-Identifier: BSD-2-Clause
//
// End-to-end QPACK dynamic-table exchange across an H3Connection
// pair: both peers advertise SETTINGS_QPACK_MAX_TABLE_CAPACITY, the
// encoder issues Insert-with-Literal-Name instructions on its
// encoder unidi stream, the decoder reconstructs the dynamic table,
// and a header block referencing the new entries decodes correctly.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/cert_utils.dart';
import 'package:dart_quiche/src/handshake_keys.dart';
import 'package:dart_quiche/src/tls_driver.dart';
import 'package:test/test.dart';

import '_packet_test_helpers.dart';

Uint8List _b(String s) => Uint8List.fromList(s.codeUnits);

({Connection client, Connection server}) _handshake() {
  final dcid = Uint8List.fromList(const [
    0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, //
  ]);
  final clientScid = Uint8List.fromList(const [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, //
  ]);
  final serverScid = Uint8List.fromList(const [
    0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, //
  ]);
  final cert = generateSelfSignedP256Cert();
  final client =
      Connection(localCid: clientScid, isServer: false, peerCid: dcid)
        ..spaces.installInitialKeys(
          cid: dcid,
          version: protocolVersionV1,
          isServer: false,
        );
  final server = Connection(localCid: serverScid, isServer: true)
    ..spaces.installInitialKeys(
      cid: dcid,
      version: protocolVersionV1,
      isServer: true,
    );
  final cd = TlsClientDriver(conn: client, hostname: 'localhost');
  final sd = TlsServerDriver(
    conn: server,
    serverCert: cert,
    originalDcid: dcid,
  );
  cd.start();
  final rxCh = server.recv(client.send(Epoch.initial)!);
  server.peerCid = rxCh.sourceCid!.bytes;
  sd.poll();
  client.recv(server.send(Epoch.initial)!);
  cd.poll();
  client.recv(server.send(Epoch.handshake)!);
  cd.poll();
  server.recv(client.send(Epoch.handshake)!);
  sd.poll();
  final serverHsAck = server.send(Epoch.handshake);
  if (serverHsAck != null) client.recv(serverHsAck);
  final clientHsAck = client.send(Epoch.handshake);
  if (clientHsAck != null) server.recv(clientHsAck);
  return (client: client, server: server);
}

List<H3Event> _drain(H3Connection h3) {
  final out = <H3Event>[];
  while (true) {
    final ev = h3.pollEvent();
    if (ev == null) break;
    out.add(ev);
  }
  return out;
}

void main() {
  for (final isServer in [false, true]) {
    test('HTTP/3 critical streams precede response data server=$isServer', () {
      final transport = _handshake();
      final sender = isServer ? transport.server : transport.client;
      final receiver = isServer ? transport.client : transport.server;
      sender.streamSend(0, Uint8List(4000));
      if (isServer) {
        H3Connection.server(sender);
      } else {
        H3Connection.client(sender);
      }
      final packet = sender.send(Epoch.application)!;
      final decrypted = decryptShortHeaderPacket(
        wire: packet,
        dcidLen: receiver.localCid.length,
        open: receiver.spaces.crypto(Epoch.application).cryptoOpen!,
      );
      final cursor = Octets.withSlice(decrypted.payload);
      final ids = <int>[];
      while (cursor.cap > 0) {
        final frame = Frame.fromBytes(cursor, PacketType.short);
        if (frame is StreamFrame) ids.add(frame.streamId);
      }
      final base = isServer ? 3 : 2;
      expect(ids.take(3), [base, base + 4, base + 8]);
      expect(ids.last, 0);
    });
  }

  for (final (streamId, payload, expected, wireCode) in [
    (6, [0], H3Error.qpackEncoderStreamError, 0x201),
    (10, [0], H3Error.qpackDecoderStreamError, 0x202),
    (0, [1, 3, 0, 0, 0xff], H3Error.qpackDecompressionFailed, 0x200),
    (0, [1, 6, 0, 0, 0x21, 0x78, 0x81, 0xff],
      H3Error.qpackDecompressionFailed, 0x200),
  ]) {
    test('QPACK failure on $streamId maps to application close $wireCode ${payload.length}', () {
      final transport = _handshake();
      final client = H3Connection.client(transport.client);
      final server = H3Connection.server(transport.server);
      H3Connection.pump(transport.client, transport.server);
      H3Connection.pump(transport.server, transport.client);
      _drain(client);
      _drain(server);
      transport.client.streamSend(streamId, Uint8List.fromList(payload));
      H3Connection.pump(transport.client, transport.server);
      expect(() => server.pollEvent(), throwsA(expected));
      expect(server.pollEvent(), isNull);
      final close = transport.server.send(Epoch.application);
      expect(close, isNotNull);
      final decrypted = decryptShortHeaderPacket(
        wire: close!,
        dcidLen: transport.client.localCid.length,
        open: transport.client.spaces.crypto(Epoch.application).cryptoOpen!,
      );
      final frame = Frame.fromBytes(Octets.withSlice(decrypted.payload), PacketType.short);
      expect(frame, isA<ApplicationCloseFrame>());
      expect((frame as ApplicationCloseFrame).errorCode, wireCode);
      expect(transport.server.send(Epoch.application), isNull);
    });
  }

  for (final partialFin in [false, true]) {
    // A partial HEADERS frame, then a reset. (With FIN after the partial
    // frame the stream would end inside a frame: H3_FRAME_ERROR, RFC 9114
    // §7.1, tested in d21_h3_rules_test.dart.)
    test('reset queues cancellation once with partial HEADERS=$partialFin', () {
      final transport = _handshake();
      final client = H3Connection.client(transport.client);
      final server = H3Connection.server(transport.server);
      H3Connection.pump(transport.client, transport.server);
      H3Connection.pump(transport.server, transport.client);
      _drain(client);
      _drain(server);
      if (partialFin) {
        transport.client.streamSend(0, Uint8List.fromList([1, 10, 0]));
        H3Connection.pump(transport.client, transport.server);
        _drain(server);
      } else {
        transport.client.streamSend(0, Uint8List(0));
      }
      transport.client.streamReset(0, 0x10c);
      H3Connection.pump(transport.client, transport.server);
      expect(transport.server.streamRecvError(0), 0x10c);
      _drain(server);
      H3Connection.pump(transport.server, transport.client);
      final feedback = Uint8List(64);
      final (length, _) = transport.client.streamRecv(11, feedback);
      final cursor = Octets.withSlice(Uint8List.sublistView(feedback, 0, length));
      expect(cursor.peekU8() & 0xc0, 0x40);
      expect(decodeInt(cursor, 6), 0);
      expect(cursor.cap, 0);
      _drain(server);
      H3Connection.pump(transport.server, transport.client);
      expect(transport.client.streamReadable(11), isFalse);
    });
  }

  test('abandoning a local request emits QPACK cancellation once', () {
    final transport = _handshake();
    final client = H3Connection.client(transport.client);
    final server = H3Connection.server(transport.server);
    H3Connection.pump(transport.client, transport.server);
    H3Connection.pump(transport.server, transport.client);
    _drain(client);
    _drain(server);
    final request = client.sendRequest([
      H3Header(_b(':method'), _b('GET')),
      H3Header(_b(':scheme'), _b('https')),
      H3Header(_b(':authority'), _b('example.com')),
      H3Header(_b(':path'), _b('/')),
    ], fin: false);
    H3Connection.pump(transport.client, transport.server);
    _drain(server);
    client.cancelRequest(request);
    client.cancelRequest(request);
    H3Connection.pump(transport.client, transport.server);
    final feedback = Uint8List(64);
    final (length, _) = transport.server.streamRecv(10, feedback);
    final cursor = Octets.withSlice(Uint8List.sublistView(feedback, 0, length));
    expect(cursor.peekU8() & 0xc0, 0x40);
    expect(decodeInt(cursor, 6), request);
    expect(cursor.cap, 0);
  });

  for (final limit in const <int?>[null, 0, 1]) {
    test('HTTP/3 applies peer blocked-stream setting $limit', () {
      final transport = _handshake();
      final server = H3Connection.server(transport.server);
      final control = Uint8List(128);
      final controlCursor = Octets.withSlice(control)..putVarint(0);
      H3SettingsFrame(qpackMaxTableCapacity: 4096, qpackBlockedStreams: limit)
          .toBytes(controlCursor);
      transport.client.streamSend(2,
          Uint8List.sublistView(control, 0, controlCursor.off));
      final request = Uint8List(256);
      final requestLength = QpackEncoder().encode([
        H3Header(_b(':method'), _b('GET')),
        H3Header(_b(':scheme'), _b('https')),
        H3Header(_b(':authority'), _b('example.com')),
        H3Header(_b(':path'), _b('/')),
      ], request);
      final frame = Uint8List(300);
      final frameLength = H3HeadersFrame(
          Uint8List.sublistView(request, 0, requestLength))
          .toBytes(Octets.withSlice(frame));
      transport.client.streamSend(0,
          Uint8List.sublistView(frame, 0, frameLength), fin: true);
      H3Connection.pump(transport.client, transport.server);
      expect(_drain(server).whereType<H3HeadersEvent>(), hasLength(1));
      expect(server.qpackInsertLiteral(_b('x-budget'), _b('value')), 0);
      server.sendResponse(0, [
        H3Header(_b(':status'), _b('200')),
        H3Header(_b('x-budget'), _b('value')),
      ], fin: true);
      H3Connection.pump(transport.server, transport.client);
      final response = Uint8List(1024);
      final (length, _) = transport.client.streamRecv(0, response);
      final cursor = Octets.withSlice(Uint8List.sublistView(response, 0, length));
      expect(cursor.getVarint(), headersFrameTypeId);
      final headerBlock = cursor.getBytes(cursor.getVarint());
      expect(headerBlock.getU8(), limit == 1 ? 2 : 0);
    });
  }

  test('dynamic insertion survives polling between transport fragments', () {
    final transport = _handshake();
    final client = H3Connection.client(transport.client);
    final server = H3Connection.server(transport.server);
    H3Connection.pump(transport.client, transport.server);
    H3Connection.pump(transport.server, transport.client);
    _drain(client);
    _drain(server);
    final request = client.sendRequest([
      H3Header(_b(':method'), _b('GET')),
      H3Header(_b(':scheme'), _b('https')),
      H3Header(_b(':authority'), _b('example.com')),
      H3Header(_b(':path'), _b('/')),
    ], fin: true);
    H3Connection.pump(transport.client, transport.server);
    _drain(server);
    final value = Uint8List(2500)..fillRange(0, 2500, 0x78);
    expect(server.qpackInsertLiteral(_b('x-fragmented'), value), isNotNull);
    var packets = 0;
    while (true) {
      final packet = transport.server.send(Epoch.application);
      if (packet == null) break;
      packets++;
      transport.client.recv(packet);
      _drain(client);
      final ack = transport.client.send(Epoch.application);
      if (ack != null) transport.server.recv(ack);
    }
    expect(packets, greaterThan(1));
    server.sendResponse(request, [
      H3Header(_b(':status'), _b('200')),
      H3Header(_b('x-fragmented'), value),
    ], fin: true);
    H3Connection.pump(transport.server, transport.client);
    final received = _drain(client).whereType<H3HeadersEvent>().single;
    expect(received.headers.last.name, orderedEquals(_b('x-fragmented')));
    expect(received.headers.last.value, orderedEquals(value));
  });

  test('SETTINGS_QPACK_MAX_TABLE_CAPACITY exchange enables the local '
      'encoder dynamic table', () {
    final h = _handshake();
    final h3c = H3Connection.client(h.client);
    final h3s = H3Connection.server(h.server);

    // Pump SETTINGS in both directions.
    H3Connection.pump(h.client, h.server);
    H3Connection.pump(h.server, h.client);

    final cSettings = _drain(h3c).whereType<H3SettingsEvent>().toList();
    final sSettings = _drain(h3s).whereType<H3SettingsEvent>().toList();
    expect(cSettings, hasLength(1));
    expect(sSettings, hasLength(1));
    expect(cSettings.first.settings.qpackMaxTableCapacity, 4096);
    expect(sSettings.first.settings.qpackMaxTableCapacity, 4096);

    // After observing peer SETTINGS, each encoder must have a
    // non-zero local dynamic table capacity.
    expect(h3c.encoderCapacity, 4096);
    expect(h3s.encoderCapacity, 4096);
  });

  test('Server-issued dynamic insertions round-trip to client decoder', () {
    final h = _handshake();
    final h3c = H3Connection.client(h.client);
    final h3s = H3Connection.server(h.server);

    H3Connection.pump(h.client, h.server);
    H3Connection.pump(h.server, h.client);
    _drain(h3c);
    _drain(h3s);

    // Client opens a request stream so the server has something to
    // respond on.
    final reqId = h3c.sendRequest([
      H3Header(_b(':method'), _b('GET')),
      H3Header(_b(':scheme'), _b('https')),
      H3Header(_b(':authority'), _b('example.com')),
      H3Header(_b(':path'), _b('/')),
    ], fin: true);
    H3Connection.pump(h.client, h.server);
    _drain(h3s);

    // Server pre-inserts a literal entry, then sends a response
    // referencing it twice. The header should appear in the client's
    // decoded response.
    final absIdx = h3s.qpackInsertLiteral(_b('x-route'), _b('a/b/c'));
    expect(absIdx, isNotNull);
    h3s.sendResponse(reqId, [
      H3Header(_b(':status'), _b('200')),
      H3Header(_b('x-route'), _b('a/b/c')),
      H3Header(_b('x-route'), _b('a/b/c')),
    ], fin: true);
    H3Connection.pump(h.server, h.client);

    final headers = _drain(h3c).whereType<H3HeadersEvent>().toList();
    expect(headers, hasLength(1));
    final received = headers.first.headers;
    expect(received, hasLength(3));
    expect(received[0].name, orderedEquals(_b(':status')));
    expect(received[0].value, orderedEquals(_b('200')));
    expect(received[1].name, orderedEquals(_b('x-route')));
    expect(received[1].value, orderedEquals(_b('a/b/c')));
    expect(received[2].name, orderedEquals(_b('x-route')));
    expect(received[2].value, orderedEquals(_b('a/b/c')));
    H3Connection.pump(h.client, h.server);
    _drain(h3s);
    final nextRequest = h3c.sendRequest([
      H3Header(_b(':method'), _b('GET')),
      H3Header(_b(':scheme'), _b('https')),
      H3Header(_b(':authority'), _b('example.com')),
      H3Header(_b(':path'), _b('/again')),
    ], fin: true);
    expect(nextRequest, isNot(reqId));
    H3Connection.pump(h.client, h.server);
    _drain(h3s);
    h3s.sendResponse(nextRequest, [
      H3Header(_b(':status'), _b('200')),
      H3Header(_b('x-route'), _b('a/b/c')),
    ], fin: true);
    H3Connection.pump(h.server, h.client);
    expect(_drain(h3c).whereType<H3HeadersEvent>().single.streamId, nextRequest);
    H3Connection.pump(h.client, h.server);
    _drain(h3s);
  });
}
