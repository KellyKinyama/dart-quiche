// Regression test for dart-quiche defect D18: the connection-ID transport
// parameters were never compared with the IDs on the wire (RFC 9000 §7.3),
// so connection IDs changed during the handshake went unnoticed.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

void main() {
  test('a normal handshake passes the checks on both sides', () {
    final (:client, :server) = handshakePair();
    pump(client, server);
    pump(server, client);
    for (final c in [client, server]) {
      expect(c.isDraining, isFalse);
      expect(c.peerCloseErrorCode, isNull);
    }
  });

  group('mismatched connection IDs close with TRANSPORT_PARAMETER_ERROR', () {
    final wrong = ConnectionId(Uint8List.fromList(List.filled(8, 0x99)));
    // Parameters as the client would receive them from the server.
    TransportParams fromServer(Connection client, Connection server,
            {ConnectionId? iscid, ConnectionId? odcid, ConnectionId? retry}) =>
        TransportParams(
          initialSourceConnectionId: iscid ?? ConnectionId(server.localCid),
          originalDestinationConnectionId: odcid ?? ConnectionId(client.originalDestinationConnectionId!),
          retrySourceConnectionId: retry,
        );

    void expectClosed(Connection by, Connection peer) {
      final p = by.send(Epoch.application);
      expect(p, isNotNull, reason: 'a CONNECTION_CLOSE must be sent');
      peer.recv(p!);
      expect(peer.peerCloseErrorCode, 0x08);
      expect(peer.peerCloseIsApp, isFalse);
    }

    test('client: correct server parameters are accepted', () {
      final (:client, :server) = handshakePair();
      client.applyPeerTransportParams(fromServer(client, server));
      final p = client.send(Epoch.application);
      if (p != null) server.recv(p);
      expect(server.peerCloseErrorCode, isNull);
    });

    test('client: initial_source_connection_id differs from the server Initial SCID', () {
      final (:client, :server) = handshakePair();
      client.applyPeerTransportParams(fromServer(client, server, iscid: wrong));
      expectClosed(client, server);
    });

    test('client: original_destination_connection_id differs from the first DCID', () {
      final (:client, :server) = handshakePair();
      client.applyPeerTransportParams(fromServer(client, server, odcid: wrong));
      expectClosed(client, server);
    });

    test('client: retry_source_connection_id without a Retry', () {
      final (:client, :server) = handshakePair();
      client.applyPeerTransportParams(fromServer(client, server, retry: wrong));
      expectClosed(client, server);
    });

    test('server: the client initial_source_connection_id is missing or wrong', () {
      for (final iscid in [null, wrong]) {
        final (:client, :server) = handshakePair();
        server.applyPeerTransportParams(TransportParams(initialSourceConnectionId: iscid));
        expectClosed(server, client);
      }
    });
  });
}
