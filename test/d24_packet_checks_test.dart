// Regression tests for dart-quiche defect D24: packet and frame checks
// found by h3spec. Each is a PROTOCOL_VIOLATION (0x0a): reserved header
// bits set, a packet with no frames, an ACK of a packet never sent, and a
// RETIRE_CONNECTION_ID for a CID never issued or for the packet's own
// destination CID (RFC 9000 §17.2, §17.3.1, §12.4, §13.1, §19.16).

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/packet.dart';
import 'package:dart_quiche/src/ranges.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

/// A 1-RTT packet from [from] carrying [payload] (frames), with [bits] OR-ed
/// into the first byte before protection.
Uint8List _seal(Connection from, Uint8List payload, {int bits = 0}) {
  final space = from.spaces.spaces(Epoch.application);
  final pn = (space.largestTxPktNum ?? -1) + 1;
  space.onPacketSent(pn);
  const pnLen = 4;
  final dcid = from.peerCid!;
  final buf = Uint8List(1 + dcid.length + pnLen + payload.length + 16);
  final w = Octets.withSlice(buf);
  Header(
    ty: PacketType.short,
    version: 0,
    dcid: ConnectionId(dcid),
    scid: ConnectionId(Uint8List(0)),
    pktNum: pn,
    pktNumLen: pnLen,
    keyPhase: false,
  ).toBytes(w);
  buf[0] |= bits;
  encodePktNum(pn, pnLen, w);
  final payloadOffset = w.off;
  w.putBytes(payload);
  final n = encryptPkt(Octets.withSlice(buf), pn, pnLen, payload.length, payloadOffset,
      from.spaces.crypto(Epoch.application).cryptoSeal!);
  return Uint8List.sublistView(buf, 0, n);
}

/// Delivers [packet] to the server and returns the transport error code
/// the client then receives (null if the server did not close).
int? _serverCloses(Connection client, Connection server, Uint8List packet) {
  try {
    server.recv(packet);
  } on QuicError {
    // Raised along with the close.
  }
  pump(server, client);
  if (client.peerCloseErrorCode != null) expect(client.peerCloseIsApp, isFalse);
  return client.peerCloseErrorCode;
}

int? _closeAfterFrame(Frame frame) {
  final (:client, :server) = handshakePair();
  pump(server, client);
  client.queueFrameForTest(frame);
  final packet = client.send(Epoch.application)!;
  return _serverCloses(client, server, packet);
}

final _ping = Uint8List.fromList(const [0x01]);

void main() {
  test('a valid hand-built packet is accepted', () {
    final (:client, :server) = handshakePair();
    expect(_serverCloses(client, server, _seal(client, _ping)), isNull);
  });

  for (final bits in [0x08, 0x10]) {
    test('reserved bit 0x${bits.toRadixString(16)} set in a short header', () {
      final (:client, :server) = handshakePair();
      expect(_serverCloses(client, server, _seal(client, _ping, bits: bits)), 0x0a);
    });
  }

  test('a packet with no frames', () {
    final (:client, :server) = handshakePair();
    expect(_serverCloses(client, server, _seal(client, Uint8List(0))), 0x0a);
  });

  test('an ACK of a packet number never sent', () {
    expect(_closeAfterFrame(AckFrame(ackDelay: 0, ranges: RangeSet()..insert(0, 1000))), 0x0a);
  });

  test('RETIRE_CONNECTION_ID for a sequence number never issued', () {
    expect(_closeAfterFrame(const RetireConnectionIdFrame(5)), 0x0a);
  });

  test('RETIRE_CONNECTION_ID for the CID the packet was sent to', () {
    expect(_closeAfterFrame(const RetireConnectionIdFrame(0)), 0x0a);
  });

  test('a client stops using a peer CID it retires', () {
    final (:client, :server) = handshakePair();
    final next = Uint8List(server.localCid.length)..fillRange(0, server.localCid.length, 7);
    server.issueConnectionId(next, Uint8List(16));
    pump(server, client);
    client.retirePeerConnectionId(0);
    expect(client.peerCid, next);
    pump(client, server);
    expect(client.peerCloseErrorCode, isNull);
    expect(server.localConnectionIds.containsKey(0), isFalse);
  });
}
