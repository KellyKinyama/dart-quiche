import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/handshake_keys.dart';
import 'package:test/test.dart';

import '_packet_test_helpers.dart';

({
  Connection conn,
  PktNumSpaceMap peerSpaces,
  Uint8List localCid,
  Uint8List peerCid,
})
_pair({int peerMaxData = 1 << 20}) {
  final clientKp = KeyPair.generate();
  final serverKp = KeyPair.generate();
  final shared = x25519ShareSecret(
    privateKey: clientKp.privateKeyBytes,
    publicKey: serverKp.publicKeyBytes,
  );
  final secrets = HandshakeSecrets.derive(
    sharedSecret: shared,
    transcriptHashAfterServerHello: HandshakeSecrets.transcriptHash(
      Uint8List.fromList(const [0xaa, 0xbb]),
    ),
    transcriptHashAfterServerFinished: HandshakeSecrets.transcriptHash(
      Uint8List.fromList(const [0xaa, 0xbb, 0xcc]),
    ),
  );
  final localCid = Uint8List.fromList(const [
    0x11,
    0x22,
    0x33,
    0x44,
    0x55,
    0x66,
    0x77,
    0x88,
  ]);
  final peerCid = Uint8List.fromList(const [
    0xaa,
    0xbb,
    0xcc,
    0xdd,
    0xee,
    0xff,
    0x00,
    0x11,
  ]);
  final localSpaces = PktNumSpaceMap()
    ..installApplicationKeys(secrets, isServer: false);
  final peerSpaces = PktNumSpaceMap()
    ..installApplicationKeys(secrets, isServer: true);
  final conn =
      Connection(
        localCid: localCid,
        isServer: false,
        peerCid: peerCid,
        spaces: localSpaces,
      )..applyPeerTransportParams(
        TransportParams(
          initialMaxData: peerMaxData,
          initialMaxStreamDataBidiLocal: 1 << 20,
          initialMaxStreamDataBidiRemote: 1 << 20,
          initialMaxStreamDataUni: 1 << 20,
          initialMaxStreamsBidi: 10,
          initialMaxStreamsUni: 10,
          maxDatagramFrameSize: 1200,
        ),
      );
  return (
    conn: conn,
    peerSpaces: peerSpaces,
    localCid: localCid,
    peerCid: peerCid,
  );
}

List<Frame> _frames(
  Uint8List wire,
  PktNumSpaceMap receiverSpaces,
  int dcidLen,
) {
  final decrypted = decryptShortHeaderPacket(
    wire: wire,
    dcidLen: dcidLen,
    open: receiverSpaces.crypto(Epoch.application).cryptoOpen!,
  );
  final bytes = Octets.withSlice(decrypted.payload);
  final frames = <Frame>[];
  while (bytes.cap > 0) {
    frames.add(Frame.fromBytes(bytes, PacketType.short));
  }
  return frames;
}

void main() {
  test('oversized datagrams cannot block the send queue', () {
    final pair = _pair();
    expect(
      () => pair.conn.dgramSend(Uint8List(1180)),
      throwsA(equals(QuicError.invalidFrame)),
    );
    pair.conn.dgramSend(Uint8List(700));
    expect(pair.conn.send(Epoch.application), isNotNull);
  });

  test('queued datagrams share the packet budget and count in flight', () {
    final pair = _pair();
    pair.conn.recovery.congestion.congestionWindow = 2000;
    pair.conn.dgramSend(Uint8List(700));
    pair.conn.dgramSend(Uint8List(700));
    final first = pair.conn.send(Epoch.application)!;
    expect(first.length, lessThanOrEqualTo(pair.conn.recovery.maxDatagramSize));
    expect(pair.conn.recovery.bytesInFlight(), first.length);
    final second = pair.conn.send(Epoch.application)!;
    expect(pair.conn.recovery.bytesInFlight(), first.length + second.length);
    expect(pair.conn.send(Epoch.application), isNull);
  });

  test('send never exceeds cwnd and still sends ACK-only at the limit', () {
    final pair = _pair();
    const cwnd = 2000;
    pair.conn.recovery.congestion.congestionWindow = cwnd;
    pair.conn.streamSend(0, Uint8List(5000));

    final first = pair.conn.send(Epoch.application);
    expect(first, isNotNull);
    expect(pair.conn.recovery.bytesInFlight(), lessThanOrEqualTo(cwnd));
    expect(pair.conn.send(Epoch.application), isNull);
    expect(pair.conn.recovery.bytesInFlight(), lessThanOrEqualTo(cwnd));

    final peerData = buildShortHeaderPacket(
      dcid: pair.localCid,
      pn: 0,
      pnLen: 2,
      seal: pair.peerSpaces.crypto(Epoch.application).cryptoSeal!,
      frame: StreamFrame(
        streamId: 3,
        data: RangeBuf.from(Uint8List(32), 0, false),
      ),
    );
    pair.conn.recv(peerData);
    final flightBeforeAck = pair.conn.recovery.bytesInFlight();
    final ackOnly = pair.conn.send(Epoch.application);
    expect(ackOnly, isNotNull);
    final frames = _frames(ackOnly!, pair.peerSpaces, pair.localCid.length);
    expect(frames.whereType<AckFrame>(), isNotEmpty);
    expect(frames.whereType<StreamFrame>(), isEmpty);
    expect(pair.conn.recovery.bytesInFlight(), flightBeforeAck);
  });

  test('STREAM and DATAGRAM frames share one packet budget', () {
    final pair = _pair();
    pair.conn.dgramSend(Uint8List(700));
    pair.conn.streamSend(0, Uint8List(2000));
    final packet = pair.conn.send(Epoch.application)!;
    expect(
      packet.length,
      lessThanOrEqualTo(pair.conn.recovery.maxDatagramSize),
    );
    final frames = _frames(packet, pair.peerSpaces, pair.localCid.length);
    expect(frames.whereType<DatagramFrame>(), hasLength(1));
    expect(frames.whereType<StreamFrame>(), hasLength(1));
    expect(pair.conn.recovery.bytesInFlight(), packet.length);
  });

  test('after a PTO, two probes may exceed the window and no more (RFC 9002 §6.2.4)', () {
    final pair = _pair();
    final recovery = pair.conn.recovery;
    pair.conn.streamSend(0, Uint8List(1000));
    expect(pair.conn.send(Epoch.application), isNotNull);
    recovery.onLossDetectionTimeout(
      handshakeStatus: const HandshakeStatus.testDefault(),
      now: DateTime.now().add(const Duration(seconds: 10)),
    );
    expect(recovery.lossProbes(Epoch.application), greaterThan(0));
    // The probe carries the lost data back (a STREAM frame, not a PING).
    pair.conn.streamSend(0, Uint8List(200 * 1000));
    var packets = 0;
    while (pair.conn.send(Epoch.application) != null) {
      packets += 1;
      if (packets > 1000) fail('sending was never limited');
    }
    expect(recovery.lossProbes(Epoch.application), 0);
    // Bounded by the window, plus at most the two probes' datagrams.
    expect(recovery.bytesInFlight(),
        lessThanOrEqualTo(recovery.cwnd() + 2 * recovery.maxDatagramSize));
  });

  for (final peerMaxData in [600, 1000]) {
    test('retransmitted offsets reuse MAX_DATA with limit $peerMaxData', () {
      final pair = _pair(peerMaxData: peerMaxData);
      final payload = Uint8List(600);
      pair.conn.streamSend(0, payload);
      expect(pair.conn.send(Epoch.application), isNotNull);

      pair.conn.recovery.onLossDetectionTimeout(
        handshakeStatus: const HandshakeStatus.testDefault(),
        now: DateTime.now().add(const Duration(seconds: 10)),
      );
      final retransmission = pair.conn.send(Epoch.application);
      expect(retransmission, isNotNull);
      final stream = _frames(
        retransmission!,
        pair.peerSpaces,
        pair.localCid.length,
      ).whereType<StreamFrame>().single;
      expect(stream.data.offset, 0);
      expect(stream.data.len, payload.length);
      expect(pair.conn.sentTotalForTest, payload.length);
      pair.conn.streamSend(0, Uint8List(800));
      final next = pair.conn.send(Epoch.application);
      final newStreams = next == null
          ? <StreamFrame>[]
          : _frames(
              next,
              pair.peerSpaces,
              pair.localCid.length,
            ).whereType<StreamFrame>().toList();
      expect(
        newStreams.fold<int>(0, (total, frame) => total + frame.data.len),
        peerMaxData - payload.length,
      );
      expect(pair.conn.sentTotalForTest, peerMaxData);
    });
  }
}
