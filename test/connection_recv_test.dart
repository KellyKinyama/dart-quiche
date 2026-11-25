// Copyright (C) 2018-2024, Cloudflare, Inc.
// SPDX-License-Identifier: BSD-2-Clause
//
// `Connection.recv` end-to-end: drives a real Initial packet carrying a
// ClientHello through the public recv path, then a 1-RTT short-header
// STREAM packet, and asserts the per-epoch CRYPTO stream / receive-side
// ACK state are populated as expected.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:dart_quiche/src/handshake_keys.dart';
import 'package:test/test.dart';

import '_packet_test_helpers.dart';

({Connection conn, PktNumSpaceMap senderSpaces, Uint8List dcid})
_applicationPair({
  int initialMaxData = 1 << 20,
  int initialMaxStreamDataBidiLocal = 1 << 18,
  int initialMaxStreamDataBidiRemote = 1 << 18,
}) {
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
  final dcid = Uint8List.fromList(const [0x90, 0x91, 0x92, 0x93]);
  final senderSpaces = PktNumSpaceMap()
    ..installApplicationKeys(secrets, isServer: false);
  final conn =
      Connection(
          localCid: dcid,
          isServer: true,
          initialMaxData: initialMaxData,
          initialMaxStreamDataBidiLocal: initialMaxStreamDataBidiLocal,
          initialMaxStreamDataBidiRemote: initialMaxStreamDataBidiRemote,
        )
        ..peerCid = Uint8List.fromList(const [0x10, 0x20, 0x30, 0x40])
        ..spaces.installApplicationKeys(secrets, isServer: true);
  return (conn: conn, senderSpaces: senderSpaces, dcid: dcid);
}

void main() {
  test(
    'Connection.recv decrypts Initial(CH) and stages it on cryptoStream',
    () {
      final dcid = Uint8List.fromList(const [
        0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, //
      ]);
      final scid = Uint8List.fromList(const [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, //
      ]);

      // --- Client side: build CH inside an Initial packet ---
      final client = TlsClientHandshake(localCid: scid);
      final chBytes = client.buildClientHello(hostname: 'localhost');

      final clientSpaces = PktNumSpaceMap()
        ..installInitialKeys(
          cid: dcid,
          version: protocolVersionV1,
          isServer: false,
        );

      final wire = buildLongHeaderCryptoPacket(
        ty: PacketType.initial,
        version: protocolVersionV1,
        dcid: dcid,
        scid: scid,
        pn: 0,
        pnLen: 4,
        seal: clientSpaces.crypto(Epoch.initial).cryptoSeal!,
        cryptoPayload: chBytes,
      );

      // --- Server side: feed wire bytes into a Connection ---
      final conn =
          Connection(localCid: dcid, isServer: true, version: protocolVersionV1)
            ..spaces.installInitialKeys(
              cid: dcid,
              version: protocolVersionV1,
              isServer: true,
            );

      final info = conn.recv(wire);
      expect(info.epoch, Epoch.initial);
      expect(info.packetType, PacketType.initial);
      expect(info.pktNum, 0);
      expect(info.bytesRead, wire.length);
      expect(info.sourceCid?.bytes, equals(scid));

      // CRYPTO bytes were staged onto the Initial cryptoStream and are now
      // readable in order.
      final initialCc = conn.spaces.crypto(Epoch.initial);
      expect(initialCc.cryptoStream.recv.ready(), isTrue);
      final out = Uint8List(chBytes.length);
      final (n, fin) = initialCc.cryptoStream.recv.emit(out);
      expect(n, chBytes.length);
      expect(fin, isFalse);
      expect(out, equals(chBytes));

      // The CH bytes feed straight back into the server TLS driver.
      final server = TlsServerHandshake();
      final sh = server.acceptClientHello(out);
      expect(sh.cipherSuite, 0x1301);

      // Receive-side bookkeeping was updated: PN inserted, ACK queued,
      // ack-eliciting flag raised (CRYPTO is ack-eliciting).
      final space = conn.spaces.spaces(Epoch.initial);
      expect(space.largestRxPktNum, 0);
      expect(space.ackElicited, isTrue);
      expect(space.recvPktNum.contains(0), isTrue);

      // A replayed packet is silently rejected (Done).
      expect(() => conn.recv(wire), throwsA(QuicError.done));
    },
  );

  test('Connection.recv decrypts 1-RTT STREAM under Application keys', () {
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

    final serverCid = Uint8List.fromList(const [
      0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, //
    ]);

    // Sender (client) installs application keys.
    final senderSpaces = PktNumSpaceMap()
      ..installApplicationKeys(secrets, isServer: false);

    // Receiver (server) Connection.
    final conn = Connection(localCid: serverCid, isServer: true)
      ..spaces.installApplicationKeys(secrets, isServer: true);

    final payload = Uint8List.fromList('hello via Connection'.codeUnits);
    final wire = buildShortHeaderPacket(
      dcid: serverCid,
      pn: 0,
      pnLen: 2,
      seal: senderSpaces.crypto(Epoch.application).cryptoSeal!,
      frame: StreamFrame(streamId: 0, data: RangeBuf.from(payload, 0, true)),
    );

    final info = conn.recv(wire);
    expect(info.epoch, Epoch.application);
    expect(info.packetType, PacketType.short);
    expect(info.pktNum, 0);
    expect(info.sourceCid, isNull);

    final space = conn.spaces.spaces(Epoch.application);
    expect(space.largestRxPktNum, 0);
    expect(space.ackElicited, isTrue);
  });

  test('Connection.recv rejects a peer stream beyond advertised credit', () {
    final pair = _applicationPair();
    final wire = buildShortHeaderPacket(
      dcid: pair.dcid,
      pn: 0,
      pnLen: 2,
      seal: pair.senderSpaces.crypto(Epoch.application).cryptoSeal!,
      frame: StreamFrame(
        streamId:
            512, // Client bidi stream sequence 128: one over the 128 limit.
        data: RangeBuf.from(Uint8List.fromList([0x61]), 0, false),
      ),
    );

    expect(() => pair.conn.recv(wire), throwsA(equals(QuicError.streamLimit)));
  });

  test('Connection.streamSend rejects local streams beyond peer credit', () {
    final pair = _applicationPair()..conn.setPeerInitialStreamLimits(bidi: 128);
    pair.conn.streamSend(509, Uint8List.fromList([0x61]));

    expect(
      () => pair.conn.streamSend(513, Uint8List.fromList([0x62])),
      throwsA(equals(QuicError.streamLimit)),
    );
  });

  test('late STREAM on a collected peer stream does not recreate it', () {
    final pair = _applicationPair();
    Uint8List packet(int pn, Uint8List data, int offset, bool fin) =>
        buildShortHeaderPacket(
          dcid: pair.dcid,
          pn: pn,
          pnLen: 2,
          seal: pair.senderSpaces.crypto(Epoch.application).cryptoSeal!,
          frame: StreamFrame(
            streamId: 2, // Peer-initiated unidirectional stream.
            data: RangeBuf.from(data, offset, fin),
          ),
        );

    pair.conn.recv(
      packet(0, Uint8List.fromList([0x64, 0x6f, 0x6e, 0x65]), 0, true),
    );
    expect(pair.conn.streamIds, contains(2));
    expect(pair.conn.streamRecv(2, Uint8List(8)), (4, true));
    pair.conn.send(Epoch.application); // Collect the completed stream.
    expect(pair.conn.streamIds, isNot(contains(2)));

    pair.conn.recv(
      packet(1, Uint8List.fromList([0x6c, 0x61, 0x74, 0x65]), 4, false),
    );
    expect(pair.conn.streamIds, isNot(contains(2)));
    expect(pair.conn.streamRecv(2, Uint8List(16)), (0, false));
  });

  test('connection receive credit sums stream high-water growth', () {
    final pair = _applicationPair(initialMaxData: 1000);
    Uint8List streamPacket(
      int packetNumber,
      int streamId,
      int offset,
      int size,
    ) => buildShortHeaderPacket(
      dcid: pair.dcid,
      pn: packetNumber,
      pnLen: 2,
      seal: pair.senderSpaces.crypto(Epoch.application).cryptoSeal!,
      frame: StreamFrame(
        streamId: streamId,
        data: RangeBuf.from(Uint8List(size), offset, false),
      ),
    );

    pair.conn.recv(streamPacket(0, 0, 0, 600));
    pair.conn.recv(streamPacket(1, 4, 0, 400));
    expect(
      () => pair.conn.recv(streamPacket(2, 4, 400, 1)),
      throwsA(equals(QuicError.flowControl)),
    );
  });

  test('RESET_STREAM final size consumes connection receive credit', () {
    final pair = _applicationPair(initialMaxData: 1000);
    final sender = pair.senderSpaces.crypto(Epoch.application).cryptoSeal!;
    pair.conn.recv(
      buildShortHeaderPacket(
        dcid: pair.dcid,
        pn: 0,
        pnLen: 2,
        seal: sender,
        frame: StreamFrame(
          streamId: 0,
          data: RangeBuf.from(Uint8List(600), 0, false),
        ),
      ),
    );
    pair.conn.recv(
      buildShortHeaderPacket(
        dcid: pair.dcid,
        pn: 1,
        pnLen: 2,
        seal: sender,
        frame: const ResetStreamFrame(
          streamId: 0,
          errorCode: 0,
          finalSize: 700,
        ),
      ),
    );
    expect(
      () => pair.conn.recv(
        buildShortHeaderPacket(
          dcid: pair.dcid,
          pn: 2,
          pnLen: 2,
          seal: sender,
          frame: StreamFrame(
            streamId: 4,
            data: RangeBuf.from(Uint8List(301), 0, false),
          ),
        ),
      ),
      throwsA(equals(QuicError.flowControl)),
    );
  });

  test('reading across streams triggers a cumulative MAX_DATA update', () {
    final pair = _applicationPair(initialMaxData: 1000);
    for (final (packetNumber, streamId, size) in const [
      (0, 0, 600),
      (1, 4, 400),
    ]) {
      pair.conn.recv(
        buildShortHeaderPacket(
          dcid: pair.dcid,
          pn: packetNumber,
          pnLen: 2,
          seal: pair.senderSpaces.crypto(Epoch.application).cryptoSeal!,
          frame: StreamFrame(
            streamId: streamId,
            data: RangeBuf.from(Uint8List(size), 0, false),
          ),
        ),
      );
    }
    expect(pair.conn.streamRecv(0, Uint8List(600)).$1, 600);
    expect(pair.conn.streamRecv(4, Uint8List(400)).$1, 400);

    final outbound = pair.conn.send(Epoch.application)!;
    final decrypted = decryptShortHeaderPacket(
      wire: outbound,
      dcidLen: pair.dcid.length,
      open: pair.senderSpaces.crypto(Epoch.application).cryptoOpen!,
    );
    final frames = Octets.withSlice(decrypted.payload);
    final maxDataFrames = <MaxDataFrame>[];
    while (frames.cap > 0) {
      final frame = Frame.fromBytes(frames, PacketType.short);
      if (frame is MaxDataFrame) maxDataFrames.add(frame);
    }
    expect(maxDataFrames, contains(const MaxDataFrame(2000)));
  });

  test('reading a stream triggers MAX_STREAM_DATA and accepts more bytes', () {
    final pair = _applicationPair(initialMaxStreamDataBidiRemote: 64);
    final sender = pair.senderSpaces.crypto(Epoch.application).cryptoSeal!;
    pair.conn.recv(
      buildShortHeaderPacket(
        dcid: pair.dcid,
        pn: 0,
        pnLen: 2,
        seal: sender,
        frame: StreamFrame(
          streamId: 0,
          data: RangeBuf.from(Uint8List(64), 0, false),
        ),
      ),
    );
    expect(pair.conn.streamRecv(0, Uint8List(64)).$1, 64);

    final outbound = pair.conn.send(Epoch.application)!;
    final decrypted = decryptShortHeaderPacket(
      wire: outbound,
      dcidLen: pair.dcid.length,
      open: pair.senderSpaces.crypto(Epoch.application).cryptoOpen!,
    );
    final frames = Octets.withSlice(decrypted.payload);
    MaxStreamDataFrame? maxStreamData;
    while (frames.cap > 0) {
      final frame = Frame.fromBytes(frames, PacketType.short);
      if (frame is MaxStreamDataFrame) maxStreamData = frame;
    }
    expect(maxStreamData, const MaxStreamDataFrame(streamId: 0, max: 128));

    pair.conn.recv(
      buildShortHeaderPacket(
        dcid: pair.dcid,
        pn: 1,
        pnLen: 2,
        seal: sender,
        frame: StreamFrame(
          streamId: 0,
          data: RangeBuf.from(Uint8List(64), 64, false),
        ),
      ),
    );
    expect(pair.conn.streamRecv(0, Uint8List(64)).$1, 64);
  });
}
