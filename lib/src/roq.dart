// RTP over QUIC (RoQ), draft-ietf-avtcore-rtp-over-quic-14: the wire
// format. One QUIC connection carries RTP and RTCP packets, each flow
// (an RTP session, or its RTCP) named by a flow identifier:
//
//   DATAGRAM (RFC 9221):   Flow Identifier (i), RTP Packet (..)
//   unidirectional stream: Flow Identifier (i), { Length (i), Packet }*
//
// (i) is a QUIC variable-length integer (RFC 9000 §16).

import 'dart:typed_data';

/// The ALPN of draft-ietf-avtcore-rtp-over-quic-14. Implementations of
/// a draft MUST NOT use plain `roq` (draft-14 §4.1).
const roqAlpn = 'roq-14';

/// Application error codes (draft-14 §7), for CONNECTION_CLOSE,
/// RESET_STREAM and STOP_SENDING.
abstract final class RoqError {
  static const noError = 0x00;
  static const generalError = 0x01;
  static const internalError = 0x02;
  static const packetError = 0x03;
  static const streamCreationError = 0x04;
  static const frameCancelled = 0x05;
  static const unknownFlowId = 0x06;
  static const expectationUnmet = 0x07;
}

/// Bytes a QUIC varint for [v] takes (RFC 9000 §16).
int roqVarintLength(int v) {
  if (v < 0) throw ArgumentError.value(v, 'v', 'negative');
  if (v < 0x40) return 1;
  if (v < 0x4000) return 2;
  if (v < 0x40000000) return 4;
  if (v < 0x4000000000000000) return 8;
  throw ArgumentError.value(v, 'v', 'too large for a QUIC varint');
}

/// Writes [v] as a QUIC varint into [out] at [at]; returns the end.
int roqWriteVarint(Uint8List out, int at, int v) {
  final n = roqVarintLength(v);
  final prefix = switch (n) {
    1 => 0x00,
    2 => 0x40,
    4 => 0x80,
    _ => 0xc0,
  };
  for (var i = n - 1; i >= 0; i--) {
    out[at + i] = v & 0xff;
    v >>= 8;
  }
  out[at] |= prefix;
  return at + n;
}

/// Reads a QUIC varint from [b] at [at]: its value and length, or `null`
/// when [b] ends first.
(int value, int length)? roqReadVarint(Uint8List b, int at) {
  if (at >= b.length) return null;
  final n = 1 << (b[at] >> 6);
  if (at + n > b.length) return null;
  var v = b[at] & 0x3f;
  for (var i = 1; i < n; i++) {
    v = (v << 8) | b[at + i];
  }
  return (v, n);
}

/// A RoQ DATAGRAM payload: [flowId] then [packet] (draft-14 §5.3).
Uint8List encodeRoqDatagram(int flowId, Uint8List packet) {
  final out = Uint8List(roqVarintLength(flowId) + packet.length);
  final at = roqWriteVarint(out, 0, flowId);
  out.setRange(at, out.length, packet);
  return out;
}

/// The flow and packet of a RoQ DATAGRAM payload; `null` when it is
/// malformed (no flow identifier, or no packet).
(int flowId, Uint8List packet)? decodeRoqDatagram(Uint8List payload) {
  final id = roqReadVarint(payload, 0);
  if (id == null || id.$2 >= payload.length) return null;
  return (id.$1, Uint8List.sublistView(payload, id.$2));
}

/// The start of a RoQ stream: its flow identifier (draft-14 §5.2.1).
Uint8List encodeRoqStreamHeader(int flowId) {
  final out = Uint8List(roqVarintLength(flowId));
  roqWriteVarint(out, 0, flowId);
  return out;
}

/// One packet on a RoQ stream: its length, then the packet.
Uint8List encodeRoqStreamPacket(Uint8List packet) {
  final out = Uint8List(roqVarintLength(packet.length) + packet.length);
  final at = roqWriteVarint(out, 0, packet.length);
  out.setRange(at, out.length, packet);
  return out;
}

/// Reads a RoQ stream as it arrives: the flow identifier, then
/// length-prefixed packets (draft-14 §5.2.1).
final class RoqStreamReader {
  RoqStreamReader({this.maxPacketBytes = 65535});

  /// Longer packets are a [RoqError.packetError].
  final int maxPacketBytes;

  /// The stream's flow, once read.
  int? flowId;

  final BytesBuilder _buf = BytesBuilder(copy: false);
  Uint8List _pending = Uint8List(0);

  /// The packets completed by [chunk]. Throws [FormatException] on a
  /// packet longer than [maxPacketBytes].
  List<Uint8List> add(Uint8List chunk) {
    if (chunk.isEmpty) return const [];
    _buf
      ..add(_pending)
      ..add(chunk);
    final b = _buf.takeBytes();
    var at = 0;
    final out = <Uint8List>[];
    if (flowId == null) {
      final id = roqReadVarint(b, 0);
      if (id == null) {
        _pending = b;
        return out;
      }
      flowId = id.$1;
      at = id.$2;
    }
    while (true) {
      final len = roqReadVarint(b, at);
      if (len == null) break;
      if (len.$1 > maxPacketBytes) {
        throw FormatException('RoQ packet of ${len.$1} bytes');
      }
      final start = at + len.$2;
      if (start + len.$1 > b.length) break;
      out.add(
        Uint8List.fromList(Uint8List.sublistView(b, start, start + len.$1)),
      );
      at = start + len.$1;
    }
    _pending = Uint8List.sublistView(b, at);
    return out;
  }

  /// Bytes of an unfinished packet: a stream that ends with some is
  /// malformed.
  bool get hasPartial => _pending.isNotEmpty;
}
