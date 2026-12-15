// Copyright (C) 2019-2026, Cloudflare, Inc.
// SPDX-License-Identifier: BSD-2-Clause
//
// Minimal HTTP/3 connection wrapper that sits on top of `Connection`
// and turns the raw bidi/uni QUIC streams into request/response
// events. Implements just enough of RFC 9114 to drive a single
// client-initiated bidi request stream through HEADERS + DATA + FIN
// in both directions, plus the mandatory control/qpack-encoder/
// qpack-decoder uni streams.
//
// Out of scope for this cut: QPACK dynamic table, server push,
// PRIORITY_UPDATE, CANCEL_PUSH, GOAWAY semantics beyond surfacing the
// frame, trailers handling.

import 'dart:typed_data';

import 'connection.dart';
import 'error.dart';
import 'h3_error.dart';
import 'h3_frame.dart';
import 'h3_header.dart';
import 'h3_stream.dart';
import 'octets.dart';
import 'packet_type.dart';
import 'qpack.dart';
import 'ranges.dart';

/// Sealed base type for events surfaced by [H3Connection.pollEvent].
sealed class H3Event {
  final int streamId;
  const H3Event(this.streamId);
}

class H3HeadersEvent extends H3Event {
  final List<H3Header> headers;
  final bool fin;

  /// True when this event carries trailing headers (a second HEADERS
  /// frame on the same request stream).
  final bool trailers;
  const H3HeadersEvent(
    super.streamId,
    this.headers, {
    required this.fin,
    this.trailers = false,
  });
}

class H3DataEvent extends H3Event {
  final Uint8List data;
  final bool fin;
  const H3DataEvent(super.streamId, this.data, {required this.fin});
}

class H3FinishedEvent extends H3Event {
  const H3FinishedEvent(super.streamId);
}

class H3SettingsEvent extends H3Event {
  final H3SettingsFrame settings;
  const H3SettingsEvent(this.settings) : super(-1);
}

class H3GoAwayEvent extends H3Event {
  final int id;
  const H3GoAwayEvent(this.id) : super(-1);
}

/// Peer issued a MAX_PUSH_ID control frame (RFC 9114 §7.2.7).
class H3MaxPushIdEvent extends H3Event {
  final int pushId;
  const H3MaxPushIdEvent(this.pushId) : super(-1);
}

/// Peer issued a CANCEL_PUSH control frame (RFC 9114 §7.2.3).
class H3CancelPushEvent extends H3Event {
  final int pushId;
  const H3CancelPushEvent(this.pushId) : super(-1);
}

/// Peer issued a PRIORITY_UPDATE control frame (RFC 9218 §7.2 /
/// RFC 9114 §7.2.10). [forPush] discriminates the two variants:
/// `false` targets a request stream id, `true` targets a push id.
class H3PriorityUpdateEvent extends H3Event {
  final int prioritizedElementId;
  final Uint8List priorityFieldValue;
  final bool forPush;
  const H3PriorityUpdateEvent(
    this.prioritizedElementId,
    this.priorityFieldValue, {
    required this.forPush,
  }) : super(-1);
}

/// Payload bytes arrived on an inbound (client-initiated) WebTransport
/// unidirectional stream. [streamId] is the QUIC stream id, [sessionId]
/// is the WT session (the CONNECT stream id) parsed from the
/// `varint(0x54) || varint(sessionId)` prefix, and [data] is the WT
/// stream payload after that prefix. [fin] mirrors the QUIC FIN flag.
class H3WebTransportUniStreamEvent extends H3Event {
  final int sessionId;
  final Uint8List data;
  final bool fin;
  const H3WebTransportUniStreamEvent(
    super.streamId,
    this.sessionId,
    this.data, {
    required this.fin,
  });
}

/// Payload bytes arrived on an inbound (client-initiated) WebTransport
/// bidirectional stream. [streamId] is the QUIC stream id, [sessionId]
/// is the WT session parsed from the `varint(0x41) || varint(sessionId)`
/// `WEBTRANSPORT_STREAM` prefix, and [data] is the WT stream payload
/// after that prefix. [fin] mirrors the QUIC FIN flag. The application
/// may write its reply back on the same [streamId].
class H3WebTransportBidiStreamEvent extends H3Event {
  final int sessionId;
  final Uint8List data;
  final bool fin;
  const H3WebTransportBidiStreamEvent(
    super.streamId,
    this.sessionId,
    this.data, {
    required this.fin,
  });
}

/// Per-bidi-stream parsing state held by [H3Connection]. Buffers raw
/// bytes drained from the underlying `Connection` and chops them into
/// H3 frames sequentially.
class _H3RequestStream {
  final int id;
  final List<int> _buf = <int>[];
  bool _fin = false;
  bool _headersDelivered = false;

  /// WebTransport bidi-stream classification. A client-initiated bidi
  /// stream that starts with the `WEBTRANSPORT_STREAM` (0x41) frame
  /// carries raw WT bytes, not H3 frames.
  bool _wtClassified = false;
  bool isWtBidi = false;
  int? wtSessionId;
  bool _wtPrefixParsed = false;
  bool _wtFinEmitted = false;

  _H3RequestStream(this.id);

  void append(Uint8List bytes, bool fin) {
    _buf.addAll(bytes);
    if (fin) _fin = true;
  }

  bool get hasMore => _buf.isNotEmpty || _fin;
  bool get isFin => _fin;

  /// Attempts to peel one complete H3 frame off the buffered bytes.
  /// Returns the frame (and whether the buffered FIN now aligns with
  /// the end of the buffer) or null if not enough bytes are buffered.
  ({H3Frame frame, bool atEnd})? tryParseFrame() {
    if (_buf.isEmpty) return null;
    final view = Uint8List.fromList(_buf);
    final b = Octets.withSlice(view);
    // Read varint type + varint length non-throwing.
    final int frameType;
    final int payloadLen;
    try {
      frameType = b.getVarint();
      payloadLen = b.getVarint();
    } on Object {
      return null;
    }
    final headerLen = b.off;
    if (view.length - headerLen < payloadLen) return null;
    final payload = Uint8List.sublistView(
      view,
      headerLen,
      headerLen + payloadLen,
    );
    final frame = H3Frame.fromBytes(frameType, payloadLen, payload);
    final consumed = headerLen + payloadLen;
    _buf.removeRange(0, consumed);
    final atEnd = _buf.isEmpty && _fin;
    return (frame: frame, atEnd: atEnd);
  }

  bool get headersDelivered => _headersDelivered;
  set headersDelivered(bool v) => _headersDelivered = v;

  bool finishedEmitted = false;
  bool trailersDelivered = false;

  /// Bytes of the current DATA frame's payload still to come; they are
  /// surfaced as they arrive rather than once the frame is complete.
  int dataLeft = 0;

  /// Bytes of an unknown or skipped frame's payload still to discard.
  int skipLeft = 0;

  /// The type, payload length and header length of the next frame, or
  /// null until its header is buffered.
  ({int type, int length, int headerLength})? peekFrameHeader() {
    if (_buf.isEmpty) return null;
    final view = Uint8List.fromList(_buf.length > 16 ? _buf.sublist(0, 16) : _buf);
    final b = Octets.withSlice(view);
    try {
      final type = b.getVarint();
      final length = b.getVarint();
      return (type: type, length: length, headerLength: b.off);
    } on Object {
      return null;
    }
  }
}

/// Per-uni-stream classification + buffer.
class _H3UniStream {
  final int id;
  final List<int> _buf = <int>[];
  H3StreamType? type;
  bool _typeParsed = false;
  bool _settingsParsed = false;
  bool _fin = false;

  /// Payload bytes of an unknown control-stream frame still to discard.
  int skipLeft = 0;

  /// Raw stream-type varint value (set once [_typeParsed]). Needed for
  /// types outside the [H3StreamType] enum, e.g. the WebTransport uni
  /// stream type 0x54.
  int? typeVarint;

  /// WebTransport session id parsed from the `varint(0x54) ||
  /// varint(sessionId)` prefix of an inbound WT uni stream.
  int? wtSessionId;
  bool _wtPrefixParsed = false;
  bool _wtFinEmitted = false;

  _H3UniStream(this.id);

  void append(Uint8List bytes, bool fin) {
    _buf.addAll(bytes);
    if (fin) _fin = true;
  }
}

/// WebTransport unidirectional stream-type id (`varint(0x54)`).
const int _wtUniStreamTypeId = 0x54;

/// WebTransport `WEBTRANSPORT_STREAM` bidi frame type (`varint(0x41)`).
const int _wtBidiFrameTypeId = 0x41;

// HTTP/3 error codes (RFC 9114 §8.1).
const int _h3StreamCreationError = 0x103;
const int _h3ClosedCriticalStream = 0x104;
const int _h3FrameUnexpected = 0x105;
const int _h3FrameError = 0x106;
const int _h3ExcessiveLoad = 0x107;
const int _h3IdError = 0x108;
const int _h3SettingsError = 0x109;
const int _h3MissingSettings = 0x10a;
const int _h3RequestRejected = 0x10b;
const int _h3RequestIncomplete = 0x10d;
const int _h3MessageError = 0x10e;

/// The field section size we advertise (SETTINGS_MAX_FIELD_SECTION_SIZE)
/// and enforce when decoding.
const int _ourMaxFieldSectionSize = 1 << 16;

/// Stream bytes read from QUIC that the application has not polled yet,
/// per stream. Above this, reading pauses, so the stream's flow-control
/// credit is not returned and the peer's sending stops (D23). It holds the
/// largest frame parsed whole: a field section at our limit plus a push ID
/// and a frame header (each at most 8-byte varints).
const int _maxQueuedStreamBytes = _ourMaxFieldSectionSize + 32;

/// True for an interim (1xx) response header section (RFC 9114 §4.1).
bool _isInterimResponse(List<H3Header> headers) {
  for (final h in headers) {
    if (String.fromCharCodes(h.name) == ':status') {
      final v = String.fromCharCodes(h.value);
      return v.length == 3 && v.startsWith('1');
    }
  }
  return false;
}

/// Frames that belong on the control stream only (RFC 9114 §7.2).
bool _isControlOnlyFrame(int type) =>
    type == cancelPushFrameTypeId ||
    type == settingsFrameTypeId ||
    type == goawayFrameTypeId ||
    type == maxPushFrameTypeId ||
    type == priorityUpdateFrameRequestTypeId ||
    type == priorityUpdateFramePushTypeId;

/// HTTP/2 frame types with no HTTP/3 meaning (RFC 9114 §7.2.8, §11.2.1).
bool _isReservedH2Frame(int type) => type == 0x2 || type == 0x6 || type == 0x8 || type == 0x9;

bool _isConnectionSpecific(String name) =>
    name == 'connection' ||
    name == 'keep-alive' ||
    name == 'proxy-connection' ||
    name == 'transfer-encoding' ||
    name == 'upgrade';

/// RFC 9114 §4.2-§4.4 (and RFC 9220 Extended CONNECT): true when a
/// request's fields are well formed. [trailers] validates a trailer
/// section, where pseudo-header fields are not allowed.
bool _validRequestFields(List<H3Header> headers, {required bool trailers}) {
  var regularSeen = false;
  String? method, scheme, path, authority, protocol;
  var host = false;
  for (final h in headers) {
    final name = String.fromCharCodes(h.name);
    if (name.isEmpty) return false;
    for (final c in h.name) {
      if (c >= 0x41 && c <= 0x5a) return false; // upper case (§4.2)
    }
    for (final c in h.value) {
      if (c == 0 || c == 0x0a || c == 0x0d) return false;
    }
    final value = String.fromCharCodes(h.value);
    if (name.startsWith(':')) {
      // Pseudo-header fields come first, once each, never in trailers.
      if (trailers || regularSeen) return false;
      switch (name) {
        case ':method':
          if (method != null) return false;
          method = value;
        case ':scheme':
          if (scheme != null) return false;
          scheme = value;
        case ':path':
          if (path != null || value.isEmpty) return false;
          path = value;
        case ':authority':
          if (authority != null || value.isEmpty) return false;
          authority = value;
        case ':protocol':
          if (protocol != null) return false;
          protocol = value;
        default:
          return false;
      }
      continue;
    }
    regularSeen = true;
    if (_isConnectionSpecific(name)) return false;
    if (name == 'te' && value != 'trailers') return false;
    if (name == 'host') {
      if (value.isEmpty) return false;
      host = true;
    }
  }
  if (trailers) return true;
  if (method == null) return false;
  if (method == 'CONNECT' && protocol == null) {
    // §4.4: CONNECT has :authority and neither :scheme nor :path.
    return authority != null && scheme == null && path == null;
  }
  if (protocol != null && method != 'CONNECT') return false;
  // Extended CONNECT (RFC 9220) has all of them, like other requests.
  if (scheme == null || path == null) return false;
  if ((scheme == 'http' || scheme == 'https') && authority == null && !host) return false;
  return true;
}

/// HTTP/3 connection layer wrapping a QUIC [Connection].
class H3Connection {
  final Connection conn;
  final bool isServer;

  final QpackEncoder _qpackEnc = QpackEncoder();
  final QpackDecoder _qpackDec = QpackDecoder();
  final Map<int, RangeSet> _cancelledRequestSequences = {};
  bool _failed = false;

  // IDs of the local uni streams we opened (control / qpack-enc /
  // qpack-dec). Set in the constructor.
  late final int _localCtrlId;
  late final int _localQEncId;
  late final int _localQDecId;

  /// Next free local-initiated unidirectional stream id, advanced by
  /// [allocLocalUniStreamId]. Starts past the three H3 control
  /// streams ([_localCtrlId], [_localQEncId], [_localQDecId]). Used
  /// by higher layers (WebTransport) that need to open their own
  /// uni streams without colliding with H3's reserved ids.
  late int _nextLocalUniId;

  /// Allocate (and consume) the next local uni stream id. The
  /// returned id is suitable for `conn.streamSend(id, ...)` to open
  /// a fresh outbound unidirectional stream. The caller is
  /// responsible for writing whatever stream-type prefix the higher
  /// protocol requires (e.g. WebTransport's 0x54 + session id).
  int allocLocalUniStreamId() {
    final id = _nextLocalUniId;
    _nextLocalUniId += 4;
    return id;
  }

  /// Next free local-initiated bidi stream id reserved for higher
  /// layers that open their own bidis outside the HTTP/3 request
  /// stream space (currently: WebTransport `WEBTRANSPORT_STREAM`
  /// frames per draft-ietf-webtrans-http3 §4.2). Initialised in the
  /// constructor to base + 16 so it sits past both the H3 demux's
  /// probe range (ids 0..12) and the first four request-stream
  /// slots (0, 4, 8, 12) the application can hand to [sendRequest].
  late int _nextLocalWtBidiId;

  /// Allocate (and consume) the next local bidi stream id for a
  /// WebTransport bidirectional stream. Returns an id that does not
  /// overlap with any H3 request stream the demux will probe.
  int allocLocalWtBidiStreamId() {
    final id = _nextLocalWtBidiId;
    _nextLocalWtBidiId += 4;
    return id;
  }

  /// Register a locally-opened WebTransport bidi [streamId] (belonging to WT
  /// session [sessionId]) so inbound bytes — the peer's reply, which carries
  /// no `WEBTRANSPORT_STREAM` prefix because this side already wrote it — are
  /// surfaced as [H3WebTransportBidiStreamEvent] payload instead of being
  /// parsed as H3 frames.
  void registerLocalWtBidiStream(int streamId, int sessionId) {
    _reqStreams.putIfAbsent(streamId, () => _H3RequestStream(streamId))
      ..isWtBidi = true
      .._wtClassified = true
      .._wtPrefixParsed = true
      ..wtSessionId = sessionId;
  }

  // Next bidi stream id we'll allocate when the application calls
  // [sendRequest]. Clients use 0, 4, 8, ...; servers use 1, 5, 9, ...
  int _nextBidiId;

  final Map<int, _H3RequestStream> _reqStreams = {};
  final Map<int, _H3UniStream> _uniStreams = {};

  /// Data bytes per stream in events the application has not polled.
  final Map<int, int> _queued = {};

  /// The peer's control, QPACK encoder and QPACK decoder stream IDs: one of
  /// each is allowed, and none may close (RFC 9114 §6.2.1, RFC 9204 §4.2).
  final Map<H3StreamType, int> _peerCriticalStreams = {};

  // Queue of pending events ready for [pollEvent].
  final List<H3Event> _events = [];

  /// Whether the peer has advertised SETTINGS_H3_DATAGRAM=1
  /// (RFC 9297). HTTP/3 Datagrams must not be sent before this is
  /// observed and before the QUIC layer's RFC 9221
  /// max_datagram_frame_size is non-zero in both directions.
  bool _peerH3DatagramEnabled = false;
  bool get peerH3DatagramEnabled => _peerH3DatagramEnabled;

  /// Whether the peer has advertised
  /// SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 9220 §3), gating
  /// Extended CONNECT / `:protocol` request emission.
  bool _peerEnableConnectProtocol = false;
  bool get peerEnableConnectProtocol => _peerEnableConnectProtocol;

  /// Largest QPACK dynamic table size we are willing to maintain for
  /// inbound encoder-stream insertions.
  static const int _ourQpackMaxCapacity = 4096;

  /// Capacity our local QPACK encoder is currently using for its
  /// outbound dynamic-table mirror. Becomes non-zero after we observe
  /// the peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY.
  int get encoderCapacity => _qpackEnc.capacity;

  /// Insert a (name, value) pair into our local QPACK encoder's
  /// dynamic table and emit the matching Insert-with-Literal-Name
  /// instruction on the encoder unidi stream. Returns the new
  /// absolute index, or null if the entry exceeds capacity.
  int? qpackInsertLiteral(Uint8List name, Uint8List value) {
    final abs = _qpackEnc.insertLiteral(name, value);
    if (abs != null) _flushQpackStreams();
    return abs;
  }

  H3Connection._(this.conn, this.isServer, this._nextBidiId) {
    // Per RFC 9000 §2.1 stream id encoding:
    //   ...00 = client bidi   ...01 = server bidi
    //   ...10 = client uni    ...11 = server uni
    final base = isServer ? 0x3 : 0x2;
    _localCtrlId = base;
    _localQEncId = base + 4;
    _localQDecId = base + 8;
    _nextLocalUniId = base + 12;
    final bidiBase = isServer ? 0x1 : 0x0;
    _nextLocalWtBidiId = bidiBase + 16;

    // Allow the peer to insert up to _ourQpackMaxCapacity bytes into
    // the dynamic table it ships to us via its encoder stream.
    _qpackDec.setMaxCapacity(_ourQpackMaxCapacity);

    // Write the 1-byte stream-type prefix for each uni stream.
    conn.streamSend(
      _localCtrlId,
      Uint8List.fromList(const [http3ControlStreamTypeId]),
    );
    conn.streamSend(
      _localQEncId,
      Uint8List.fromList(const [qpackEncoderStreamTypeId]),
    );
    conn.streamSend(
      _localQDecId,
      Uint8List.fromList(const [qpackDecoderStreamTypeId]),
    );
    for (final id in [_localCtrlId, _localQEncId, _localQDecId]) {
      conn.setStreamPriority(id, urgency: 0);
    }

    // Write an initial SETTINGS frame on the control stream. We
    // advertise H3_DATAGRAM=1 (RFC 9297) and
    // SETTINGS_ENABLE_CONNECT_PROTOCOL=1 (RFC 9220) unconditionally;
    // the peer is free to ignore either, and we gate any actual
    // datagram / Extended CONNECT emission on observing the matching
    // bit in their SETTINGS.
    final settings = H3SettingsFrame(
      qpackMaxTableCapacity: _ourQpackMaxCapacity,
      qpackBlockedStreams: 0,
      maxFieldSectionSize: _ourMaxFieldSectionSize,
      h3Datagram: 1,
      connectProtocolEnabled: 1,
      // WebTransport over HTTP/3 (draft-ietf-webtrans-http3). Browsers
      // require BOTH:
      //   0x2b603742 = SETTINGS_ENABLE_WEBTRANSPORT (must be 1)
      //   0x14e9cd29 = SETTINGS_WT_MAX_SESSIONS   (must be > 0)
      additionalSettings: const [(0x2b603742, 1), (0x14e9cd29, 1)],
    );
    final scratch = Uint8List(256);
    final n = settings.toBytes(Octets.withSlice(scratch));
    conn.streamSend(_localCtrlId, Uint8List.sublistView(scratch, 0, n));
  }

  /// Drain any pending QPACK encoder-stream (inserts we issued) and
  /// decoder-stream (Insert Count Increment acks) bytes onto the
  /// matching local uni streams.
  void _flushQpackStreams() {
    final encBytes = _qpackEnc.takeEncoderStream();
    if (encBytes.isNotEmpty) {
      conn.streamSend(_localQEncId, encBytes);
    }
    final decBytes = _qpackDec.takeDecoderStream();
    if (decBytes.isNotEmpty) {
      conn.streamSend(_localQDecId, decBytes);
    }
  }

  factory H3Connection.client(Connection conn) =>
      H3Connection._(conn, false, 0);
  factory H3Connection.server(Connection conn) => H3Connection._(conn, true, 1);

  /// Allocate a new client-initiated bidi stream, send HEADERS (and
  /// optionally DATA + FIN) on it, and return the stream id so the
  /// application can correlate the response.
  int sendRequest(List<H3Header> headers, {Uint8List? body, bool fin = true}) {
    // RFC 9000 §4.6: an endpoint MUST NOT open more streams than the
    // peer permits via its initial_max_streams_bidi / MAX_STREAMS_BIDI.
    // Stream index = id >> 2 for both client and server bidi spaces.
    final nextIndex = _nextBidiId >> 2;
    if (nextIndex >= conn.peerMaxStreamsBidi) {
      throw QuicError.streamLimit;
    }
    final id = _nextBidiId;
    _nextBidiId += 4;
    _writeHeaders(id, headers, fin: body == null && fin);
    if (body != null) {
      _writeData(id, body, fin: fin);
    }
    return id;
  }

  /// Send a response on a previously-received request stream id.
  void sendResponse(
    int streamId,
    List<H3Header> headers, {
    Uint8List? body,
    bool fin = true,
  }) {
    _writeHeaders(streamId, headers, fin: body == null && fin);
    if (body != null) {
      _writeData(streamId, body, fin: fin);
    }
  }

  /// Send trailing HEADERS on an open request stream. Always closes
  /// the stream (fin=true) per RFC 9114 §4.1.
  void sendTrailers(int streamId, List<H3Header> trailers) {
    _writeHeaders(streamId, trailers, fin: true);
  }

  /// Open a new bidi request stream carrying an Extended CONNECT
  /// request (RFC 9220, the HTTP/3 binding of RFC 8441). The
  /// pseudo-header set is `:method = CONNECT`, `:scheme = https`,
  /// `:authority`, `:path`, `:protocol = [protocol]`, followed by
  /// any caller-supplied [extraHeaders]. The stream is left open
  /// (fin = false) so the caller can subsequently call [sendData]
  /// or [sendH3Datagram] against the returned id.
  ///
  /// Throws [StateError] if the peer has not advertised
  /// SETTINGS_ENABLE_CONNECT_PROTOCOL=1.
  int sendExtendedConnect({
    required Uint8List authority,
    required Uint8List path,
    required Uint8List protocol,
    List<H3Header> extraHeaders = const [],
  }) {
    if (!_peerEnableConnectProtocol) {
      throw StateError(
        'peer has not advertised SETTINGS_ENABLE_CONNECT_PROTOCOL=1',
      );
    }
    final headers = <H3Header>[
      H3Header(
        Uint8List.fromList(const [
          0x3a, 0x6d, 0x65, 0x74, 0x68, 0x6f, 0x64, // :method
        ]),
        Uint8List.fromList(const [0x43, 0x4f, 0x4e, 0x4e, 0x45, 0x43, 0x54]),
      ),
      H3Header(
        Uint8List.fromList(const [
          0x3a, 0x73, 0x63, 0x68, 0x65, 0x6d, 0x65, // :scheme
        ]),
        Uint8List.fromList(const [0x68, 0x74, 0x74, 0x70, 0x73]),
      ),
      H3Header(
        Uint8List.fromList(const [
          0x3a, 0x61, 0x75, 0x74, 0x68, 0x6f, 0x72, 0x69, 0x74, 0x79, //
        ]),
        authority,
      ),
      H3Header(
        Uint8List.fromList(const [0x3a, 0x70, 0x61, 0x74, 0x68]),
        path,
      ),
      H3Header(
        Uint8List.fromList(const [
          0x3a, 0x70, 0x72, 0x6f, 0x74, 0x6f, 0x63, 0x6f, 0x6c, //
        ]),
        protocol,
      ),
      ...extraHeaders,
    ];
    return sendRequest(headers, fin: false);
  }

  /// Inspect a [H3HeadersEvent] for the Extended CONNECT pseudo-header
  /// set and, if all four required fields are present
  /// (`:method = CONNECT`, `:scheme`, `:authority`, `:path`,
  /// `:protocol`), return the `:protocol` value. Returns null
  /// otherwise. The server side uses this to recognise an Extended
  /// CONNECT request and dispatch to a protocol handler (e.g.
  /// WebTransport when `:protocol == webtransport`).
  static Uint8List? extendedConnectProtocol(H3HeadersEvent ev) {
    bool isConnect = false;
    bool hasScheme = false;
    bool hasAuthority = false;
    bool hasPath = false;
    Uint8List? protocol;
    for (final h in ev.headers) {
      final name = h.name;
      if (name.length == 7 &&
          name[0] == 0x3a &&
          name[1] == 0x6d && // m
          name[2] == 0x65 && // e
          name[3] == 0x74 && // t
          name[4] == 0x68 && // h
          name[5] == 0x6f && // o
          name[6] == 0x64) {
        // :method
        final v = h.value;
        isConnect = v.length == 7 &&
            v[0] == 0x43 && v[1] == 0x4f && v[2] == 0x4e &&
            v[3] == 0x4e && v[4] == 0x45 && v[5] == 0x43 && v[6] == 0x54;
      } else if (name.length == 7 &&
          name[0] == 0x3a &&
          name[1] == 0x73) {
        hasScheme = true; // :scheme
      } else if (name.length == 10 &&
          name[0] == 0x3a &&
          name[1] == 0x61) {
        hasAuthority = true; // :authority
      } else if (name.length == 5 &&
          name[0] == 0x3a &&
          name[1] == 0x70 &&
          name[2] == 0x61) {
        hasPath = true; // :path
      } else if (name.length == 9 &&
          name[0] == 0x3a &&
          name[1] == 0x70 &&
          name[2] == 0x72) {
        protocol = h.value; // :protocol
      }
    }
    if (isConnect && hasScheme && hasAuthority && hasPath &&
        protocol != null) {
      return protocol;
    }
    return null;
  }

  /// Send a GOAWAY frame on our control stream (RFC 9114 §5.2). On a
  /// server, [id] is a client-initiated bidirectional stream ID: requests
  /// on streams at or above it are not processed and, once the peer has
  /// acknowledged the GOAWAY, are reset with H3_REQUEST_REJECTED so the
  /// client can retry them elsewhere. A later GOAWAY must not raise the ID.
  void sendGoAway(int id) {
    if (id < 0 || (isServer && id % 4 != 0)) {
      throw ArgumentError.value(id, 'id', 'must be a client bidirectional stream ID');
    }
    final previous = _goAwaySent;
    if (previous != null && id > previous) {
      throw ArgumentError.value(id, 'id', 'must not exceed the previous GOAWAY ($previous)');
    }
    final frame = H3GoAwayFrame(id);
    final buf = Uint8List(32);
    final n = frame.toBytes(Octets.withSlice(buf));
    conn.streamSend(_localCtrlId, Uint8List.sublistView(buf, 0, n));
    _goAwaySent = id;
    _goAwayEnd = conn.streamWriteOffset(_localCtrlId);
  }

  int? _goAwaySent;
  int _goAwayEnd = 0;

  /// The ID of the last GOAWAY we sent, or null.
  int? get goAwaySent => _goAwaySent;

  /// True once a server has sent GOAWAY and every request below its ID
  /// is complete, its response acknowledged: the connection can close.
  bool get drained {
    final g = _goAwaySent;
    if (g == null || !isServer) return false;
    for (final id in conn.streamIds) {
      if (id % 4 == 0 && id < g) return false;
    }
    return true;
  }

  /// Requests at or above our GOAWAY ID (RFC 9114 §5.2): held until the
  /// peer has the GOAWAY (Chromium treats an earlier rejection as a
  /// failure, not a retry), then reset with H3_REQUEST_REJECTED.
  /// Returns true if [s] must not be processed.
  bool _beyondGoAway(_H3RequestStream s) {
    final g = _goAwaySent;
    if (!isServer || g == null || s.id < g || s.headersDelivered) return false;
    if (conn.streamAckedThrough(_localCtrlId, _goAwayEnd)) {
      _streamError(s, _h3RequestRejected);
    }
    return true;
  }

  /// Send a MAX_PUSH_ID frame on our control stream raising the
  /// push-id ceiling we will accept (RFC 9114 §7.2.7). Client only.
  void sendMaxPushId(int pushId) {
    final frame = H3MaxPushIdFrame(pushId);
    final buf = Uint8List(32);
    final n = frame.toBytes(Octets.withSlice(buf));
    conn.streamSend(_localCtrlId, Uint8List.sublistView(buf, 0, n));
    _localMaxPushId = pushId;
  }

  int? _localMaxPushId;
  int? _peerMaxPushId;
  int? _peerGoAwayId;

  /// Send a CANCEL_PUSH frame on our control stream cancelling a
  /// server-initiated push (RFC 9114 §7.2.3).
  void sendCancelPush(int pushId) {
    final frame = H3CancelPushFrame(pushId);
    final buf = Uint8List(32);
    final n = frame.toBytes(Octets.withSlice(buf));
    conn.streamSend(_localCtrlId, Uint8List.sublistView(buf, 0, n));
  }

  /// Send a PRIORITY_UPDATE frame on our control stream
  /// (RFC 9218 §7.2). [forPush] picks between the request-stream
  /// (`false`) and push-id (`true`) variants. Client only.
  void sendPriorityUpdate(
    int prioritizedElementId,
    Uint8List priorityFieldValue, {
    bool forPush = false,
  }) {
    final H3Frame frame = forPush
        ? H3PriorityUpdatePushFrame(prioritizedElementId, priorityFieldValue)
        : H3PriorityUpdateRequestFrame(
            prioritizedElementId,
            priorityFieldValue,
          );
    final buf = Uint8List(priorityFieldValue.length + 32);
    final n = frame.toBytes(Octets.withSlice(buf));
    conn.streamSend(_localCtrlId, Uint8List.sublistView(buf, 0, n));
  }

  /// Send additional DATA bytes on an open request stream.
  void sendData(int streamId, Uint8List body, {bool fin = false}) {
    _writeData(streamId, body, fin: fin);
  }

  /// Send an HTTP/3 Datagram (RFC 9297) bound to [streamId].
  ///
  /// The wire format is `Quarter-Stream-ID (varint) || payload`,
  /// shipped via a QUIC DATAGRAM frame (RFC 9221). The Quarter
  /// Stream ID is `streamId / 4`, which requires that [streamId] is
  /// a client-initiated bidi (`streamId & 0x3 == 0`) per RFC 9297
  /// §2.1.
  ///
  /// Returns the QUIC layer's [Connection.dgramSend] enqueue result
  /// (`>= 0` on success). Throws [StateError] if the peer has not
  /// advertised SETTINGS_H3_DATAGRAM=1.
  int sendH3Datagram(int streamId, Uint8List payload) {
    if ((streamId & 0x3) != 0) {
      throw ArgumentError(
        'H3 datagram requires a client-initiated bidi stream id '
        '(streamId & 0x3 == 0); got $streamId',
      );
    }
    if (!_peerH3DatagramEnabled) {
      throw StateError(
        'peer has not advertised SETTINGS_H3_DATAGRAM=1',
      );
    }
    final quarter = streamId >> 2;
    final buf = Uint8List(varintLen(quarter) + payload.length);
    final b = Octets.withSlice(buf);
    b.putVarint(quarter);
    b.putBytes(payload);
    return conn.dgramSend(buf);
  }

  /// Drain one HTTP/3 Datagram (RFC 9297) from the QUIC receive
  /// queue, decoding its Quarter Stream ID prefix.
  ///
  /// Returns `(streamId, payload)` or `null` if no QUIC DATAGRAM is
  /// queued. Malformed datagrams (truncated varint) are skipped
  /// silently — RFC 9297 §5 allows the receiver to drop them
  /// rather than tear the session down.
  (int, Uint8List)? recvH3Datagram() {
    while (true) {
      final raw = conn.dgramRecv();
      if (raw == null) return null;
      try {
        final b = Octets.withSlice(raw);
        final quarter = b.getVarint();
        final payload = Uint8List.sublistView(raw, b.off);
        return (quarter << 2, payload);
      } on Object {
        continue;
      }
    }
  }

  void _writeHeaders(
    int streamId,
    List<H3Header> headers, {
    required bool fin,
  }) {
    final qpackBuf = Uint8List(4096);
    final headerLen = _qpackEnc.encode(headers, qpackBuf, streamId: streamId);
    final headerBlock = Uint8List.sublistView(qpackBuf, 0, headerLen);
    // Encoder-stream inserts must reach the peer before the header
    // block that references them.
    _flushQpackStreams();
    final frame = H3HeadersFrame(headerBlock);
    final frameBuf = Uint8List(headerLen + 16);
    final n = frame.toBytes(Octets.withSlice(frameBuf));
    conn.streamSend(streamId, Uint8List.sublistView(frameBuf, 0, n), fin: fin);
  }

  void _writeData(int streamId, Uint8List body, {required bool fin}) {
    final frame = H3DataFrame(body);
    final frameBuf = Uint8List(body.length + 16);
    final n = frame.toBytes(Octets.withSlice(frameBuf));
    conn.streamSend(streamId, Uint8List.sublistView(frameBuf, 0, n), fin: fin);
  }

  /// Poll the underlying connection for any newly-readable stream
  /// bytes, parse them, and return the next H3 event. Returns null
  /// when there is nothing to surface.
  H3Event? pollEvent() {
    if (_failed) return null;
    _drainReadableStreams();
    _parseUniStreams();
    _parseRequestStreams();
    _pruneFinishedStreams();
    // Inbound encoder-stream traffic produces Insert Count Increment
    // acks; inbound SETTINGS may trigger Set Capacity. Flush both.
    _flushQpackStreams();
    if (_events.isEmpty) return null;
    final ev = _events.removeAt(0);
    final polled = switch (ev) {
      H3DataEvent(:final data) => data.length,
      H3WebTransportBidiStreamEvent(:final data) => data.length,
      H3WebTransportUniStreamEvent(:final data) => data.length,
      _ => 0,
    };
    if (polled > 0) {
      final left = (_queued[ev.streamId] ?? 0) - polled;
      if (left > 0) {
        _queued[ev.streamId] = left;
      } else {
        _queued.remove(ev.streamId);
      }
    }
    return ev;
  }

  /// Queues an event carrying stream data, counting its bytes against the
  /// stream until the application polls it.
  void _queueStreamData(H3Event ev, int bytes) {
    if (bytes > 0) _queued[ev.streamId] = (_queued[ev.streamId] ?? 0) + bytes;
    _events.add(ev);
  }

  /// Bytes of stream [id] read from QUIC but not yet polled (tests).
  int bufferedBytesForTest(int id) =>
      (_queued[id] ?? 0) + (_reqStreams[id]?._buf.length ?? _uniStreams[id]?._buf.length ?? 0);

  /// Drop fully-consumed request / WebTransport streams so their buffers
  /// don't accumulate over a long-lived session (e.g. an interactive
  /// WebTransport connection that opens a fresh stream per round-trip).
  /// Their fin events are already queued, so the state is safe to release.
  /// The QUIC transport dedups retransmits, so a pruned id is not re-added.
  void _pruneFinishedStreams() {
    List<int>? doneReq;
    for (final s in _reqStreams.values) {
      final done = s.isWtBidi
          ? s._wtFinEmitted
          : (s.finishedEmitted && s._buf.isEmpty);
      if (done) (doneReq ??= <int>[]).add(s.id);
    }
    if (doneReq != null) {
      for (final id in doneReq) {
        _reqStreams.remove(id);
      }
    }
    List<int>? doneUni;
    for (final s in _uniStreams.values) {
      if (s.typeVarint == _wtUniStreamTypeId && s._wtFinEmitted) {
        (doneUni ??= <int>[]).add(s.id);
      }
    }
    if (doneUni != null) {
      for (final id in doneUni) {
        _uniStreams.remove(id);
      }
    }
  }

  bool _isCancelledRequest(int streamId) =>
      _cancelledRequestSequences[streamId & 1]?.contains(streamId >> 2) ?? false;

  void _cancelRequestRead(int streamId) {
    if (_isCancelledRequest(streamId)) return;
    final sequence = streamId >> 2;
    _cancelledRequestSequences.putIfAbsent(streamId & 1, RangeSet.new)
        .insert(sequence, sequence + 1);
    final request = _reqStreams.remove(streamId);
    if (request == null || !request.isWtBidi) _qpackDec.cancelStream(streamId);
  }

  void cancelRequest(int streamId, {int errorCode = 0x10c}) {
    if ((streamId & 2) != 0) throw ArgumentError.value(streamId, 'streamId');
    if (_isCancelledRequest(streamId)) return;
    if (!conn.streamIds.contains(streamId)) {
      throw ArgumentError.value(streamId, 'streamId', 'unknown request stream');
    }
    conn.streamStopSending(streamId, errorCode);
    conn.streamReset(streamId, errorCode);
    _cancelRequestRead(streamId);
    _flushQpackStreams();
  }

  void _drainReadableStreams() {
    // We don't have a stream-iterator on Connection — instead we know
    // the set of streams the QUIC layer has touched via internal
    // bookkeeping. Touch every known bidi/uni id and read whatever is
    // available. The known set grows as recv processes inbound STREAM
    // frames.
    final touched = <int>{};
    for (final id in _reqStreams.keys) {
      touched.add(id);
    }
    for (final id in _uniStreams.keys) {
      touched.add(id);
    }
    // Discover every stream the QUIC layer currently tracks — this
    // surfaces peer-opened streams with arbitrary (high) ids, such as
    // inbound WebTransport uni/bidi streams, which the fixed-range
    // probe below would miss.
    for (final id in conn.streamIds) {
      touched.add(id);
    }
    // Probe a small range of low stream ids that the peer could have
    // opened. This isn't pretty but works for tests where the peer's
    // uni-stream ids are well-known.
    for (final id in const [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]) {
      touched.add(id);
    }
    for (final id in touched) {
      final isBidi = (id & 0x2) == 0;
      if (isBidi && _isCancelledRequest(id)) continue;
      if (isBidi && conn.streamRecvError(id) != null) {
        _cancelRequestRead(id);
        continue;
      }
      if (!isBidi &&
          _peerCriticalStreams.containsValue(id) &&
          conn.streamRecvError(id) != null) {
        _connectionError(H3Error.closedCriticalStream, _h3ClosedCriticalStream);
      }
      if (!conn.streamReadable(id)) continue;
      // Backpressure (D23): what was read but not yet polled counts, so a
      // peer cannot make us buffer more than this per stream.
      final buffered = (isBidi ? _reqStreams[id]?._buf.length : _uniStreams[id]?._buf.length) ?? 0;
      var room = _maxQueuedStreamBytes - buffered - (_queued[id] ?? 0);
      if (room <= 0) continue;
      final scratch = Uint8List(8192);
      var guard = 16;
      while (guard-- > 0 && room > 0) {
        final int n;
        final bool fin;
        try {
          final r = conn.streamRecv(
              id, room < scratch.length ? Uint8List.sublistView(scratch, 0, room) : scratch);
          n = r.$1;
          fin = r.$2;
        } on Object {
          break;
        }
        if (n == 0 && !fin) break;
        room -= n;
        final bytes = Uint8List.fromList(Uint8List.sublistView(scratch, 0, n));
        if (isBidi) {
          final s = _reqStreams.putIfAbsent(id, () => _H3RequestStream(id));
          s.append(bytes, fin);
        } else {
          final s = _uniStreams.putIfAbsent(id, () => _H3UniStream(id));
          s.append(bytes, fin);
        }
        if (fin || n < scratch.length) break;
      }
    }
  }

  T _qpackOperation<T>(T Function() operation, H3Error error, int wireCode) {
    try {
      return operation();
    } on Object catch (failure) {
      if (failure is! QpackError &&
          failure is! BufferTooShortError &&
          failure is! RangeError) {
        rethrow;
      }
      _connectionError(error, wireCode);
    }
  }

  /// Closes the connection with HTTP/3 error [wireCode] (RFC 9114 §8.1)
  /// and throws [error] to the caller of [pollEvent]. Nothing more is
  /// surfaced on this connection.
  Never _connectionError(H3Error error, int wireCode) {
    _failed = true;
    _events.clear();
    conn.close(errorCode: wireCode, isApp: true);
    throw error;
  }

  /// A frame from the peer, parsed; malformed frames are connection
  /// errors (RFC 9114 §7.1, §7.2.4).
  H3Frame _parseFrame(int type, int length, Uint8List payload) {
    try {
      return H3Frame.fromBytes(type, length, payload);
    } on H3Error catch (e) {
      if (e == H3Error.settingsError) _connectionError(e, _h3SettingsError);
      if (e == H3Error.excessiveLoad) _connectionError(e, _h3ExcessiveLoad);
      _connectionError(H3Error.frameError, _h3FrameError);
    } on Object {
      _connectionError(H3Error.frameError, _h3FrameError);
    }
  }

  /// Resets a request stream with [code] (a stream error, RFC 9114 §8):
  /// both directions stop, and nothing more is surfaced for it.
  void _streamError(_H3RequestStream s, int code) {
    conn.streamStopSending(s.id, code);
    conn.streamReset(s.id, code);
    _cancelRequestRead(s.id);
    _queued.remove(s.id);
  }

  void _parseUniStreams() {
    for (final s in _uniStreams.values) {
      // First varint → stream type. Well-known H3 types (control,
      // qpack encoder/decoder) are 1-byte varints; the WebTransport
      // uni stream type 0x54 is a 2-byte varint, so decode the full
      // varint rather than a single byte.
      if (!s._typeParsed && s._buf.isNotEmpty) {
        final needed = 1 << (s._buf[0] >> 6);
        if (s._buf.length < needed) continue; // await the full varint
        final b = Octets.withSlice(Uint8List.fromList(s._buf));
        final int ty;
        try {
          ty = b.getVarint();
        } on Object {
          continue;
        }
        s._buf.removeRange(0, b.off);
        s.typeVarint = ty;
        s.type = H3StreamType.deserialize(ty);
        s._typeParsed = true;
        final type = s.type!;
        if (type == H3StreamType.control ||
            type == H3StreamType.qpackEncoder ||
            type == H3StreamType.qpackDecoder) {
          // One of each (RFC 9114 §6.2.1, RFC 9204 §4.2).
          if (_peerCriticalStreams.containsKey(type)) {
            _connectionError(H3Error.streamCreationError, _h3StreamCreationError);
          }
          _peerCriticalStreams[type] = s.id;
        } else if (type == H3StreamType.push && isServer) {
          // Only servers push (RFC 9114 §6.2.2).
          _connectionError(H3Error.streamCreationError, _h3StreamCreationError);
        }
      }
      if (s._typeParsed && s._fin && _peerCriticalStreams[s.type] == s.id) {
        // A critical stream may never end (RFC 9114 §6.2.1).
        _connectionError(H3Error.closedCriticalStream, _h3ClosedCriticalStream);
      }

      // Inbound (client-initiated) WebTransport unidirectional stream.
      // Peel the `varint(sessionId)` that follows the 0x54 type, then
      // surface payload bytes as events for the application to consume
      // (e.g. echo back on a server-initiated WT uni stream).
      if (s._typeParsed && s.typeVarint == _wtUniStreamTypeId) {
        if (!s._wtPrefixParsed) {
          if (s._buf.isEmpty) continue;
          final needed = 1 << (s._buf[0] >> 6);
          if (s._buf.length < needed) continue;
          final b = Octets.withSlice(Uint8List.fromList(s._buf));
          final int sid;
          try {
            sid = b.getVarint();
          } on Object {
            continue;
          }
          s._buf.removeRange(0, b.off);
          s.wtSessionId = sid;
          s._wtPrefixParsed = true;
        }
        if (s._buf.isNotEmpty || (s._fin && !s._wtFinEmitted)) {
          final data = Uint8List.fromList(s._buf);
          s._buf.clear();
          if (s._fin) s._wtFinEmitted = true;
          _queueStreamData(
            H3WebTransportUniStreamEvent(
              s.id,
              s.wtSessionId!,
              data,
              fin: s._fin,
            ),
            data.length,
          );
        }
        continue;
      }

      if (s.type == H3StreamType.control) {
        // RFC 9114 §6.2.1, §7.2: SETTINGS first and only once; then
        // control frames only.
        while (true) {
          if (s.skipLeft > 0) {
            if (s._buf.isEmpty) break;
            final n = s.skipLeft < s._buf.length ? s.skipLeft : s._buf.length;
            s._buf.removeRange(0, n);
            s.skipLeft -= n;
            continue;
          }
          final view = Uint8List.fromList(s._buf);
          final b = Octets.withSlice(view);
          final int frameType;
          final int payloadLen;
          try {
            frameType = b.getVarint();
            payloadLen = b.getVarint();
          } on Object {
            break;
          }
          final headerLen = b.off;
          if (!s._settingsParsed && frameType != settingsFrameTypeId) {
            _connectionError(H3Error.missingSettings, _h3MissingSettings);
          }
          if ((s._settingsParsed && frameType == settingsFrameTypeId) ||
              frameType == dataFrameTypeId ||
              frameType == headersFrameTypeId ||
              frameType == pushPromiseFrameTypeId ||
              _isReservedH2Frame(frameType) ||
              (!isServer && frameType == maxPushFrameTypeId)) {
            _connectionError(H3Error.frameUnexpected, _h3FrameUnexpected);
          }
          final known = frameType == settingsFrameTypeId ||
              frameType == goawayFrameTypeId ||
              frameType == maxPushFrameTypeId ||
              frameType == cancelPushFrameTypeId ||
              frameType == priorityUpdateFrameRequestTypeId ||
              frameType == priorityUpdateFramePushTypeId;
          if (!known) {
            // Unknown frame types are skipped as they arrive (§9), so a
            // large one cannot stall the control stream.
            s._buf.removeRange(0, headerLen);
            s.skipLeft = payloadLen;
            continue;
          }
          // A known frame is parsed whole; one too large to buffer is
          // more than we will process (§7.2.4.1, §8.1).
          if (headerLen + payloadLen > _maxQueuedStreamBytes) {
            _connectionError(H3Error.excessiveLoad, _h3ExcessiveLoad);
          }
          if (view.length - headerLen < payloadLen) break;
          final payload = Uint8List.sublistView(view, headerLen, headerLen + payloadLen);
          final f = _parseFrame(frameType, payloadLen, payload);
          s._buf.removeRange(0, headerLen + payloadLen);
          if (f is H3SettingsFrame) {
            s._settingsParsed = true;
            _qpackEnc.setMaxBlockedStreams(f.qpackBlockedStreams ?? 0);
            // Honour SETTINGS_QPACK_MAX_TABLE_CAPACITY: cap our
            // encoder's local dynamic-table mirror to the peer's
            // advertised limit. Emits a Set Capacity instruction on
            // our encoder stream.
            final peerCap = f.qpackMaxTableCapacity ?? 0;
            if (peerCap > 0) {
              final cap = peerCap < _ourQpackMaxCapacity ? peerCap : _ourQpackMaxCapacity;
              _qpackEnc.setCapacity(cap, maxCapacity: peerCap);
            }
            if ((f.h3Datagram ?? 0) == 1) _peerH3DatagramEnabled = true;
            if ((f.connectProtocolEnabled ?? 0) == 1) _peerEnableConnectProtocol = true;
            _events.add(H3SettingsEvent(f));
          } else if (f is H3GoAwayFrame) {
            // RFC 9114 §5.2: a server's GOAWAY names a client bidi stream;
            // a later GOAWAY must not raise the ID.
            final previous = _peerGoAwayId;
            if ((!isServer && f.id % 4 != 0) || (previous != null && f.id > previous)) {
              _connectionError(H3Error.idError, _h3IdError);
            }
            _peerGoAwayId = f.id;
            _events.add(H3GoAwayEvent(f.id));
          } else if (f is H3MaxPushIdFrame) {
            // §7.2.7: a client never lowers MAX_PUSH_ID (a server sending
            // one is rejected above).
            final previous = _peerMaxPushId;
            if (previous != null && f.pushId < previous) {
              _connectionError(H3Error.idError, _h3IdError);
            }
            _peerMaxPushId = f.pushId;
            _events.add(H3MaxPushIdEvent(f.pushId));
          } else if (f is H3CancelPushFrame) {
            // §7.2.3: a push ID beyond what the client allowed was never
            // promised.
            final limit = isServer ? _peerMaxPushId : _localMaxPushId;
            if (limit == null || f.pushId > limit) {
              _connectionError(H3Error.idError, _h3IdError);
            }
            _events.add(H3CancelPushEvent(f.pushId));
          } else if (f is H3PriorityUpdateRequestFrame) {
            _events.add(H3PriorityUpdateEvent(f.prioritizedElementId, f.priorityFieldValue, forPush: false));
          } else if (f is H3PriorityUpdatePushFrame) {
            _events.add(H3PriorityUpdateEvent(f.prioritizedElementId, f.priorityFieldValue, forPush: true));
          }
          // Unknown frame types are ignored (RFC 9114 §9).
        }
      }
      // Peer's QPACK encoder stream → drives our decoder's dynamic
      // table. Peer's QPACK decoder stream → carries acks back to
      // our encoder.
      if (s.type == H3StreamType.qpackEncoder) {
        if (s._buf.isNotEmpty) {
            _qpackOperation(() => _qpackDec.control(Uint8List.fromList(s._buf)),
              H3Error.qpackEncoderStreamError, 0x201);
          s._buf.clear();
        }
      } else if (s.type == H3StreamType.qpackDecoder) {
        if (s._buf.isNotEmpty) {
            _qpackOperation(() => _qpackEnc.decoderStream(Uint8List.fromList(s._buf)),
              H3Error.qpackDecoderStreamError, 0x202);
          s._buf.clear();
        }
      }
    }
  }

  void _parseRequestStreams() {
    // A copy: a stream error removes the stream while we iterate.
    for (final s in _reqStreams.values.toList()) {
      if (_isCancelledRequest(s.id) || _beyondGoAway(s)) continue;
      // Classify the bidi stream on its first varint. A
      // `WEBTRANSPORT_STREAM` (0x41) prefix marks a client-opened WT
      // bidi stream carrying raw bytes rather than H3 frames.
      if (!s._wtClassified) {
        if (s._buf.isEmpty && !s._fin) continue;
        if (s._buf.isEmpty) {
          s._wtClassified = true; // ended with no bytes: a request stream
        }
      }
      if (!s._wtClassified) {
        final needed = 1 << (s._buf[0] >> 6);
        if (s._buf.length < needed) continue; // await the full varint
        final b = Octets.withSlice(Uint8List.fromList(s._buf));
        final int ty;
        try {
          ty = b.getVarint();
        } on Object {
          continue;
        }
        // Peek only — leave bytes for the H3 frame parser / WT prefix.
        s._wtClassified = true;
        s.isWtBidi = ty == _wtBidiFrameTypeId;
      }

      if (s.isWtBidi) {
        _parseWtBidiStream(s);
        continue;
      }

      // RFC 9114 §4.1: HEADERS, then DATA, then optional trailing HEADERS.
      // DATA payloads are surfaced as they arrive (D23).
      while (!_isCancelledRequest(s.id)) {
        if (s.dataLeft > 0 || s.skipLeft > 0) {
          if (s._buf.isEmpty) break;
          final left = s.dataLeft > 0 ? s.dataLeft : s.skipLeft;
          final n = left < s._buf.length ? left : s._buf.length;
          final chunk = Uint8List.fromList(s._buf.sublist(0, n));
          s._buf.removeRange(0, n);
          if (s.dataLeft > 0) {
            s.dataLeft -= n;
            final atEnd = s.dataLeft == 0 && s._buf.isEmpty && s._fin;
            _queueStreamData(H3DataEvent(s.id, chunk, fin: atEnd), n);
          } else {
            s.skipLeft -= n;
          }
          continue;
        }
        final h = s.peekFrameHeader();
        if (h == null) break;
        final type = h.type;
        if (_isControlOnlyFrame(type) ||
            _isReservedH2Frame(type) ||
            (isServer && type == pushPromiseFrameTypeId)) {
          _connectionError(H3Error.frameUnexpected, _h3FrameUnexpected);
        }
        if (type == dataFrameTypeId) {
          if (!s.headersDelivered || s.trailersDelivered) {
            _connectionError(H3Error.frameUnexpected, _h3FrameUnexpected);
          }
          s._buf.removeRange(0, h.headerLength);
          s.dataLeft = h.length;
          if (h.length == 0 && s._buf.isEmpty && s._fin) {
            _queueStreamData(H3DataEvent(s.id, Uint8List(0), fin: true), 0);
          }
          continue;
        }
        if (type == headersFrameTypeId || type == pushPromiseFrameTypeId) {
          if (type == headersFrameTypeId && s.trailersDelivered) {
            _connectionError(H3Error.frameUnexpected, _h3FrameUnexpected);
          }
          // Larger than we advertised (RFC 9114 §4.2.2); a PUSH_PROMISE
          // also carries a push ID (at most 8 bytes).
          final limit = _ourMaxFieldSectionSize + (type == pushPromiseFrameTypeId ? 8 : 0);
          if (h.length > limit) {
            _streamError(s, _h3ExcessiveLoad);
            break;
          }
        } else {
          // Unknown frame types are skipped as they arrive (§9).
          s._buf.removeRange(0, h.headerLength);
          s.skipLeft = h.length;
          continue;
        }
        if (s._buf.length - h.headerLength < h.length) break;
        final parsed = s.tryParseFrame();
        if (parsed == null) break;
        final frame = parsed.frame;
        final atEnd = parsed.atEnd;
        if (frame is H3HeadersFrame) {
          final headers = _qpackOperation(
              () => _qpackDec.decode(frame.headerBlock, _ourMaxFieldSectionSize, streamId: s.id),
              H3Error.qpackDecompressionFailed,
              0x200);
          final isTrailer = s.headersDelivered;
          // RFC 9114 §4.1.2: a malformed request is a stream error.
          if (isServer && !_validRequestFields(headers, trailers: isTrailer)) {
            _streamError(s, _h3MessageError);
            break;
          }
          _events.add(H3HeadersEvent(s.id, headers, fin: atEnd, trailers: isTrailer));
          // §4.1: interim (1xx) responses precede the final response.
          if (!isServer && !isTrailer && _isInterimResponse(headers)) continue;
          s.headersDelivered = true;
          if (isTrailer) s.trailersDelivered = true;
        }
        // PUSH_PROMISE (client side) is not acted on.
      }
      if (_isCancelledRequest(s.id)) continue;
      if (s.isFin && s._buf.isEmpty && s.dataLeft == 0 && s.skipLeft == 0) {
        if (!s.headersDelivered) {
          // The stream ended before a request (RFC 9114 §4.1).
          if (isServer) _streamError(s, _h3RequestIncomplete);
          continue;
        }
        if (!s.finishedEmitted) {
          s.finishedEmitted = true;
          // Don't add a separate Finished event when the last emitted
          // event already carried fin=true.
          final lastCarriedFin = _events
              .where(
                (e) =>
                    e.streamId == s.id &&
                    ((e is H3HeadersEvent && e.fin) || (e is H3DataEvent && e.fin)),
              )
              .isNotEmpty;
          if (!lastCarriedFin) {
            _events.add(H3FinishedEvent(s.id));
          }
        }
      } else if (s.isFin && (s.dataLeft > 0 || s.skipLeft > 0 || s._buf.isNotEmpty)) {
        // Everything has arrived (FIN), yet a frame is incomplete: the
        // stream ended inside a frame (RFC 9114 §7.1).
        _connectionError(H3Error.frameError, _h3FrameError);
      }
    }
  }

  /// Peel the `varint(0x41) || varint(sessionId)` WEBTRANSPORT_STREAM
  /// prefix off an inbound WT bidi stream, then surface remaining
  /// payload bytes as [H3WebTransportBidiStreamEvent]s.
  void _parseWtBidiStream(_H3RequestStream s) {
    if (!s._wtPrefixParsed) {
      if (s._buf.isEmpty) return;
      final b = Octets.withSlice(Uint8List.fromList(s._buf));
      final int sid;
      try {
        b.getVarint(); // 0x41 (already classified)
        sid = b.getVarint();
      } on Object {
        return; // await the full prefix
      }
      s._buf.removeRange(0, b.off);
      s.wtSessionId = sid;
      s._wtPrefixParsed = true;
    }
    if (s._buf.isNotEmpty || (s.isFin && !s._wtFinEmitted)) {
      final data = Uint8List.fromList(s._buf);
      s._buf.clear();
      if (s.isFin) s._wtFinEmitted = true;
      _events.add(
        H3WebTransportBidiStreamEvent(
          s.id,
          s.wtSessionId!,
          data,
          fin: s.isFin,
        ),
      );
    }
  }

  /// Convenience: drive a packet from this side over to [peer] and
  /// optionally pump an ACK back. Useful in tests.
  static void pump(Connection from, Connection to) {
    var safety = 64;
    while (safety-- > 0) {
      final p = from.send(Epoch.application);
      if (p == null) break;
      to.recv(p);
    }
    safety = 64;
    while (safety-- > 0) {
      final p = to.send(Epoch.application);
      if (p == null) break;
      from.recv(p);
    }
  }
}
