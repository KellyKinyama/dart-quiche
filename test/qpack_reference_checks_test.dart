// The D27 follow-up: the QPACK decoder accepted field sections whose
// references point outside what the encoder declared (RFC 9204 §2.2.3,
// §4.5.1.1, §4.5.1.2). Each must fail with QPACK_DECOMPRESSION_FAILED.

import 'dart:typed_data';

import 'package:dart_quiche/src/octets.dart';
import 'package:dart_quiche/src/qpack.dart';
import 'package:test/test.dart';

Uint8List _b(String s) => Uint8List.fromList(s.codeUnits);

/// A decoder with a 4096-byte table (MaxEntries 128, FullRange 256) and
/// three entries, absolute indices 0, 1, 2.
QpackDecoder _decoder() {
  final d = QpackDecoder()..setMaxCapacity(4096);
  final tmp = Uint8List(256);
  final w = Octets.withSlice(tmp);
  encodeInt(4096, 0x20, 5, w);
  for (final v in ['a', 'b', 'c']) {
    encodeInt(1, 0x40, 5, w);
    w.putBytes(_b('x'));
    encodeStr(_b(v), 0, 7, w, lowerCase: false);
  }
  d.control(Uint8List.fromList(tmp.sublist(0, w.off)));
  expect(d.insertCount, 3);
  return d;
}

Matcher get _failed => throwsA(equals(QpackError.decompressionFailed));

void main() {
  test('a valid section resolves its dynamic references', () {
    // RIC 3 (encoded 4), Base 3; indexed relative 0 (abs 2) and 2 (abs 0).
    final out = _decoder().decode(Uint8List.fromList([0x04, 0x00, 0x80, 0x82]), 1024);
    expect(out.map((h) => String.fromCharCodes(h.value)), ['c', 'a']);
  });

  test('a negative Base is rejected (§4.5.1.2)', () {
    // RIC 3, Sign 1, DeltaBase 3: Base = 3 - 3 - 1 = -1; post-base 1 would be abs 0.
    expect(() => _decoder().decode(Uint8List.fromList([0x04, 0x83, 0x11]), 1024), _failed);
  });

  test('a reference at or beyond the Required Insert Count is rejected (§2.2.3)', () {
    // RIC 1 (encoded 2), Base 1; post-base index 0 = abs 1, not below RIC.
    expect(() => _decoder().decode(Uint8List.fromList([0x02, 0x00, 0x10]), 1024), _failed);
    // Base 3 beyond RIC 1 (Sign 0, DeltaBase 2); relative 0 = abs 2.
    expect(() => _decoder().decode(Uint8List.fromList([0x02, 0x02, 0x80]), 1024), _failed);
    // Literal with a post-base name reference: abs 1 with RIC 1.
    expect(() => _decoder().decode(Uint8List.fromList([0x02, 0x00, 0x00, 0x01, 0x61]), 1024), _failed);
  });

  test('a section with Required Insert Count 0 cannot use the dynamic table', () {
    expect(() => _decoder().decode(Uint8List.fromList([0x00, 0x00, 0x80]), 1024), _failed);
  });

  test('an encoded Required Insert Count that wraps to a value <= FullRange is rejected (§4.5.1.1)', () {
    // MaxValue = 3 + 128 = 131, MaxWrapped = 0: encoded 200 gives 199 > 131,
    // and 199 <= FullRange (256) cannot have wrapped.
    expect(() => _decoder().decode(Uint8List.fromList([0xc8, 0x00]), 1024), _failed);
  });
}
