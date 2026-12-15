// Regression tests for dart-quiche defect D16: recovery, pacing and the
// idle timer ran on the wall clock (DateTime.now()), which jumps when the
// system time is stepped, and tests could not drive time. They now use
// quicNow(): a monotonic clock that tests may replace via quicClock.

import 'dart:typed_data';

import 'package:dart_quiche/dart_quiche.dart';
import 'package:test/test.dart';

import '_handshake_helper.dart';

void main() {
  var fake = DateTime.utc(2000);
  setUp(() {
    fake = DateTime.utc(2000);
    quicClock = () => fake;
  });
  tearDown(resetQuicClock);

  test('RTT samples are measured on quicClock', () {
    final (:client, :server) = handshakePair();
    pump(server, client);
    pump(client, server);
    server.streamSend(1, Uint8List(100));
    final p = server.send(Epoch.application)!;
    fake = fake.add(const Duration(milliseconds: 50));
    client.recv(p);
    server.recv(client.send(Epoch.application)!);
    expect(server.recovery.rttStats.latestRtt, const Duration(milliseconds: 50));
  });

  test('the idle deadline and onTimeout() follow quicClock', () {
    final (:client, :server) = handshakePair();
    server.setLocalMaxIdleTimeout(1000);
    pump(client, server);
    expect(server.idleTimeoutDeadline(), DateTime.utc(2000).add(const Duration(seconds: 1)));
    fake = fake.add(const Duration(milliseconds: 999));
    server.onTimeout();
    expect(server.isDraining, isFalse);
    fake = fake.add(const Duration(milliseconds: 1));
    server.onTimeout();
    expect(server.isDraining, isTrue);
  });

  test('the default clock is monotonic and close to the wall clock', () {
    resetQuicClock();
    final a = quicNow();
    final b = quicNow();
    expect(b.isBefore(a), isFalse);
    expect(a.difference(DateTime.now()).abs(), lessThan(const Duration(seconds: 1)));
  });
}
