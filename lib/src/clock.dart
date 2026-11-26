/// Monotonic time for QUIC timers (RFC 9002 recovery, pacing, idle
/// timeout).
///
/// `DateTime.now()` is the wall clock: it jumps when the system time is
/// stepped (NTP, manual changes, VM resume), which yields zero or negative
/// RTT samples or fires every timer at once. [quicNow] is a wall-clock
/// anchor taken once plus a monotonic [Stopwatch], so it never jumps.
/// Embedders should compare the connection's deadlines
/// (`recovery.lossDetectionTimer`, `idleTimeoutDeadline()`) with
/// [quicNow], not `DateTime.now()`.
library;

final Stopwatch _elapsed = Stopwatch()..start();
final DateTime _anchor = DateTime.now();

DateTime _monotonic() => _anchor.add(_elapsed.elapsed);

/// The clock behind [quicNow]. Tests may replace it to drive time
/// explicitly; restore it with [resetQuicClock].
DateTime Function() quicClock = _monotonic;

/// Restores the default monotonic [quicClock].
void resetQuicClock() => quicClock = _monotonic;

/// The current time for QUIC timers.
DateTime quicNow() => quicClock();
