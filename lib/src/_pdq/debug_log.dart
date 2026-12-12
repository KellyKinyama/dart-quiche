/// Debug tracing of the TLS internals: off unless [quicheDebugLogging]
/// is set (it used to print unconditionally).
bool quicheDebugLogging = false;

void pdqLog(Object? message) {
  // ignore: avoid_print
  if (quicheDebugLogging) print(message);
}
