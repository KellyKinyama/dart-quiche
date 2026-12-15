// Receive limits this endpoint advertises in its transport parameters
// (RFC 9000 §18.2), and the windows its flow controllers start from: the
// two must agree, or the peer stops at the advertised limit while we wait
// for a much larger window to drain before granting more.

/// initial_max_data.
const int localInitialMaxData = 1 << 20;

/// initial_max_stream_data_bidi_local, _bidi_remote and _uni.
const int localInitialMaxStreamData = 1 << 18;

/// How far the windows may grow when the peer sends faster than they
/// are granted (auto-tuning).
const int localMaxWindow = 16 * 1024 * 1024;
