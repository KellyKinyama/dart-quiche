// The operating system's trusted root certificates, as a [TrustStore] for
// certificate-chain validation of QUIC servers.

import 'dart:convert';
import 'dart:io';

import 'cert_chain.dart';

TrustStore? _cached;
var _loaded = false;

/// The operating system's trusted roots, or `null` where they can't be
/// read (iOS, web, a system without a CA bundle). Loaded once.
///
/// * `SSL_CERT_FILE` / `SSL_CERT_DIR`, when set (as OpenSSL honours them).
/// * Linux, BSD, macOS: the system PEM bundle (`/etc/ssl/certs/
///   ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
///   `/etc/ssl/cert.pem`, ...), else the PEM files in `/etc/ssl/certs`.
/// * Android: the files in `/system/etc/security/cacerts` (and the
///   updatable Conscrypt copy).
/// * Windows: the machine and user `Root` and `AuthRoot` stores, read
///   through PowerShell.
///
/// Certificates the validator can't parse are skipped. On Windows this
/// blocks while PowerShell runs (about a second or two):
/// [loadSystemTrustStoreAsync] doesn't.
TrustStore? loadSystemTrustStore() {
  if (_loaded) return _cached;
  final store = TrustStore();
  try {
    _load(store, windows: _windowsSync);
  } on Object {
    // Unreadable store: fall through with what was loaded.
  }
  return _done(store);
}

/// [loadSystemTrustStore] without blocking on Windows' PowerShell.
Future<TrustStore?> loadSystemTrustStoreAsync() async {
  if (_loaded) return _cached;
  final store = TrustStore();
  String? windows;
  try {
    if (Platform.isWindows && !_fromEnv(store)) {
      final r = await Process.run('powershell', _psArgs);
      windows = r.exitCode == 0 ? '${r.stdout}' : '';
    }
    if (_loaded) return _cached;
    _load(store, windows: () => windows ?? '');
  } on Object {
    // Unreadable store: fall through with what was loaded.
  }
  return _done(store);
}

TrustStore? _done(TrustStore store) {
  _loaded = true;
  return _cached = store.length > 0 ? store : null;
}

const _bundles = [
  '/etc/ssl/certs/ca-certificates.crt', // Debian, Ubuntu, Arch, Gentoo
  '/etc/pki/tls/certs/ca-bundle.crt', // Fedora, RHEL
  '/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem', // RHEL 7+
  '/etc/ssl/ca-bundle.pem', // openSUSE
  '/etc/ssl/cert.pem', // macOS, Alpine, BSD
  '/usr/local/etc/ssl/cert.pem', // FreeBSD
];

const _dirs = [
  '/apex/com.android.conscrypt/cacerts', // Android 14+
  '/system/etc/security/cacerts', // Android
  '/etc/ssl/certs',
];

/// Adds `SSL_CERT_FILE` and `SSL_CERT_DIR`; true when they gave any.
bool _fromEnv(TrustStore store) {
  final env = Platform.environment;
  final file = env['SSL_CERT_FILE'];
  final dir = env['SSL_CERT_DIR'];
  if (file != null) _addFile(store, file);
  if (dir != null) {
    for (final d in dir.split(Platform.isWindows ? ';' : ':')) {
      _addDir(store, d);
    }
  }
  return store.length > 0;
}

void _load(TrustStore store, {required String Function() windows}) {
  if (store.length > 0 || _fromEnv(store)) return;
  if (Platform.isWindows) return _addBase64Lines(store, windows());
  if (Platform.isIOS) return;
  if (!Platform.isAndroid) {
    for (final b in _bundles) {
      if (_addFile(store, b) > 0) return;
    }
  }
  for (final d in _dirs) {
    if (_addDir(store, d) > 0) return;
  }
}

int _addFile(TrustStore store, String path) {
  final f = File(path);
  if (!f.existsSync()) return 0;
  return store.addPem(f.readAsStringSync(), skipInvalid: true);
}

int _addDir(TrustStore store, String path) {
  final d = Directory(path);
  if (!d.existsSync()) return 0;
  var n = 0;
  for (final e in d.listSync(followLinks: true)) {
    if (e is! File) continue;
    try {
      n += store.addPem(e.readAsStringSync(), skipInvalid: true);
    } on Object {
      // A binary or unreadable file.
    }
  }
  return n;
}

const _psScript =
    r'Get-ChildItem Cert:\LocalMachine\Root, '
    r'Cert:\LocalMachine\AuthRoot, Cert:\CurrentUser\Root '
    '-ErrorAction SilentlyContinue | '
    'ForEach-Object { [Convert]::ToBase64String(\$_.RawData) }';
const _psArgs = ['-NoProfile', '-NonInteractive', '-Command', _psScript];

String _windowsSync() {
  final r = Process.runSync('powershell', _psArgs);
  return r.exitCode == 0 ? '${r.stdout}' : '';
}

void _addBase64Lines(TrustStore store, String lines) {
  for (final line in const LineSplitter().convert(lines)) {
    final b64 = line.trim();
    if (b64.isEmpty) continue;
    try {
      store.addDer(base64.decode(b64));
    } on Object {
      // Not a certificate the validator handles.
    }
  }
}
