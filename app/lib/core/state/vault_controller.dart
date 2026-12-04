import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';

import '../ffi/aegis_ffi.dart';
import '../models/vault_models.dart';
import '../security/platform_security.dart';

enum VaultStatus { loading, uninitialized, locked, unlocked }

class VaultController extends ChangeNotifier {
  final AegisFfi? _ffiOverride;
  AegisFfi? _ffiInstance;
  final PlatformSecurity _security;
  final bool _isDemoMode;
  final Map<String, VaultItemPayload> _demoPayloads;

  VaultStatus _status = VaultStatus.loading;
  int? _handle;
  String? _dbPath;
  String? _exportDir;
  String? _errorMessage;
  bool _biometricsAvailable = false;
  bool _biometricsEnabled = false;
  String _searchQuery = '';
  VaultItemKind? _activeFilter;
  bool _favoritesOnly = false;
  List<ItemSummary> _items = const [];
  int _clipboardSecondsRemaining = 0;

  Timer? _idleLockTimer;
  Timer? _searchDebounce;
  static const Duration _idleTimeout = Duration(seconds: 120);
  static const Duration _searchDebounceDelay = Duration(milliseconds: 150);

  VaultController({AegisFfi? ffi, PlatformSecurity? security})
      : _ffiOverride = ffi,
        _security = security ?? PlatformSecurity(),
        _isDemoMode = false,
        _demoPayloads = const {};

  /// Headless synthetic demo controller used exclusively by automated User Manual snapshot tests.
  VaultController.demo({
    required VaultStatus initialStatus,
    List<ItemSummary> items = const [],
    Map<String, VaultItemPayload> payloads = const {},
    bool biometricsAvailable = true,
    int clipboardSecondsRemaining = 0,
    String? errorMessage,
  })  : _ffiOverride = null,
        _security = PlatformSecurity(),
        _isDemoMode = true,
        _demoPayloads = payloads,
        _status = initialStatus,
        _items = items,
        _biometricsAvailable = biometricsAvailable,
        _clipboardSecondsRemaining = clipboardSecondsRemaining,
        _errorMessage = errorMessage;

  AegisFfi get _ffi => _ffiOverride ?? (_ffiInstance ??= AegisFfi());

  VaultStatus get status => _status;
  String? get errorMessage => _errorMessage;
  bool get biometricsAvailable => _biometricsAvailable;
  bool get biometricsEnabled => _biometricsEnabled;
  String get searchQuery => _searchQuery;
  VaultItemKind? get activeFilter => _activeFilter;
  bool get favoritesOnly => _favoritesOnly;
  int get clipboardSecondsRemaining => _clipboardSecondsRemaining;

  List<ItemSummary> get filteredItems {
    final q = _searchQuery.trim().toLowerCase();
    return _items.where((item) {
      if (_favoritesOnly && !item.favorite) return false;
      if (_activeFilter != null && item.kind != _activeFilter) return false;
      if (_isDemoMode && q.isNotEmpty) {
        return item.title.toLowerCase().contains(q) ||
            item.subtitle.toLowerCase().contains(q);
      }
      return true;
    }).toList(growable: false);
  }

  Future<void> initialize() async {
    if (_isDemoMode) return;
    await _security.enableScreenCaptureProtection();
    _biometricsAvailable = await _security.isBiometricHardwareAvailable();

    final dir = await getApplicationSupportDirectory();
    final vaultFile = File('${dir.path}${Platform.pathSeparator}aegis_vault.redb');
    _dbPath = vaultFile.path;
    _exportDir = await _resolveUserExportDir(dir);

    if (await vaultFile.exists()) {
      try {
        _handle = _ffi.openVault(_dbPath!);
        _status = VaultStatus.locked;
      } catch (e) {
        _errorMessage = e.toString();
        _status = VaultStatus.uninitialized;
      }
    } else {
      _status = VaultStatus.uninitialized;
    }
    notifyListeners();
  }

  PasswordStrength evaluatePassword(String password) {
    if (_isDemoMode) {
      final score = password.length >= 16 ? 4 : (password.length >= 12 ? 3 : 1);
      return PasswordStrength(
        score: score,
        crackTimeDisplay: score >= 3 ? 'centuries' : 'minutes',
        warning: score < 3 ? 'Use a longer passphrase' : null,
        suggestions: const [],
        meetsMasterPolicy: score >= 3,
      );
    }
    final json = _ffi.evaluatePassword(password);
    return PasswordStrength.fromJson(json);
  }

  String generatePassword({
    int length = 20,
    bool lowercase = true,
    bool uppercase = true,
    bool digits = true,
    bool symbols = true,
    bool excludeAmbiguous = false,
  }) {
    if (_isDemoMode) return 'K9#mP!2xQ\$vL8@zR4wN7';
    return _ffi.generatePassword(config: {
      'length': length,
      'lowercase': lowercase,
      'uppercase': uppercase,
      'digits': digits,
      'symbols': symbols,
      'exclude_ambiguous': excludeAmbiguous,
    });
  }

  String generatePassphrase({int wordCount = 5, String separator = '-'}) {
    if (_isDemoMode) return 'glacier-lantern-cobalt-harbor-quartz';
    return _ffi.generatePassphrase(wordCount: wordCount, separator: separator);
  }

  /// Creates a new vault off the UI thread (Isolate.run) so Argon2id never freezes frames.
  Future<({String recoveryKey, String? accountSecretKey})> createVault({
    required String masterPassword,
    required bool enableAccountSecretKey,
  }) async {
    _errorMessage = null;
    final dbPath = _dbPath!;
    final nowMs = DateTime.now().millisecondsSinceEpoch;

    final Map<String, dynamic> res;
    if (_ffiOverride == null) {
      res = await Isolate.run(
        () => AegisFfi().createVault(
          dbPath: dbPath,
          masterPassword: masterPassword,
          enableAccountSecretKey: enableAccountSecretKey,
          nowMs: nowMs,
        ),
      );
    } else {
      res = _ffi.createVault(
        dbPath: dbPath,
        masterPassword: masterPassword,
        enableAccountSecretKey: enableAccountSecretKey,
        nowMs: nowMs,
      );
    }

    _handle = (res['handle'] as num).toInt();
    _status = VaultStatus.unlocked;
    _refreshSummaries();
    _resetIdleTimer();
    notifyListeners();

    return (
      recoveryKey: res['recovery_key'] as String,
      accountSecretKey: res['account_secret_key'] as String?,
    );
  }

  /// Unlocks with Master Password in a background isolate for smooth 60/120 FPS animations.
  Future<bool> unlockWithPassword(String masterPassword, {String? accountSecretKey}) async {
    if (_handle == null) return false;
    _errorMessage = null;
    final handle = _handle!;
    final nowMs = DateTime.now().millisecondsSinceEpoch;

    try {
      if (_ffiOverride == null) {
        await Isolate.run(
          () => AegisFfi().unlockWithPassword(
            handle: handle,
            masterPassword: masterPassword,
            accountSecretKey: accountSecretKey,
            nowMs: nowMs,
          ),
        );
      } else {
        _ffi.unlockWithPassword(
          handle: handle,
          masterPassword: masterPassword,
          accountSecretKey: accountSecretKey,
          nowMs: nowMs,
        );
      }
      _status = VaultStatus.unlocked;
      _refreshSummaries();
      _resetIdleTimer();
      notifyListeners();
      return true;
    } on AegisFfiException catch (e) {
      _errorMessage = e.message;
      notifyListeners();
      return false;
    }
  }

  Future<bool> enableBiometrics() async {
    if (_handle == null || _status != VaultStatus.unlocked) return false;
    final vmkHex = _ffi.exportVmkHex(_handle!);
    final ok = await _security.wrapVmkWithBiometrics(vmkHex);
    _biometricsEnabled = ok;
    notifyListeners();
    return ok;
  }

  Future<bool> unlockWithBiometrics() async {
    if (_handle == null) return false;
    _errorMessage = null;
    final vmkHex = await _security.authenticateAndUnwrapVmk();
    if (vmkHex == null || vmkHex.isEmpty) {
      _errorMessage = 'Biometric authentication cancelled or requires Master Password.';
      notifyListeners();
      return false;
    }
    try {
      _ffi.unlockWithBiometricVmk(
        handle: _handle!,
        vmkHex: vmkHex,
        nowMs: DateTime.now().millisecondsSinceEpoch,
      );
      _status = VaultStatus.unlocked;
      _refreshSummaries();
      _resetIdleTimer();
      notifyListeners();
      return true;
    } on AegisFfiException catch (e) {
      _errorMessage = e.message;
      notifyListeners();
      return false;
    }
  }

  void lock() {
    _idleLockTimer?.cancel();
    _searchDebounce?.cancel();
    if (!_isDemoMode && _handle != null) {
      _ffi.lockVault(_handle!);
    }
    _items = const [];
    _status = VaultStatus.locked;
    notifyListeners();
  }

  /// Recovers the vault using the offline Emergency Recovery Key (`RK1-...`),
  /// offloaded to a background isolate so Argon2id re-keying stays non-blocking.
  Future<String> recoverWithRecoveryKey({
    required String recoveryKey,
    required String newMasterPassword,
  }) async {
    if (_handle == null) {
      throw const AegisFfiException('No vault is currently open.');
    }
    _errorMessage = null;
    final handle = _handle!;
    final trimmedKey = recoveryKey.trim();
    final nowMs = DateTime.now().millisecondsSinceEpoch;

    final String nextRecoveryKey;
    if (_ffiOverride == null) {
      nextRecoveryKey = await Isolate.run(
        () => AegisFfi().recoverVault(
          handle: handle,
          recoveryKey: trimmedKey,
          newMasterPassword: newMasterPassword,
          nowMs: nowMs,
        ),
      );
    } else {
      nextRecoveryKey = _ffi.recoverVault(
        handle: handle,
        recoveryKey: trimmedKey,
        newMasterPassword: newMasterPassword,
        nowMs: nowMs,
      );
    }

    await _security.clearBiometricWrap();
    _biometricsEnabled = false;
    _status = VaultStatus.unlocked;
    _refreshSummaries();
    _resetIdleTimer();
    notifyListeners();
    return nextRecoveryKey;
  }

  /// Exports all active accounts into an AES-256 password-protected `.csv.zip` or `.xlsx.zip`
  /// off the main UI isolate. Zero plaintext temp files ever touch disk.
  Future<({int count, String outputPath})> exportProtectedArchive({
    required String masterPassword,
    String? accountSecretKey,
    required String exportPassword,
    required String format,
  }) async {
    if (_isDemoMode) {
      return (
        count: _items.length,
        outputPath: 'C:\\Users\\Demo\\AppData\\Roaming\\aegis_vault\\exports\\aegis-export.$format.zip',
      );
    }
    if (_handle == null) {
      throw const AegisFfiException('Vault must be unlocked before exporting.');
    }

    final exportFolder = Directory(_exportDir ?? Directory.systemTemp.path);
    if (!await exportFolder.exists()) {
      await exportFolder.create(recursive: true);
    }

    final stamp = DateTime.now()
        .toIso8601String()
        .replaceAll(':', '')
        .replaceAll('-', '')
        .split('.')
        .first;
    final ext = format == 'csv' ? 'csv.zip' : 'xlsx';
    final outputPath = '${exportFolder.path}${Platform.pathSeparator}aegis-export-$stamp.$ext';
    final handle = _handle!;
    final nowMs = DateTime.now().millisecondsSinceEpoch;

    final Map<String, dynamic> res;
    if (_ffiOverride == null) {
      res = await Isolate.run(
        () => AegisFfi().exportProtectedArchive(
          handle: handle,
          masterPassword: masterPassword,
          accountSecretKey: accountSecretKey,
          exportPassword: exportPassword,
          format: format,
          outputPath: outputPath,
          nowMs: nowMs,
        ),
      );
    } else {
      res = _ffi.exportProtectedArchive(
        handle: handle,
        masterPassword: masterPassword,
        accountSecretKey: accountSecretKey,
        exportPassword: exportPassword,
        format: format,
        outputPath: outputPath,
        nowMs: nowMs,
      );
    }

    _resetIdleTimer();
    return (
      count: (res['exported_count'] as num).toInt(),
      outputPath: res['output_path'] as String,
    );
  }

  /// Permanently erases the local encrypted vault file so the user can start fresh
  /// if BOTH the Master Password and Emergency Recovery Key were lost.
  Future<void> resetAndEraseLocalVault() async {
    _idleLockTimer?.cancel();
    _searchDebounce?.cancel();
    if (!_isDemoMode && _handle != null) {
      _ffi.closeVault(_handle!);
      _handle = null;
    }
    await _security.clearBiometricWrap();
    _biometricsEnabled = false;
    _items = const [];
    _errorMessage = null;

    if (_dbPath != null) {
      final file = File(_dbPath!);
      if (await file.exists()) {
        await file.delete();
      }
    }
    _status = VaultStatus.uninitialized;
    notifyListeners();
  }

  void setSearchQuery(String query) {
    _searchQuery = query;
    _searchDebounce?.cancel();
    if (_isDemoMode) {
      notifyListeners();
      return;
    }
    _searchDebounce = Timer(_searchDebounceDelay, () {
      _refreshSummaries();
      _resetIdleTimer();
      notifyListeners();
    });
  }

  void setFilter({VaultItemKind? kind, bool? favoritesOnly}) {
    _activeFilter = kind;
    if (favoritesOnly != null) _favoritesOnly = favoritesOnly;
    _resetIdleTimer();
    notifyListeners();
  }

  Future<String> saveItem(VaultItemPayload payload, {String? itemId}) async {
    final id = _ffi.upsertItem(
      handle: _handle!,
      itemId: itemId,
      payload: payload.toJson(),
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    _refreshSummaries();
    _resetIdleTimer();
    notifyListeners();
    return id;
  }

  VaultItemPayload decryptItem(String itemId) {
    if (_isDemoMode) {
      return _demoPayloads[itemId] ??
          const VaultItemPayload(
            title: 'Demo Account',
            kind: VaultItemKind.login,
            login: LoginFields(username: 'demo@example.com', password: 'Demo!Password99'),
          );
    }
    _resetIdleTimer();
    final json = _ffi.getItem(
      handle: _handle!,
      itemId: itemId,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    return VaultItemPayload.fromJson(json);
  }

  void deleteItem(String itemId) {
    if (_isDemoMode) return;
    _ffi.deleteItem(
      handle: _handle!,
      itemId: itemId,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    _refreshSummaries();
    _resetIdleTimer();
    notifyListeners();
  }

  PasswordHealthReport analyzeHealth() {
    if (_isDemoMode) {
      return const PasswordHealthReport(
        totalLogins: 4,
        weakItemIds: ['demo-weak'],
        reusedGroups: [],
      );
    }
    _resetIdleTimer();
    final json = _ffi.analyzeHealth(
      handle: _handle!,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    return PasswordHealthReport.fromJson(json);
  }

  Future<void> copySecret(String secret) async {
    if (_isDemoMode) return;
    _resetIdleTimer();
    await _security.copySensitiveSecret(
      secret,
      clearAfterSeconds: 25,
      onCountdownTick: (remaining) {
        _clipboardSecondsRemaining = remaining;
        notifyListeners();
      },
    );
  }

  Future<String> _resolveUserExportDir(Directory fallbackDir) async {
    try {
      if (Platform.isWindows || Platform.isMacOS || Platform.isLinux) {
        final downloads = await getDownloadsDirectory();
        if (downloads != null) {
          return '${downloads.path}${Platform.pathSeparator}AegisVault';
        }
      } else if (Platform.isAndroid) {
        final publicDownload = Directory('/storage/emulated/0/Download/AegisVault');
        try {
          if (!await publicDownload.exists()) {
            await publicDownload.create(recursive: true);
          }
          return publicDownload.path;
        } catch (_) {
          final extDir = await getExternalStorageDirectory();
          if (extDir != null) {
            return '${extDir.path}${Platform.pathSeparator}Exports';
          }
        }
      } else if (Platform.isIOS) {
        final docs = await getApplicationDocumentsDirectory();
        return '${docs.path}${Platform.pathSeparator}Exports';
      }
    } catch (_) {
      // Fall back cleanly if OS directory lookup fails.
    }
    return '${fallbackDir.path}${Platform.pathSeparator}exports';
  }

  void _refreshSummaries() {
    if (_isDemoMode || _handle == null || _status != VaultStatus.unlocked) return;
    final raw = _ffi.searchItems(
      handle: _handle!,
      query: _searchQuery,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    _items = raw.map(ItemSummary.fromJson).toList(growable: false);
  }

  void _resetIdleTimer() {
    _idleLockTimer?.cancel();
    if (!_isDemoMode && _status == VaultStatus.unlocked) {
      _idleLockTimer = Timer(_idleTimeout, lock);
    }
  }

  @override
  void dispose() {
    _idleLockTimer?.cancel();
    _searchDebounce?.cancel();
    _security.dispose();
    if (!_isDemoMode && _handle != null) {
      _ffi.closeVault(_handle!);
    }
    super.dispose();
  }
}
