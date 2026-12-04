import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path_provider/path_provider.dart';

import '../ffi/aegis_ffi.dart';
import '../models/vault_models.dart';
import '../security/platform_security.dart';

enum VaultStatus { loading, uninitialized, locked, unlocked }

class VaultController extends ChangeNotifier {
  final AegisFfi _ffi;
  final PlatformSecurity _security;

  VaultStatus _status = VaultStatus.loading;
  int? _handle;
  String? _dbPath;
  String? _errorMessage;
  bool _biometricsAvailable = false;
  bool _biometricsEnabled = false;
  String _searchQuery = '';
  VaultItemKind? _activeFilter;
  bool _favoritesOnly = false;
  List<ItemSummary> _items = const [];
  int _clipboardSecondsRemaining = 0;

  Timer? _idleLockTimer;
  static const Duration _idleTimeout = Duration(seconds: 120);

  VaultController({AegisFfi? ffi, PlatformSecurity? security})
      : _ffi = ffi ?? AegisFfi(),
        _security = security ?? PlatformSecurity();

  VaultStatus get status => _status;
  String? get errorMessage => _errorMessage;
  bool get biometricsAvailable => _biometricsAvailable;
  bool get biometricsEnabled => _biometricsEnabled;
  String get searchQuery => _searchQuery;
  VaultItemKind? get activeFilter => _activeFilter;
  bool get favoritesOnly => _favoritesOnly;
  int get clipboardSecondsRemaining => _clipboardSecondsRemaining;

  List<ItemSummary> get filteredItems {
    return _items.where((item) {
      if (_favoritesOnly && !item.favorite) return false;
      if (_activeFilter != null && item.kind != _activeFilter) return false;
      return true;
    }).toList(growable: false);
  }

  Future<void> initialize() async {
    await _security.enableScreenCaptureProtection();
    _biometricsAvailable = await _security.isBiometricHardwareAvailable();

    final dir = await getApplicationSupportDirectory();
    final vaultFile = File('${dir.path}${Platform.pathSeparator}aegis_vault.redb');
    _dbPath = vaultFile.path;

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
    return _ffi.generatePassphrase(wordCount: wordCount, separator: separator);
  }

  /// Creates a new vault and returns `{ recoveryKey, accountSecretKey }`.
  Future<({String recoveryKey, String? accountSecretKey})> createVault({
    required String masterPassword,
    required bool enableAccountSecretKey,
  }) async {
    _errorMessage = null;
    final res = _ffi.createVault(
      dbPath: _dbPath!,
      masterPassword: masterPassword,
      enableAccountSecretKey: enableAccountSecretKey,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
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

  Future<bool> unlockWithPassword(String masterPassword, {String? accountSecretKey}) async {
    if (_handle == null) return false;
    _errorMessage = null;
    try {
      _ffi.unlockWithPassword(
        handle: _handle!,
        masterPassword: masterPassword,
        accountSecretKey: accountSecretKey,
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
    if (_handle != null) {
      _ffi.lockVault(_handle!);
    }
    _items = const [];
    _status = VaultStatus.locked;
    notifyListeners();
  }

  /// Recovers the vault using the offline Emergency Recovery Key (`RK1-...`),
  /// rotates the Master Password without losing any accounts, and returns the new Recovery Key.
  Future<String> recoverWithRecoveryKey({
    required String recoveryKey,
    required String newMasterPassword,
  }) async {
    if (_handle == null) {
      throw const AegisFfiException('No vault is currently open.');
    }
    _errorMessage = null;
    final nextRecoveryKey = _ffi.recoverVault(
      handle: _handle!,
      recoveryKey: recoveryKey.trim(),
      newMasterPassword: newMasterPassword,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    await _security.clearBiometricWrap();
    _biometricsEnabled = false;
    _status = VaultStatus.unlocked;
    _refreshSummaries();
    _resetIdleTimer();
    notifyListeners();
    return nextRecoveryKey;
  }

  /// Permanently erases the local encrypted vault file so the user can start fresh
  /// if BOTH the Master Password and Emergency Recovery Key were lost.
  Future<void> resetAndEraseLocalVault() async {
    _idleLockTimer?.cancel();
    if (_handle != null) {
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
    _refreshSummaries();
    _resetIdleTimer();
    notifyListeners();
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
    _resetIdleTimer();
    final json = _ffi.getItem(
      handle: _handle!,
      itemId: itemId,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    return VaultItemPayload.fromJson(json);
  }

  void deleteItem(String itemId) {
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
    _resetIdleTimer();
    final json = _ffi.analyzeHealth(
      handle: _handle!,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    return PasswordHealthReport.fromJson(json);
  }

  Future<void> copySecret(String secret) async {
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

  void _refreshSummaries() {
    if (_handle == null || _status != VaultStatus.unlocked) return;
    final raw = _ffi.searchItems(
      handle: _handle!,
      query: _searchQuery,
      nowMs: DateTime.now().millisecondsSinceEpoch,
    );
    _items = raw.map(ItemSummary.fromJson).toList(growable: false);
  }

  void _resetIdleTimer() {
    _idleLockTimer?.cancel();
    if (_status == VaultStatus.unlocked) {
      _idleLockTimer = Timer(_idleTimeout, lock);
    }
  }

  @override
  void dispose() {
    _idleLockTimer?.cancel();
    _security.dispose();
    if (_handle != null) {
      _ffi.closeVault(_handle!);
    }
    super.dispose();
  }
}
