import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _FreeStringNative = ffi.Void Function(ffi.Pointer<Utf8>);
typedef _FreeStringDart = void Function(ffi.Pointer<Utf8>);

typedef _CreateVaultNative = ffi.Pointer<Utf8> Function(
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Bool,
  ffi.Int64,
);
typedef _CreateVaultDart = ffi.Pointer<Utf8> Function(
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  bool,
  int,
);

typedef _OpenVaultNative = ffi.Pointer<Utf8> Function(ffi.Pointer<Utf8>);
typedef _OpenVaultDart = ffi.Pointer<Utf8> Function(ffi.Pointer<Utf8>);

typedef _UnlockPasswordNative = ffi.Pointer<Utf8> Function(
  ffi.Uint64,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Int64,
);
typedef _UnlockPasswordDart = ffi.Pointer<Utf8> Function(
  int,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  int,
);

typedef _UnlockBioNative = ffi.Pointer<Utf8> Function(
  ffi.Uint64,
  ffi.Pointer<Utf8>,
  ffi.Int64,
);
typedef _UnlockBioDart = ffi.Pointer<Utf8> Function(
  int,
  ffi.Pointer<Utf8>,
  int,
);

typedef _HandleOnlyNative = ffi.Pointer<Utf8> Function(ffi.Uint64);
typedef _HandleOnlyDart = ffi.Pointer<Utf8> Function(int);

typedef _HandleAndTimeNative = ffi.Pointer<Utf8> Function(ffi.Uint64, ffi.Int64);
typedef _HandleAndTimeDart = ffi.Pointer<Utf8> Function(int, int);

typedef _UpsertItemNative = ffi.Pointer<Utf8> Function(
  ffi.Uint64,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Int64,
);
typedef _UpsertItemDart = ffi.Pointer<Utf8> Function(
  int,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  int,
);

typedef _HandleStrTimeNative = ffi.Pointer<Utf8> Function(
  ffi.Uint64,
  ffi.Pointer<Utf8>,
  ffi.Int64,
);
typedef _HandleStrTimeDart = ffi.Pointer<Utf8> Function(
  int,
  ffi.Pointer<Utf8>,
  int,
);

typedef _SingleStrNative = ffi.Pointer<Utf8> Function(ffi.Pointer<Utf8>);
typedef _SingleStrDart = ffi.Pointer<Utf8> Function(ffi.Pointer<Utf8>);

typedef _GenPassphraseNative = ffi.Pointer<Utf8> Function(
  ffi.Size,
  ffi.Pointer<Utf8>,
);
typedef _GenPassphraseDart = ffi.Pointer<Utf8> Function(
  int,
  ffi.Pointer<Utf8>,
);

typedef _CloseNative = ffi.Void Function(ffi.Uint64);
typedef _CloseDart = void Function(int);

typedef _RecoverNative = ffi.Pointer<Utf8> Function(
  ffi.Uint64,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Int64,
);
typedef _RecoverDart = ffi.Pointer<Utf8> Function(
  int,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  int,
);

typedef _ExportProtectedNative = ffi.Pointer<Utf8> Function(
  ffi.Uint64,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Int64,
);
typedef _ExportProtectedDart = ffi.Pointer<Utf8> Function(
  int,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  ffi.Pointer<Utf8>,
  int,
);

class AegisFfiException implements Exception {
  final String message;
  const AegisFfiException(this.message);

  @override
  String toString() => message;
}

/// Safe Dart FFI wrapper around the Rust `vault_ffi` cryptographic & storage engine.
/// Every returned C string is scrubbed and freed immediately via `aegis_free_string`.
class AegisFfi {
  late final ffi.DynamicLibrary _lib;

  late final _FreeStringDart _freeString;
  late final _CreateVaultDart _createVault;
  late final _OpenVaultDart _openVault;
  late final _UnlockPasswordDart _unlockPassword;
  late final _UnlockBioDart _unlockBiometric;
  late final _HandleOnlyDart _exportVmkHex;
  late final _HandleOnlyDart _lockVault;
  late final _UpsertItemDart _upsertItem;
  late final _HandleStrTimeDart _getItem;
  late final _HandleStrTimeDart _deleteItem;
  late final _HandleStrTimeDart _searchItems;
  late final _HandleAndTimeDart _healthReport;
  late final _HandleAndTimeDart _exportBackup;
  late final _ExportProtectedDart _exportProtected;
  late final _RecoverDart _recoverVault;
  late final _SingleStrDart _generatePassword;
  late final _GenPassphraseDart _generatePassphrase;
  late final _SingleStrDart _evaluatePassword;
  late final _CloseDart _closeVault;

  AegisFfi({ffi.DynamicLibrary? library}) {
    _lib = library ?? _openNativeLibrary();

    _freeString = _lib.lookupFunction<_FreeStringNative, _FreeStringDart>('aegis_free_string');
    _createVault = _lib.lookupFunction<_CreateVaultNative, _CreateVaultDart>('aegis_vault_create');
    _openVault = _lib.lookupFunction<_OpenVaultNative, _OpenVaultDart>('aegis_vault_open');
    _unlockPassword =
        _lib.lookupFunction<_UnlockPasswordNative, _UnlockPasswordDart>('aegis_vault_unlock_password');
    _unlockBiometric =
        _lib.lookupFunction<_UnlockBioNative, _UnlockBioDart>('aegis_vault_unlock_biometric');
    _exportVmkHex =
        _lib.lookupFunction<_HandleOnlyNative, _HandleOnlyDart>('aegis_vault_export_vmk_hex');
    _lockVault = _lib.lookupFunction<_HandleOnlyNative, _HandleOnlyDart>('aegis_vault_lock');
    _upsertItem =
        _lib.lookupFunction<_UpsertItemNative, _UpsertItemDart>('aegis_vault_upsert_item');
    _getItem = _lib.lookupFunction<_HandleStrTimeNative, _HandleStrTimeDart>('aegis_vault_get_item');
    _deleteItem =
        _lib.lookupFunction<_HandleStrTimeNative, _HandleStrTimeDart>('aegis_vault_delete_item');
    _searchItems =
        _lib.lookupFunction<_HandleStrTimeNative, _HandleStrTimeDart>('aegis_vault_search');
    _healthReport =
        _lib.lookupFunction<_HandleAndTimeNative, _HandleAndTimeDart>('aegis_vault_health');
    _exportBackup =
        _lib.lookupFunction<_HandleAndTimeNative, _HandleAndTimeDart>('aegis_vault_export_backup');
    _exportProtected = _lib.lookupFunction<_ExportProtectedNative, _ExportProtectedDart>(
      'aegis_vault_export_protected',
    );
    _recoverVault = _lib.lookupFunction<_RecoverNative, _RecoverDart>('aegis_vault_recover');
    _generatePassword =
        _lib.lookupFunction<_SingleStrNative, _SingleStrDart>('aegis_generate_password');
    _generatePassphrase =
        _lib.lookupFunction<_GenPassphraseNative, _GenPassphraseDart>('aegis_generate_passphrase');
    _evaluatePassword =
        _lib.lookupFunction<_SingleStrNative, _SingleStrDart>('aegis_evaluate_password');
    _closeVault = _lib.lookupFunction<_CloseNative, _CloseDart>('aegis_vault_close');
  }

  static ffi.DynamicLibrary _openNativeLibrary() {
    if (Platform.isWindows) {
      return ffi.DynamicLibrary.open('vault_ffi.dll');
    }
    if (Platform.isAndroid) {
      return ffi.DynamicLibrary.open('libvault_ffi.so');
    }
    if (Platform.isIOS || Platform.isMacOS) {
      return ffi.DynamicLibrary.process();
    }
    return ffi.DynamicLibrary.open('libvault_ffi.so');
  }

  dynamic _consumeJson(ffi.Pointer<Utf8> ptr) {
    if (ptr == ffi.nullptr) {
      throw const AegisFfiException('Null response from native vault core');
    }
    try {
      final raw = ptr.toDartString();
      final decoded = jsonDecode(raw) as Map<String, dynamic>;
      if (decoded['ok'] == true) {
        return decoded['data'];
      }
      throw AegisFfiException(decoded['error']?.toString() ?? 'Unknown vault error');
    } finally {
      _freeString(ptr);
    }
  }

  Map<String, dynamic> createVault({
    required String dbPath,
    required String masterPassword,
    required bool enableAccountSecretKey,
    required int nowMs,
  }) {
    final pPath = dbPath.toNativeUtf8();
    final pPass = masterPassword.toNativeUtf8();
    try {
      return _consumeJson(_createVault(pPath, pPass, enableAccountSecretKey, nowMs))
          as Map<String, dynamic>;
    } finally {
      calloc.free(pPath);
      calloc.free(pPass);
    }
  }

  int openVault(String dbPath) {
    final pPath = dbPath.toNativeUtf8();
    try {
      final data = _consumeJson(_openVault(pPath)) as Map<String, dynamic>;
      return (data['handle'] as num).toInt();
    } finally {
      calloc.free(pPath);
    }
  }

  void unlockWithPassword({
    required int handle,
    required String masterPassword,
    String? accountSecretKey,
    required int nowMs,
  }) {
    final pPass = masterPassword.toNativeUtf8();
    final pSk = accountSecretKey != null && accountSecretKey.isNotEmpty
        ? accountSecretKey.toNativeUtf8()
        : ffi.nullptr;
    try {
      _consumeJson(_unlockPassword(handle, pPass, pSk, nowMs));
    } finally {
      calloc.free(pPass);
      if (pSk != ffi.nullptr) calloc.free(pSk);
    }
  }

  void unlockWithBiometricVmk({
    required int handle,
    required String vmkHex,
    required int nowMs,
  }) {
    final pVmk = vmkHex.toNativeUtf8();
    try {
      _consumeJson(_unlockBiometric(handle, pVmk, nowMs));
    } finally {
      calloc.free(pVmk);
    }
  }

  String exportVmkHex(int handle) {
    final data = _consumeJson(_exportVmkHex(handle)) as Map<String, dynamic>;
    return data['vmk_hex'] as String;
  }

  void lockVault(int handle) {
    _consumeJson(_lockVault(handle));
  }

  String upsertItem({
    required int handle,
    String? itemId,
    required Map<String, dynamic> payload,
    required int nowMs,
  }) {
    final pId = itemId != null ? itemId.toNativeUtf8() : ffi.nullptr;
    final pPayload = jsonEncode(payload).toNativeUtf8();
    try {
      final data = _consumeJson(_upsertItem(handle, pId, pPayload, nowMs)) as Map<String, dynamic>;
      return data['item_id'] as String;
    } finally {
      if (pId != ffi.nullptr) calloc.free(pId);
      calloc.free(pPayload);
    }
  }

  Map<String, dynamic> getItem({
    required int handle,
    required String itemId,
    required int nowMs,
  }) {
    final pId = itemId.toNativeUtf8();
    try {
      return _consumeJson(_getItem(handle, pId, nowMs)) as Map<String, dynamic>;
    } finally {
      calloc.free(pId);
    }
  }

  void deleteItem({
    required int handle,
    required String itemId,
    required int nowMs,
  }) {
    final pId = itemId.toNativeUtf8();
    try {
      _consumeJson(_deleteItem(handle, pId, nowMs));
    } finally {
      calloc.free(pId);
    }
  }

  List<Map<String, dynamic>> searchItems({
    required int handle,
    required String query,
    required int nowMs,
  }) {
    final pQuery = query.toNativeUtf8();
    try {
      final list = _consumeJson(_searchItems(handle, pQuery, nowMs)) as List<dynamic>;
      return list.cast<Map<String, dynamic>>();
    } finally {
      calloc.free(pQuery);
    }
  }

  Map<String, dynamic> analyzeHealth({
    required int handle,
    required int nowMs,
  }) {
    return _consumeJson(_healthReport(handle, nowMs)) as Map<String, dynamic>;
  }

  Map<String, dynamic> exportEncryptedBackup({
    required int handle,
    required int nowMs,
  }) {
    return _consumeJson(_exportBackup(handle, nowMs)) as Map<String, dynamic>;
  }

  Map<String, dynamic> exportProtectedArchive({
    required int handle,
    required String masterPassword,
    String? accountSecretKey,
    required String exportPassword,
    required String format,
    required String outputPath,
    required int nowMs,
  }) {
    final pMaster = masterPassword.toNativeUtf8();
    final pSk = accountSecretKey != null && accountSecretKey.isNotEmpty
        ? accountSecretKey.toNativeUtf8()
        : ffi.nullptr;
    final pExportPw = exportPassword.toNativeUtf8();
    final pFmt = format.toNativeUtf8();
    final pOut = outputPath.toNativeUtf8();
    try {
      return _consumeJson(
        _exportProtected(handle, pMaster, pSk, pExportPw, pFmt, pOut, nowMs),
      ) as Map<String, dynamic>;
    } finally {
      calloc.free(pMaster);
      if (pSk != ffi.nullptr) calloc.free(pSk);
      calloc.free(pExportPw);
      calloc.free(pFmt);
      calloc.free(pOut);
    }
  }

  String recoverVault({
    required int handle,
    required String recoveryKey,
    required String newMasterPassword,
    required int nowMs,
  }) {
    final pRk = recoveryKey.toNativeUtf8();
    final pPass = newMasterPassword.toNativeUtf8();
    try {
      final data = _consumeJson(_recoverVault(handle, pRk, pPass, nowMs)) as Map<String, dynamic>;
      return data['recovery_key'] as String;
    } finally {
      calloc.free(pRk);
      calloc.free(pPass);
    }
  }

  String generatePassword({Map<String, dynamic>? config}) {
    final pCfg = config != null ? jsonEncode(config).toNativeUtf8() : ffi.nullptr;
    try {
      final data = _consumeJson(_generatePassword(pCfg)) as Map<String, dynamic>;
      return data['password'] as String;
    } finally {
      if (pCfg != ffi.nullptr) calloc.free(pCfg);
    }
  }

  String generatePassphrase({int wordCount = 5, String separator = '-'}) {
    final pSep = separator.toNativeUtf8();
    try {
      final data = _consumeJson(_generatePassphrase(wordCount, pSep)) as Map<String, dynamic>;
      return data['passphrase'] as String;
    } finally {
      calloc.free(pSep);
    }
  }

  Map<String, dynamic> evaluatePassword(String password) {
    final pPass = password.toNativeUtf8();
    try {
      return _consumeJson(_evaluatePassword(pPass)) as Map<String, dynamic>;
    } finally {
      calloc.free(pPass);
    }
  }

  void closeVault(int handle) {
    _closeVault(handle);
  }
}
