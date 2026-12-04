import 'dart:ffi' as ffi;
import 'dart:io';

import 'package:aegis_vault/core/ffi/aegis_ffi.dart';
import 'package:aegis_vault/core/models/vault_models.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  final dllPath = File(
    '${Directory.current.parent.path}${Platform.pathSeparator}core'
    '${Platform.pathSeparator}target${Platform.pathSeparator}release'
    '${Platform.pathSeparator}vault_ffi.dll',
  ).path;

  test('Dart <-> Rust FFI end-to-end encrypted vault lifecycle', () {
    expect(File(dllPath).existsSync(), isTrue,
        reason: 'Expected compiled Rust vault_ffi.dll at $dllPath');

    final aegis = AegisFfi(library: ffi.DynamicLibrary.open(dllPath));
    final tempDir = Directory.systemTemp.createTempSync('aegis_dart_ffi_test_');
    final dbPath = '${tempDir.path}${Platform.pathSeparator}vault.redb';
    final now = DateTime.now().millisecondsSinceEpoch;

    try {
      // 1. CSPRNG password & passphrase generators
      final generated = aegis.generatePassword(config: {
        'length': 24,
        'lowercase': true,
        'uppercase': true,
        'digits': true,
        'symbols': true,
        'exclude_ambiguous': true,
      });
      expect(generated.length, 24);

      final passphrase = aegis.generatePassphrase(wordCount: 5, separator: '-');
      expect(passphrase.split('-').length, 5);

      // 2. Weak Master Password rejected by policy
      expect(
        () => aegis.createVault(
          dbPath: dbPath,
          masterPassword: 'password123',
          enableAccountSecretKey: false,
          nowMs: now,
        ),
        throwsA(isA<AegisFfiException>()),
      );

      // 3. Create encrypted vault with strong passphrase + Account Secret Key
      final created = aegis.createVault(
        dbPath: dbPath,
        masterPassword: passphrase,
        enableAccountSecretKey: true,
        nowMs: now,
      );
      final handle = (created['handle'] as num).toInt();
      final secretKey = created['account_secret_key'] as String;
      expect((created['recovery_key'] as String).startsWith('RK1-'), isTrue);
      expect(secretKey.startsWith('A3-'), isTrue);

      // 4. Encrypt & store a login account
      final itemId = aegis.upsertItem(
        handle: handle,
        payload: const VaultItemPayload(
          title: 'ProtonMail',
          kind: VaultItemKind.login,
          favorite: true,
          notes: 'Recovery codes inside',
          login: LoginFields(
            username: 'justin@proton.me',
            password: 'VeryStrong!Login#2026',
            urls: ['https://proton.me'],
          ),
        ).toJson(),
        nowMs: now + 100,
      );

      // 5. Lock & close handle, then verify disk file has ZERO plaintext leakage
      aegis.lockVault(handle);
      aegis.closeVault(handle);
      final diskBytes = File(dbPath).readAsBytesSync();
      final diskText = String.fromCharCodes(diskBytes);
      expect(diskText.contains('ProtonMail'), isFalse);
      expect(diskText.contains('justin@proton.me'), isFalse);
      expect(diskText.contains('VeryStrong!Login#2026'), isFalse);

      // Re-open in LOCKED state from disk
      final reopened = aegis.openVault(dbPath);

      // 6. Access while locked is denied
      expect(
        () => aegis.getItem(handle: reopened, itemId: itemId, nowMs: now + 200),
        throwsA(isA<AegisFfiException>()),
      );

      // 7. Unlock without Account Secret Key fails even with right password
      expect(
        () => aegis.unlockWithPassword(
          handle: reopened,
          masterPassword: passphrase,
          nowMs: now + 300,
        ),
        throwsA(isA<AegisFfiException>()),
      );

      // 8. Unlock with right Master Password + Account Secret Key succeeds
      aegis.unlockWithPassword(
        handle: reopened,
        masterPassword: passphrase,
        accountSecretKey: secretKey,
        nowMs: now + 400,
      );

      final summaries = aegis.searchItems(handle: reopened, query: 'proton', nowMs: now + 500);
      expect(summaries.length, 1);
      expect(ItemSummary.fromJson(summaries.first).title, 'ProtonMail');

      final decrypted = VaultItemPayload.fromJson(
        aegis.getItem(handle: reopened, itemId: itemId, nowMs: now + 600),
      );
      expect(decrypted.login?.password, 'VeryStrong!Login#2026');

      final health = PasswordHealthReport.fromJson(
        aegis.analyzeHealth(handle: reopened, nowMs: now + 700),
      );
      expect(health.totalLogins, 1);
      expect(health.weakItemIds, isEmpty);

      // 9. Forgot Master Password -> recover via Emergency Recovery Key without losing items
      aegis.lockVault(reopened);
      final originalRk = created['recovery_key'] as String;
      final newPass = aegis.generatePassphrase(wordCount: 5, separator: '-');
      final rotatedRk = aegis.recoverVault(
        handle: reopened,
        recoveryKey: originalRk,
        newMasterPassword: newPass,
        nowMs: now + 800,
      );
      expect(rotatedRk.startsWith('RK1-'), isTrue);
      expect(rotatedRk, isNot(originalRk));

      final recoveredItem = VaultItemPayload.fromJson(
        aegis.getItem(handle: reopened, itemId: itemId, nowMs: now + 900),
      );
      expect(recoveredItem.login?.password, 'VeryStrong!Login#2026');

      // 10. Password-protected CSV & XLSX AES-256 ZIP exports via live FFI
      final csvZipPath = '${tempDir.path}${Platform.pathSeparator}export.csv.zip';
      final xlsxZipPath = '${tempDir.path}${Platform.pathSeparator}export.xlsx.zip';
      final exportPw = aegis.generatePassphrase(wordCount: 5, separator: '-');

      final csvRes = aegis.exportProtectedArchive(
        handle: reopened,
        masterPassword: newPass,
        exportPassword: exportPw,
        format: 'csv',
        outputPath: csvZipPath,
        nowMs: now + 1000,
      );
      expect(csvRes['exported_count'], 1);
      expect(File(csvZipPath).existsSync(), isTrue);
      expect(String.fromCharCodes(File(csvZipPath).readAsBytesSync()).contains('VeryStrong!Login#2026'), isFalse);

      final xlsxRes = aegis.exportProtectedArchive(
        handle: reopened,
        masterPassword: newPass,
        exportPassword: exportPw,
        format: 'xlsx',
        outputPath: xlsxZipPath,
        nowMs: now + 1100,
      );
      expect(xlsxRes['exported_count'], 1);
      expect(File(xlsxZipPath).existsSync(), isTrue);
      expect(String.fromCharCodes(File(xlsxZipPath).readAsBytesSync()).contains('VeryStrong!Login#2026'), isFalse);

      aegis.closeVault(reopened);
    } finally {
      if (tempDir.existsSync()) {
        tempDir.deleteSync(recursive: true);
      }
    }
  });
}
