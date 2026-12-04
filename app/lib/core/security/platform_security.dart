import 'dart:async';
import 'package:flutter/services.dart';

/// Platform security channel connecting Flutter to OS-native hardware security modules:
/// - Windows: Windows Hello + DPAPI + SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)
/// - Android: BiometricPrompt + StrongBox/TEE Keystore + FLAG_SECURE + EXTRA_IS_SENSITIVE
/// - iOS: LocalAuthentication + Secure Enclave Keychain (kSecAccessControlBiometryCurrentSet) + privacy shield
class PlatformSecurity {
  static const MethodChannel _channel = MethodChannel('com.aegisvault/security');

  Timer? _clipboardTimer;

  /// Blocks screenshots, screen recordings, and app-switcher previews at the OS level.
  Future<bool> enableScreenCaptureProtection() async {
    try {
      final res = await _channel.invokeMethod<bool>('enableScreenCaptureProtection');
      return res ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  /// Checks whether hardware-backed biometric unlock is available on this device.
  Future<bool> isBiometricHardwareAvailable() async {
    try {
      final res = await _channel.invokeMethod<bool>('isBiometricHardwareAvailable');
      return res ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  /// Prompts the user's biometric sensor and wraps the hex VMK inside the OS hardware keystore.
  Future<bool> wrapVmkWithBiometrics(String vmkHex) async {
    try {
      final res = await _channel.invokeMethod<bool>('wrapVmkWithBiometrics', {
        'vmkHex': vmkHex,
        'reason': 'Enable biometric unlock for Aegis Vault',
      });
      return res ?? false;
    } on MissingPluginException {
      return false;
    }
  }

  /// Authenticates via Windows Hello / Face ID / Fingerprint and unwraps the VMK from hardware keystore.
  /// Returns null if cancelled, unavailable, or invalidated by a new biometric enrollment.
  Future<String?> authenticateAndUnwrapVmk() async {
    try {
      return await _channel.invokeMethod<String>('authenticateAndUnwrapVmk', {
        'reason': 'Unlock Aegis Vault',
      });
    } on MissingPluginException {
      return null;
    }
  }

  /// Deletes any hardware-wrapped VMK from OS secure storage.
  Future<void> clearBiometricWrap() async {
    try {
      await _channel.invokeMethod<void>('clearBiometricWrap');
    } on MissingPluginException {
      // Ignore in test environments.
    }
  }

  /// Copies a secret to the clipboard with OS-level sensitivity flags and schedules automatic clearing.
  Future<void> copySensitiveSecret(
    String secret, {
    int clearAfterSeconds = 25,
    void Function(int remainingSeconds)? onCountdownTick,
    VoidCallback? onCleared,
  }) async {
    _clipboardTimer?.cancel();

    var nativeHandled = false;
    try {
      nativeHandled = await _channel.invokeMethod<bool>('copySensitive', {
            'text': secret,
            'expireSeconds': clearAfterSeconds,
          }) ??
          false;
    } on MissingPluginException {
      nativeHandled = false;
    }

    if (!nativeHandled) {
      await Clipboard.setData(ClipboardData(text: secret));
    }

    var remaining = clearAfterSeconds;
    onCountdownTick?.call(remaining);

    _clipboardTimer = Timer.periodic(const Duration(seconds: 1), (timer) async {
      remaining -= 1;
      if (remaining <= 0) {
        timer.cancel();
        await _clearClipboardNow();
        onCountdownTick?.call(0);
        onCleared?.call();
      } else {
        onCountdownTick?.call(remaining);
      }
    });
  }

  Future<void> _clearClipboardNow() async {
    try {
      await _channel.invokeMethod<void>('clearClipboard');
    } on MissingPluginException {
      await Clipboard.setData(const ClipboardData(text: ''));
    }
  }

  void dispose() {
    _clipboardTimer?.cancel();
  }
}
