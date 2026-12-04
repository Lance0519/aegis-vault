import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';

import 'aegis_theme.dart';

/// Manages active Aegis Vault theme preset & System auto-switching.
/// Persists non-secret theme preference outside the encrypted vault so the
/// Lock Screen immediately renders in the user's chosen theme.
class ThemeController extends ChangeNotifier {
  AegisThemePreset _preset = AegisThemePreset.obsidianShield;
  bool _followSystem = false;
  String? _prefsPath;

  ThemeController({
    AegisThemePreset initialPreset = AegisThemePreset.obsidianShield,
    bool followSystem = false,
  })  : _preset = initialPreset,
        _followSystem = followSystem;

  AegisThemePreset get preset => _preset;
  bool get followSystem => _followSystem;

  ThemeMode get themeMode {
    if (_followSystem) return ThemeMode.system;
    return _preset.brightness == Brightness.light ? ThemeMode.light : ThemeMode.dark;
  }

  ThemeData get lightTheme => _followSystem
      ? AegisTheme.build(AegisThemePreset.daylightVault)
      : AegisTheme.build(_preset);

  ThemeData get darkTheme => _followSystem
      ? AegisTheme.build(AegisThemePreset.obsidianShield)
      : AegisTheme.build(_preset);

  Future<void> load() async {
    try {
      final dir = await getApplicationSupportDirectory();
      _prefsPath = '${dir.path}${Platform.pathSeparator}aegis_prefs.json';
      final file = File(_prefsPath!);
      if (await file.exists()) {
        final decoded = jsonDecode(await file.readAsString()) as Map<String, dynamic>;
        _preset = AegisThemePreset.fromId(decoded['theme_preset'] as String?);
        _followSystem = decoded['follow_system'] as bool? ?? false;
        notifyListeners();
      }
    } catch (_) {
      // Fallback safely to default Obsidian Shield theme.
    }
  }

  Future<void> setPreset(AegisThemePreset next) async {
    _preset = next;
    _followSystem = false;
    notifyListeners();
    await _persist();
  }

  Future<void> setFollowSystem(bool value) async {
    _followSystem = value;
    notifyListeners();
    await _persist();
  }

  Future<void> _persist() async {
    if (_prefsPath == null) return;
    try {
      final file = File(_prefsPath!);
      await file.writeAsString(
        jsonEncode({
          'theme_preset': _preset.id,
          'follow_system': _followSystem,
        }),
      );
    } catch (_) {
      // Non-critical UI preference.
    }
  }
}
