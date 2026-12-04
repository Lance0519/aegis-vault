import 'package:flutter/material.dart';

import 'core/state/vault_controller.dart';
import 'core/theme/theme_controller.dart';
import 'features/auth/lock_screen.dart';
import 'features/auth/setup_vault_screen.dart';
import 'features/vault/vault_home_screen.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const AegisVaultApp());
}

class AegisVaultApp extends StatefulWidget {
  const AegisVaultApp({super.key});

  @override
  State<AegisVaultApp> createState() => _AegisVaultAppState();
}

class _AegisVaultAppState extends State<AegisVaultApp> with WidgetsBindingObserver {
  late final VaultController _controller;
  late final ThemeController _themeController;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _themeController = ThemeController()..load();
    _controller = VaultController()..initialize();
  }

  /// Automatically lock the vault when backgrounded, paused, or hidden to thwart physical intruders.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden ||
        state == AppLifecycleState.detached) {
      if (_controller.status == VaultStatus.unlocked) {
        _controller.lock();
      }
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _controller.dispose();
    _themeController.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: _themeController,
      builder: (context, _) {
        return MaterialApp(
          title: 'Aegis Vault',
          debugShowCheckedModeBanner: false,
          themeMode: _themeController.themeMode,
          theme: _themeController.lightTheme,
          darkTheme: _themeController.darkTheme,
          home: ListenableBuilder(
            listenable: _controller,
            builder: (context, _) {
              return switch (_controller.status) {
                VaultStatus.loading => const Scaffold(
                    body: Center(child: CircularProgressIndicator()),
                  ),
                VaultStatus.uninitialized => SetupVaultScreen(
                    controller: _controller,
                    themeController: _themeController,
                  ),
                VaultStatus.locked => LockScreen(
                    controller: _controller,
                    themeController: _themeController,
                  ),
                VaultStatus.unlocked => VaultHomeScreen(
                    controller: _controller,
                    themeController: _themeController,
                  ),
              };
            },
          ),
        );
      },
    );
  }
}
