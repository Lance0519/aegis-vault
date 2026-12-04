import 'dart:io';
import 'dart:ui' as ui;

import 'package:aegis_vault/core/models/vault_models.dart';
import 'package:aegis_vault/core/state/vault_controller.dart';
import 'package:aegis_vault/core/theme/aegis_theme.dart';
import 'package:aegis_vault/core/theme/theme_controller.dart';
import 'package:aegis_vault/features/auth/lock_screen.dart';
import 'package:aegis_vault/features/auth/setup_vault_screen.dart';
import 'package:aegis_vault/features/settings/appearance_sheet.dart';
import 'package:aegis_vault/features/tools/export_dialog.dart';
import 'package:aegis_vault/features/tools/password_generator_dialog.dart';
import 'package:aegis_vault/features/vault/vault_home_screen.dart';
import 'package:flutter/material.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

Future<void> _loadRealFontsForSnapshots() async {
  final flutterRoot = Platform.environment['FLUTTER_ROOT'] ??
      '${Platform.environment['USERPROFILE'] ?? ''}\\scoop\\apps\\flutter\\current';
  final fontDir = '$flutterRoot${Platform.pathSeparator}bin${Platform.pathSeparator}cache'
      '${Platform.pathSeparator}artifacts${Platform.pathSeparator}material_fonts';

  Future<void> loadFamily(String family, List<String> paths) async {
    final loader = FontLoader(family);
    var loadedAny = false;
    for (final path in paths) {
      final file = File(path);
      if (file.existsSync()) {
        final bytes = file.readAsBytesSync();
        loader.addFont(Future.value(ByteData.sublistView(bytes)));
        loadedAny = true;
      }
    }
    if (loadedAny) {
      await loader.load();
    }
  }

  await loadFamily('Roboto', [
    '$fontDir${Platform.pathSeparator}roboto-regular.ttf',
    '$fontDir${Platform.pathSeparator}roboto-medium.ttf',
    '$fontDir${Platform.pathSeparator}roboto-bold.ttf',
  ]);
  await loadFamily('MaterialIcons', [
    '$fontDir${Platform.pathSeparator}materialicons-regular.otf',
  ]);
  await loadFamily('monospace', [
    r'C:\Windows\Fonts\consola.ttf',
    r'C:\Windows\Fonts\consolab.ttf',
    '$fontDir${Platform.pathSeparator}roboto-regular.ttf',
  ]);
}

const _desktopSize = Size(1280, 800);
const _mobileSize = Size(390, 844);

final _demoItems = [
  const ItemSummary(
    itemId: 'demo-1',
    revision: 3,
    title: 'GitHub',
    subtitle: 'dev@aegisvault.org',
    kind: VaultItemKind.login,
    folder: 'Work',
    tags: ['code', '2fa'],
    favorite: true,
    updatedAtEpochMs: 1733300000000,
  ),
  const ItemSummary(
    itemId: 'demo-2',
    revision: 1,
    title: 'ProtonMail',
    subtitle: 'alice@proton.me',
    kind: VaultItemKind.login,
    folder: 'Personal',
    tags: ['email'],
    favorite: true,
    updatedAtEpochMs: 1733290000000,
  ),
  const ItemSummary(
    itemId: 'demo-3',
    revision: 2,
    title: 'Cloudflare',
    subtitle: 'ops@aegisvault.org',
    kind: VaultItemKind.login,
    folder: 'Work',
    tags: ['infra'],
    favorite: false,
    updatedAtEpochMs: 1733280000000,
  ),
  const ItemSummary(
    itemId: 'demo-4',
    revision: 1,
    title: 'Acme Bank',
    subtitle: 'alice.banking',
    kind: VaultItemKind.login,
    folder: 'Finance',
    tags: ['bank'],
    favorite: false,
    updatedAtEpochMs: 1733270000000,
  ),
];

final _demoPayloads = <String, VaultItemPayload>{
  'demo-1': const VaultItemPayload(
    title: 'GitHub',
    kind: VaultItemKind.login,
    folder: 'Work',
    tags: ['code', '2fa'],
    favorite: true,
    notes: 'Hardware security key enabled. Backup recovery codes stored offline.',
    login: LoginFields(
      username: 'dev@aegisvault.org',
      password: r'K9#mP!2xQ$vL8@zR4wN7',
      urls: ['https://github.com'],
    ),
  ),
};

Future<void> _captureWidget(
  WidgetTester tester, {
  required Widget child,
  required Size size,
  required AegisThemePreset preset,
  required String filename,
}) async {
  final boundaryKey = GlobalKey();
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);

  final baseTheme = AegisTheme.build(preset);
  final themed = baseTheme.copyWith(
    textTheme: baseTheme.textTheme.apply(fontFamily: 'Roboto'),
    primaryTextTheme: baseTheme.primaryTextTheme.apply(fontFamily: 'Roboto'),
  );

  await tester.pumpWidget(
    RepaintBoundary(
      key: boundaryKey,
      child: MaterialApp(
        debugShowCheckedModeBanner: false,
        theme: themed,
        home: child,
      ),
    ),
  );
  await tester.pumpAndSettle();

  if (Platform.environment['AEGIS_GENERATE_SNAPSHOTS'] == '1') {
    final outDir = Directory(
      '${Directory.current.parent.path}${Platform.pathSeparator}docs'
      '${Platform.pathSeparator}manual${Platform.pathSeparator}snapshots',
    );
    if (!outDir.existsSync()) {
      outDir.createSync(recursive: true);
    }
    final boundary = boundaryKey.currentContext!.findRenderObject()! as RenderRepaintBoundary;
    final bytes = await tester.runAsync(() async {
      final image = await boundary.toImage(pixelRatio: 1.5);
      final data = await image.toByteData(format: ui.ImageByteFormat.png);
      return data!.buffer.asUint8List();
    });
    expect(bytes, isNotNull);
    expect(bytes!.length, greaterThan(1000));
    File('${outDir.path}${Platform.pathSeparator}$filename').writeAsBytesSync(bytes);
  }
}

void main() {
  setUpAll(() async {
    TestWidgetsFlutterBinding.ensureInitialized();
    await _loadRealFontsForSnapshots();
  });

  testWidgets('Render & snapshot Setup Vault (Desktop & Mobile)', (tester) async {
    final ctrl = VaultController.demo(initialStatus: VaultStatus.uninitialized);
    await _captureWidget(
      tester,
      child: SetupVaultScreen(controller: ctrl),
      size: _desktopSize,
      preset: AegisThemePreset.obsidianShield,
      filename: '01_setup_vault_desktop.png',
    );
    expect(find.text('Create Your Aegis Vault'), findsOneWidget);

    await _captureWidget(
      tester,
      child: SetupVaultScreen(controller: ctrl),
      size: _mobileSize,
      preset: AegisThemePreset.obsidianShield,
      filename: '01_setup_vault_mobile.png',
    );
  });

  testWidgets('Render & snapshot Lock Screen (Desktop & Mobile)', (tester) async {
    final ctrl = VaultController.demo(
      initialStatus: VaultStatus.locked,
      biometricsAvailable: true,
    );
    await _captureWidget(
      tester,
      child: LockScreen(controller: ctrl),
      size: _desktopSize,
      preset: AegisThemePreset.obsidianShield,
      filename: '03_lock_screen_desktop.png',
    );
    expect(find.text('Aegis Vault Locked'), findsOneWidget);

    await _captureWidget(
      tester,
      child: LockScreen(controller: ctrl),
      size: _mobileSize,
      preset: AegisThemePreset.stealthOled,
      filename: '03_lock_screen_mobile.png',
    );
  });

  testWidgets('Render & snapshot Vault Home & Clipboard Countdown (Desktop & Mobile)', (tester) async {
    final themeCtrl = ThemeController(initialPreset: AegisThemePreset.obsidianShield);
    final ctrl = VaultController.demo(
      initialStatus: VaultStatus.unlocked,
      items: _demoItems,
      payloads: _demoPayloads,
      clipboardSecondsRemaining: 22,
    );

    await _captureWidget(
      tester,
      child: VaultHomeScreen(
        controller: ctrl,
        themeController: themeCtrl,
        initialSelectedItemId: 'demo-1',
        initialRevealPassword: true,
      ),
      size: _desktopSize,
      preset: AegisThemePreset.obsidianShield,
      filename: '04_vault_home_desktop.png',
    );
    expect(find.text('GitHub'), findsWidgets);

    await _captureWidget(
      tester,
      child: VaultHomeScreen(
        controller: ctrl,
        themeController: themeCtrl,
      ),
      size: _mobileSize,
      preset: AegisThemePreset.daylightVault,
      filename: '04_vault_home_mobile_light.png',
    );
  });

  testWidgets('Render & snapshot Password Generator, Appearance & Protected Export Dialogs',
      (tester) async {
    final themeCtrl = ThemeController(initialPreset: AegisThemePreset.obsidianShield);
    final ctrl = VaultController.demo(
      initialStatus: VaultStatus.unlocked,
      items: _demoItems,
      payloads: _demoPayloads,
    );

    await _captureWidget(
      tester,
      child: Scaffold(body: Center(child: PasswordGeneratorDialog(controller: ctrl))),
      size: _mobileSize,
      preset: AegisThemePreset.obsidianShield,
      filename: '07_password_generator_mobile.png',
    );
    expect(find.text('CSPRNG Password Generator'), findsOneWidget);

    await _captureWidget(
      tester,
      child: Scaffold(body: Center(child: AppearanceDialog(themeController: themeCtrl))),
      size: _desktopSize,
      preset: AegisThemePreset.highContrastTactical,
      filename: '10_theme_appearance_desktop.png',
    );
    expect(find.text('Appearance & Themes'), findsOneWidget);

    await _captureWidget(
      tester,
      child: Scaffold(body: Center(child: ProtectedExportDialog(controller: ctrl))),
      size: _desktopSize,
      preset: AegisThemePreset.obsidianShield,
      filename: '11_protected_export_desktop.png',
    );
    expect(find.text('Password-Protected Export'), findsOneWidget);
  });
}
