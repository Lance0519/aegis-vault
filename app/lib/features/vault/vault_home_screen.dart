import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../core/models/vault_models.dart';
import '../../core/state/vault_controller.dart';
import '../../core/theme/aegis_theme.dart';
import '../../core/theme/color_coded_secret.dart';
import '../../core/theme/theme_controller.dart';
import '../settings/appearance_sheet.dart';
import '../tools/export_dialog.dart';
import '../tools/password_generator_dialog.dart';

class VaultHomeScreen extends StatefulWidget {
  final VaultController controller;
  final ThemeController themeController;
  final String? initialSelectedItemId;
  final bool initialRevealPassword;

  const VaultHomeScreen({
    super.key,
    required this.controller,
    required this.themeController,
    this.initialSelectedItemId,
    this.initialRevealPassword = false,
  });

  @override
  State<VaultHomeScreen> createState() => _VaultHomeScreenState();
}

class _VaultHomeScreenState extends State<VaultHomeScreen> {
  final _searchFocusNode = FocusNode();
  String? _selectedItemId;
  VaultItemPayload? _selectedPayload;
  bool _revealPassword = false;

  @override
  void initState() {
    super.initState();
    if (widget.initialSelectedItemId != null) {
      _selectedItemId = widget.initialSelectedItemId;
      _selectedPayload = widget.controller.decryptItem(widget.initialSelectedItemId!);
      _revealPassword = widget.initialRevealPassword;
    }
  }

  @override
  void dispose() {
    _searchFocusNode.dispose();
    super.dispose();
  }

  void _selectItem(String itemId, {required bool isWide}) {
    final decrypted = widget.controller.decryptItem(itemId);
    setState(() {
      _selectedItemId = itemId;
      _selectedPayload = decrypted;
      _revealPassword = false;
    });
    if (!isWide) {
      showModalBottomSheet<void>(
        context: context,
        isScrollControlled: true,
        builder: (sheetCtx) => StatefulBuilder(
          builder: (sheetCtx, setSheetState) => SafeArea(
            child: SizedBox(
              height: MediaQuery.of(context).size.height * 0.72,
              child: _buildDetailPane(
                itemId,
                decrypted,
                onToggleReveal: () {
                  setState(() => _revealPassword = !_revealPassword);
                  setSheetState(() {});
                },
                onDeleted: () => Navigator.of(sheetCtx).pop(),
              ),
            ),
          ),
        ),
      );
    }
  }

  Future<void> _openAddItemDialog() async {
    final titleCtrl = TextEditingController();
    final userCtrl = TextEditingController();
    final passCtrl = TextEditingController();
    final urlCtrl = TextEditingController();
    final notesCtrl = TextEditingController();
    var favorite = false;

    final saved = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocalState) => AlertDialog(
          title: const Text('Add Encrypted Account'),
          content: SizedBox(
            width: 440,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  TextField(
                    controller: titleCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Account / Service Title',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: userCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Username or Email',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: passCtrl,
                    decoration: InputDecoration(
                      labelText: 'Password',
                      border: const OutlineInputBorder(),
                      suffixIcon: IconButton(
                        tooltip: 'Generate strong password',
                        icon: const Icon(Icons.auto_awesome),
                        onPressed: () {
                          passCtrl.text = widget.controller.generatePassword(length: 22);
                        },
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: urlCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Website URL (optional)',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: notesCtrl,
                    maxLines: 3,
                    decoration: const InputDecoration(
                      labelText: 'Encrypted Notes',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Pin as Favorite'),
                    value: favorite,
                    onChanged: (v) => setLocalState(() => favorite = v ?? false),
                  ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
            FilledButton(
              onPressed: () async {
                if (titleCtrl.text.trim().isEmpty) return;
                await widget.controller.saveItem(
                  VaultItemPayload(
                    title: titleCtrl.text.trim(),
                    kind: VaultItemKind.login,
                    favorite: favorite,
                    notes: notesCtrl.text.trim(),
                    login: LoginFields(
                      username: userCtrl.text.trim(),
                      password: passCtrl.text,
                      urls: urlCtrl.text.trim().isEmpty ? const [] : [urlCtrl.text.trim()],
                    ),
                  ),
                );
                if (ctx.mounted) Navigator.pop(ctx, true);
              },
              child: const Text('Encrypt & Save'),
            ),
          ],
        ),
      ),
    );

    titleCtrl.dispose();
    userCtrl.dispose();
    passCtrl.dispose();
    urlCtrl.dispose();
    notesCtrl.dispose();

    if (saved == true && mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Account encrypted with XChaCha20-Poly1305 and saved.')),
      );
    }
  }

  Future<void> _showHealthDialog() async {
    final report = widget.controller.analyzeHealth();
    final tokens = AegisSemanticColors.of(context);
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Vault Security Health'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text('Total Login Accounts: ${report.totalLogins}'),
            const SizedBox(height: 8),
            Text(
              'Weak Passwords: ${report.weakItemIds.length}',
              style: TextStyle(
                color: report.weakItemIds.isEmpty ? tokens.securitySafe : tokens.securityWarning,
              ),
            ),
            const SizedBox(height: 8),
            Text(
              'Reused Password Groups: ${report.reusedGroups.length}',
              style: TextStyle(
                color: report.reusedGroups.isEmpty ? tokens.securitySafe : tokens.securityDanger,
              ),
            ),
          ],
        ),
        actions: [
          FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
        ],
      ),
    );
  }

  void _openGenerator() {
    showDialog<void>(
      context: context,
      builder: (_) => PasswordGeneratorDialog(controller: widget.controller),
    );
  }

  void _openExportDialog() {
    showDialog<void>(
      context: context,
      builder: (_) => ProtectedExportDialog(controller: widget.controller),
    );
  }

  void _openAppearanceDialog() {
    showDialog<void>(
      context: context,
      builder: (_) => AppearanceDialog(themeController: widget.themeController),
    );
  }

  @override
  Widget build(BuildContext context) {
    final items = widget.controller.filteredItems;
    final width = MediaQuery.of(context).size.width;
    final isWide = width >= 720;
    final clipSeconds = widget.controller.clipboardSecondsRemaining;
    final tokens = AegisSemanticColors.of(context);

    // Desktop keyboard shortcuts (Ctrl+L lock, Ctrl+F search, Ctrl+N new, Ctrl+G generator).
    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.keyL, control: true): widget.controller.lock,
        const SingleActivator(LogicalKeyboardKey.keyF, control: true): () =>
            _searchFocusNode.requestFocus(),
        const SingleActivator(LogicalKeyboardKey.keyN, control: true): _openAddItemDialog,
        const SingleActivator(LogicalKeyboardKey.keyG, control: true): _openGenerator,
      },
      child: Focus(
        autofocus: true,
        child: Scaffold(
          appBar: AppBar(
            title: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Icon(Icons.shield, color: Theme.of(context).colorScheme.primary),
                const SizedBox(width: 8),
                const Flexible(
                  child: Text('Aegis Vault', overflow: TextOverflow.ellipsis),
                ),
              ],
            ),
            actions: [
              if (isWide) ...[
                IconButton(
                  tooltip: 'Password Generator (Ctrl+G)',
                  icon: const Icon(Icons.password),
                  onPressed: _openGenerator,
                ),
                IconButton(
                  tooltip: 'Password Health Audit',
                  icon: const Icon(Icons.health_and_safety_outlined),
                  onPressed: _showHealthDialog,
                ),
                IconButton(
                  tooltip: 'Password-Protected Export (CSV / XLSX)',
                  icon: const Icon(Icons.file_download_outlined),
                  onPressed: _openExportDialog,
                ),
                IconButton(
                  tooltip: 'Themes & Appearance',
                  icon: const Icon(Icons.palette_outlined),
                  onPressed: _openAppearanceDialog,
                ),
                if (widget.controller.biometricsAvailable && !widget.controller.biometricsEnabled)
                  IconButton(
                    tooltip: 'Enable Biometric Unlock',
                    icon: const Icon(Icons.fingerprint),
                    onPressed: () async {
                      final ok = await widget.controller.enableBiometrics();
                      if (context.mounted) {
                        ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                          content: Text(ok
                              ? 'Hardware biometric unlock enabled.'
                              : 'Biometric enrollment was not completed.'),
                        ));
                      }
                    },
                  ),
                Padding(
                  padding: const EdgeInsets.only(right: 12),
                  child: FilledButton.tonalIcon(
                    onPressed: widget.controller.lock,
                    icon: const Icon(Icons.lock_outline, size: 18),
                    label: const Text('Lock'),
                  ),
                ),
              ] else ...[
                IconButton(
                  tooltip: 'Lock Vault',
                  icon: const Icon(Icons.lock_outline),
                  onPressed: widget.controller.lock,
                ),
                PopupMenuButton<String>(
                  tooltip: 'Vault Tools & Settings',
                  onSelected: (value) async {
                    switch (value) {
                      case 'generator':
                        _openGenerator();
                      case 'health':
                        await _showHealthDialog();
                      case 'export':
                        _openExportDialog();
                      case 'themes':
                        _openAppearanceDialog();
                      case 'biometrics':
                        final ok = await widget.controller.enableBiometrics();
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(SnackBar(
                            content: Text(ok
                                ? 'Hardware biometric unlock enabled.'
                                : 'Biometric enrollment was not completed.'),
                          ));
                        }
                    }
                  },
                  itemBuilder: (_) => [
                    const PopupMenuItem(
                      value: 'generator',
                      child: ListTile(
                        dense: true,
                        leading: Icon(Icons.password),
                        title: Text('Password Generator'),
                      ),
                    ),
                    const PopupMenuItem(
                      value: 'health',
                      child: ListTile(
                        dense: true,
                        leading: Icon(Icons.health_and_safety_outlined),
                        title: Text('Security Health Audit'),
                      ),
                    ),
                    const PopupMenuItem(
                      value: 'export',
                      child: ListTile(
                        dense: true,
                        leading: Icon(Icons.file_download_outlined),
                        title: Text('Encrypted Export (CSV / XLSX)'),
                      ),
                    ),
                    const PopupMenuItem(
                      value: 'themes',
                      child: ListTile(
                        dense: true,
                        leading: Icon(Icons.palette_outlined),
                        title: Text('Themes & Appearance'),
                      ),
                    ),
                    if (widget.controller.biometricsAvailable &&
                        !widget.controller.biometricsEnabled)
                      const PopupMenuItem(
                        value: 'biometrics',
                        child: ListTile(
                          dense: true,
                          leading: Icon(Icons.fingerprint),
                          title: Text('Enable Biometric Unlock'),
                        ),
                      ),
                  ],
                ),
              ],
            ],
          ),
          floatingActionButton: FloatingActionButton.extended(
            onPressed: _openAddItemDialog,
            icon: const Icon(Icons.add),
            label: const Text('Add Account'),
          ),
          body: SafeArea(
            child: Column(
              children: [
                if (clipSeconds > 0)
                  MaterialBanner(
                    content: Text(
                      'Sensitive secret copied. Clipboard auto-clears in ${clipSeconds}s.',
                    ),
                    leading: Icon(Icons.timer_outlined, color: tokens.securitySafe),
                    actions: const [SizedBox.shrink()],
                  ),
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
                  child: Row(
                    children: [
                      Expanded(
                        child: TextField(
                          focusNode: _searchFocusNode,
                          onChanged: widget.controller.setSearchQuery,
                          decoration: const InputDecoration(
                            prefixIcon: Icon(Icons.search),
                            hintText: 'Search encrypted vault (in-memory only)...',
                            isDense: true,
                          ),
                        ),
                      ),
                      const SizedBox(width: 8),
                      FilterChip(
                        label: const Text('Favorites'),
                        selected: widget.controller.favoritesOnly,
                        onSelected: (v) => widget.controller.setFilter(favoritesOnly: v),
                      ),
                    ],
                  ),
                ),
                Expanded(
                  child: Row(
                    children: [
                      Expanded(
                        flex: 2,
                        child: items.isEmpty
                            ? const Center(child: Text('No accounts stored yet. Tap Add Account.'))
                            : ListView.separated(
                                itemCount: items.length,
                                separatorBuilder: (_, _) => const Divider(height: 1),
                                itemBuilder: (_, idx) {
                                  final item = items[idx];
                                  final selected = item.itemId == _selectedItemId;
                                  return ListTile(
                                    minVerticalPadding: 12,
                                    selected: selected,
                                    leading: CircleAvatar(
                                      child: Text(item.title.isEmpty
                                          ? '?'
                                          : item.title.substring(0, 1).toUpperCase()),
                                    ),
                                    title: Text(item.title),
                                    subtitle: Text(item.subtitle),
                                    trailing: item.favorite
                                        ? const Icon(Icons.star, color: Colors.amber, size: 18)
                                        : null,
                                    onTap: () => _selectItem(item.itemId, isWide: isWide),
                                  );
                                },
                              ),
                      ),
                      if (isWide) const VerticalDivider(width: 1),
                      if (isWide)
                        Expanded(
                          flex: 3,
                          child: _selectedPayload == null
                              ? const Center(
                                  child: Text('Select an account to decrypt just-in-time.'),
                                )
                              : _buildDetailPane(_selectedItemId!, _selectedPayload!),
                        ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildDetailPane(
    String itemId,
    VaultItemPayload item, {
    VoidCallback? onToggleReveal,
    VoidCallback? onDeleted,
  }) {
    final login = item.login;
    final tokens = AegisSemanticColors.of(context);

    return ListView(
      padding: const EdgeInsets.all(24),
      children: [
        Row(
          children: [
            Expanded(
              child: Text(item.title, style: Theme.of(context).textTheme.headlineSmall),
            ),
            IconButton(
              tooltip: 'Delete Account',
              icon: Icon(Icons.delete_outline, color: tokens.securityDanger),
              onPressed: () {
                widget.controller.deleteItem(itemId);
                setState(() {
                  _selectedItemId = null;
                  _selectedPayload = null;
                });
                onDeleted?.call();
              },
            ),
          ],
        ),
        const SizedBox(height: 16),
        if (login != null) ...[
          ListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Username'),
            subtitle: SelectableText(login.username),
            trailing: IconButton(
              tooltip: 'Copy username',
              icon: const Icon(Icons.copy),
              onPressed: () => widget.controller.copySecret(login.username),
            ),
          ),
          const SizedBox(height: 8),
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
            decoration: BoxDecoration(
              color: tokens.secretContainer,
              borderRadius: BorderRadius.circular(10),
            ),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('Password', style: Theme.of(context).textTheme.labelMedium),
                      const SizedBox(height: 4),
                      _revealPassword
                          ? ColorCodedSecretText(secret: login.password)
                          : const Text(
                              '••••••••••••••••••••',
                              style: TextStyle(fontFamily: 'monospace', fontSize: 15),
                            ),
                    ],
                  ),
                ),
                IconButton(
                  tooltip: _revealPassword ? 'Hide password' : 'Reveal password',
                  icon: Icon(_revealPassword ? Icons.visibility_off : Icons.visibility),
                  onPressed: onToggleReveal ??
                      () => setState(() => _revealPassword = !_revealPassword),
                ),
                IconButton(
                  tooltip: 'Copy password (auto-clears in 25s)',
                  icon: const Icon(Icons.copy),
                  onPressed: () => widget.controller.copySecret(login.password),
                ),
              ],
            ),
          ),
        ],
        if (item.notes.isNotEmpty) ...[
          const SizedBox(height: 16),
          const Divider(),
          const SizedBox(height: 8),
          const Text('Encrypted Notes', style: TextStyle(fontWeight: FontWeight.w600)),
          const SizedBox(height: 6),
          SelectableText(item.notes),
        ],
      ],
    );
  }
}
