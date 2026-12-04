import 'package:flutter/material.dart';
import '../../core/models/vault_models.dart';
import '../../core/state/vault_controller.dart';
import '../tools/password_generator_dialog.dart';

class VaultHomeScreen extends StatefulWidget {
  final VaultController controller;
  const VaultHomeScreen({super.key, required this.controller});

  @override
  State<VaultHomeScreen> createState() => _VaultHomeScreenState();
}

class _VaultHomeScreenState extends State<VaultHomeScreen> {
  String? _selectedItemId;
  VaultItemPayload? _selectedPayload;
  bool _revealPassword = false;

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
          builder: (sheetCtx, setSheetState) => SizedBox(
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
            Text('Weak Passwords: ${report.weakItemIds.length}',
                style: TextStyle(
                    color: report.weakItemIds.isEmpty ? const Color(0xFF34D399) : Colors.orange)),
            const SizedBox(height: 8),
            Text('Reused Password Groups: ${report.reusedGroups.length}',
                style: TextStyle(
                    color: report.reusedGroups.isEmpty ? const Color(0xFF34D399) : Colors.redAccent)),
          ],
        ),
        actions: [
          FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('Close')),
        ],
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final items = widget.controller.filteredItems;
    final wide = MediaQuery.of(context).size.width >= 760;
    final clipSeconds = widget.controller.clipboardSecondsRemaining;

    return Scaffold(
      appBar: AppBar(
        title: const Row(
          children: [
            Icon(Icons.shield, color: Color(0xFF60A5FA)),
            SizedBox(width: 10),
            Text('Aegis Vault'),
          ],
        ),
        actions: [
          IconButton(
            tooltip: 'Password Generator',
            icon: const Icon(Icons.password),
            onPressed: () => showDialog<void>(
              context: context,
              builder: (_) => PasswordGeneratorDialog(controller: widget.controller),
            ),
          ),
          IconButton(
            tooltip: 'Password Health Audit',
            icon: const Icon(Icons.health_and_safety_outlined),
            onPressed: _showHealthDialog,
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
        ],
      ),
      floatingActionButton: FloatingActionButton.extended(
        onPressed: _openAddItemDialog,
        icon: const Icon(Icons.add),
        label: const Text('Add Account'),
      ),
      body: Column(
        children: [
          if (clipSeconds > 0)
            MaterialBanner(
              content: Text('Sensitive secret copied. Clipboard auto-clears in ${clipSeconds}s.'),
              leading: const Icon(Icons.timer_outlined, color: Color(0xFF34D399)),
              actions: const [SizedBox.shrink()],
            ),
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 12, 16, 8),
            child: TextField(
              onChanged: widget.controller.setSearchQuery,
              decoration: const InputDecoration(
                prefixIcon: Icon(Icons.search),
                hintText: 'Search encrypted vault (in-memory only)...',
                border: OutlineInputBorder(),
                isDense: true,
              ),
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
                              onTap: () => _selectItem(item.itemId, isWide: wide),
                            );
                          },
                        ),
                ),
                if (wide) const VerticalDivider(width: 1),
                if (wide)
                  Expanded(
                    flex: 3,
                    child: _selectedPayload == null
                        ? const Center(child: Text('Select an account to decrypt just-in-time.'))
                        : _buildDetailPane(_selectedItemId!, _selectedPayload!),
                  ),
              ],
            ),
          ),
        ],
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
              icon: const Icon(Icons.delete_outline, color: Colors.redAccent),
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
              icon: const Icon(Icons.copy),
              onPressed: () => widget.controller.copySecret(login.username),
            ),
          ),
          ListTile(
            contentPadding: EdgeInsets.zero,
            title: const Text('Password'),
            subtitle: Text(
              _revealPassword ? login.password : '••••••••••••••••',
              style: const TextStyle(fontFamily: 'monospace'),
            ),
            trailing: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                IconButton(
                  icon: Icon(_revealPassword ? Icons.visibility_off : Icons.visibility),
                  onPressed: onToggleReveal ??
                      () => setState(() => _revealPassword = !_revealPassword),
                ),
                IconButton(
                  icon: const Icon(Icons.copy),
                  onPressed: () => widget.controller.copySecret(login.password),
                ),
              ],
            ),
          ),
        ],
        if (item.notes.isNotEmpty) ...[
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
