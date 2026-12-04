import 'package:flutter/material.dart';
import '../../core/state/vault_controller.dart';
import '../../core/theme/theme_controller.dart';
import '../settings/appearance_sheet.dart';

class LockScreen extends StatefulWidget {
  final VaultController controller;
  final ThemeController? themeController;
  const LockScreen({
    super.key,
    required this.controller,
    this.themeController,
  });

  @override
  State<LockScreen> createState() => _LockScreenState();
}

class _LockScreenState extends State<LockScreen> {
  final _passwordCtrl = TextEditingController();
  final _secretKeyCtrl = TextEditingController();
  bool _obscure = true;
  bool _showSecretKeyField = false;
  bool _busy = false;

  Future<void> _unlockPassword() async {
    setState(() => _busy = true);
    await widget.controller.unlockWithPassword(
      _passwordCtrl.text,
      accountSecretKey: _showSecretKeyField ? _secretKeyCtrl.text : null,
    );
    _passwordCtrl.clear();
    if (mounted) setState(() => _busy = false);
  }

  Future<void> _unlockBiometrics() async {
    setState(() => _busy = true);
    await widget.controller.unlockWithBiometrics();
    if (mounted) setState(() => _busy = false);
  }

  Future<void> _openRecoveryDialog() async {
    final rkCtrl = TextEditingController();
    final newPassCtrl = TextEditingController();
    final confirmCtrl = TextEditingController();
    String? dialogError;
    bool working = false;

    final nextRecoveryKey = await showDialog<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('Recover Vault with Emergency Key'),
          content: SizedBox(
            width: 440,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  const Text(
                    'Enter the offline Emergency Recovery Key (RK1-...) saved during setup '
                    'to reset your Master Password without losing any stored accounts.',
                  ),
                  const SizedBox(height: 14),
                  TextField(
                    controller: rkCtrl,
                    decoration: const InputDecoration(
                      labelText: 'Emergency Recovery Key (RK1-...)',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: newPassCtrl,
                    obscureText: true,
                    decoration: InputDecoration(
                      labelText: 'New Master Password (12+ characters)',
                      border: const OutlineInputBorder(),
                      suffixIcon: IconButton(
                        tooltip: 'Generate Diceware Passphrase',
                        icon: const Icon(Icons.auto_awesome),
                        onPressed: () {
                          final phrase = widget.controller.generatePassphrase();
                          newPassCtrl.text = phrase;
                          confirmCtrl.text = phrase;
                        },
                      ),
                    ),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: confirmCtrl,
                    obscureText: true,
                    decoration: const InputDecoration(
                      labelText: 'Confirm New Master Password',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  if (dialogError != null) ...[
                    const SizedBox(height: 10),
                    Text(dialogError!, style: const TextStyle(color: Colors.redAccent)),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: working ? null : () => Navigator.pop(ctx),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: working
                  ? null
                  : () async {
                      if (newPassCtrl.text != confirmCtrl.text) {
                        setDialogState(() => dialogError = 'New passwords do not match.');
                        return;
                      }
                      setDialogState(() {
                        working = true;
                        dialogError = null;
                      });
                      try {
                        final rotatedKey = await widget.controller.recoverWithRecoveryKey(
                          recoveryKey: rkCtrl.text,
                          newMasterPassword: newPassCtrl.text,
                        );
                        if (ctx.mounted) Navigator.pop(ctx, rotatedKey);
                      } catch (e) {
                        setDialogState(() {
                          working = false;
                          dialogError = e.toString();
                        });
                      }
                    },
              child: const Text('Reset Master Password'),
            ),
          ],
        ),
      ),
    );

    rkCtrl.dispose();
    newPassCtrl.dispose();
    confirmCtrl.dispose();

    if (nextRecoveryKey != null && mounted) {
      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('Save Your New Recovery Key'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text(
                'Your Master Password has been reset and your previous Recovery Key was rotated. '
                'Save this new offline key:',
              ),
              const SizedBox(height: 12),
              SelectableText(
                nextRecoveryKey,
                style: const TextStyle(fontFamily: 'monospace', fontWeight: FontWeight.w600),
              ),
            ],
          ),
          actions: [
            FilledButton(onPressed: () => Navigator.pop(ctx), child: const Text('Done')),
          ],
        ),
      );
    }
  }

  Future<void> _openEraseVaultDialog() async {
    final confirmCtrl = TextEditingController();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setDialogState) => AlertDialog(
          title: const Text('Erase Vault & Start Over?'),
          content: SizedBox(
            width: 420,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Text(
                  'Because Aegis Vault uses zero-knowledge encryption, accounts cannot be recovered '
                  'without either your Master Password or Emergency Recovery Key.\n\n'
                  'Type ERASE below to permanently delete the local vault and create a new one.',
                ),
                const SizedBox(height: 14),
                TextField(
                  controller: confirmCtrl,
                  onChanged: (_) => setDialogState(() {}),
                  decoration: const InputDecoration(
                    labelText: 'Type ERASE to confirm',
                    border: OutlineInputBorder(),
                  ),
                ),
              ],
            ),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(ctx, false), child: const Text('Cancel')),
            FilledButton(
              style: FilledButton.styleFrom(backgroundColor: Colors.redAccent),
              onPressed: confirmCtrl.text.trim() == 'ERASE'
                  ? () => Navigator.pop(ctx, true)
                  : null,
              child: const Text('Erase Local Vault'),
            ),
          ],
        ),
      ),
    );
    confirmCtrl.dispose();

    if (confirmed == true) {
      await widget.controller.resetAndEraseLocalVault();
    }
  }

  @override
  void dispose() {
    _passwordCtrl.dispose();
    _secretKeyCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final err = widget.controller.errorMessage;

    return Scaffold(
      appBar: widget.themeController != null
          ? AppBar(
              backgroundColor: Colors.transparent,
              elevation: 0,
              actions: [
                IconButton(
                  tooltip: 'Themes & Appearance',
                  icon: const Icon(Icons.palette_outlined),
                  onPressed: () => showDialog<void>(
                    context: context,
                    builder: (_) => AppearanceDialog(themeController: widget.themeController!),
                  ),
                ),
              ],
            )
          : null,
      body: Center(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 440),
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(28),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Icon(Icons.lock_outline, size: 52, color: Color(0xFF60A5FA)),
                    const SizedBox(height: 12),
                    Text('Aegis Vault Locked',
                        style: theme.textTheme.headlineSmall, textAlign: TextAlign.center),
                    const SizedBox(height: 8),
                    Text(
                      'All keys are cleared from memory. Authenticate to decrypt your vault.',
                      style: theme.textTheme.bodySmall,
                      textAlign: TextAlign.center,
                    ),
                    const SizedBox(height: 24),
                    TextField(
                      controller: _passwordCtrl,
                      obscureText: _obscure,
                      onSubmitted: (_) => _unlockPassword(),
                      decoration: InputDecoration(
                        labelText: 'Master Password',
                        border: const OutlineInputBorder(),
                        suffixIcon: IconButton(
                          icon: Icon(_obscure ? Icons.visibility : Icons.visibility_off),
                          onPressed: () => setState(() => _obscure = !_obscure),
                        ),
                      ),
                    ),
                    if (_showSecretKeyField) ...[
                      const SizedBox(height: 12),
                      TextField(
                        controller: _secretKeyCtrl,
                        decoration: const InputDecoration(
                          labelText: 'Account Secret Key (A3-...)',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ],
                    Align(
                      alignment: Alignment.centerRight,
                      child: TextButton(
                        onPressed: () =>
                            setState(() => _showSecretKeyField = !_showSecretKeyField),
                        child: Text(_showSecretKeyField
                            ? 'Hide Account Secret Key'
                            : 'Use Account Secret Key'),
                      ),
                    ),
                    if (err != null) ...[
                      const SizedBox(height: 6),
                      Container(
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: Colors.redAccent.withValues(alpha: 0.14),
                          borderRadius: BorderRadius.circular(8),
                        ),
                        child: Text(err, style: const TextStyle(color: Colors.redAccent)),
                      ),
                    ],
                    const SizedBox(height: 16),
                    FilledButton.icon(
                      onPressed: _busy ? null : _unlockPassword,
                      icon: const Icon(Icons.vpn_key_outlined),
                      label: _busy
                          ? const SizedBox(
                              height: 18,
                              width: 18,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Text('Unlock Vault'),
                    ),
                    if (widget.controller.biometricsAvailable) ...[
                      const SizedBox(height: 12),
                      OutlinedButton.icon(
                        onPressed: _busy ? null : _unlockBiometrics,
                        icon: const Icon(Icons.fingerprint),
                        label: const Text('Unlock with Windows Hello / Biometrics'),
                      ),
                    ],
                    const SizedBox(height: 16),
                    const Divider(),
                    const SizedBox(height: 8),
                    Wrap(
                      alignment: WrapAlignment.spaceBetween,
                      children: [
                        TextButton.icon(
                          onPressed: _busy ? null : _openRecoveryDialog,
                          icon: const Icon(Icons.restore, size: 18),
                          label: const Text('Forgot Password? Use Recovery Key'),
                        ),
                        TextButton(
                          onPressed: _busy ? null : _openEraseVaultDialog,
                          style: TextButton.styleFrom(foregroundColor: Colors.redAccent),
                          child: const Text('Erase & Start Fresh'),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
