import 'package:flutter/material.dart';
import '../../core/models/vault_models.dart';
import '../../core/state/vault_controller.dart';
import '../../core/theme/theme_controller.dart';
import '../settings/appearance_sheet.dart';

class SetupVaultScreen extends StatefulWidget {
  final VaultController controller;
  final ThemeController? themeController;
  const SetupVaultScreen({
    super.key,
    required this.controller,
    this.themeController,
  });

  @override
  State<SetupVaultScreen> createState() => _SetupVaultScreenState();
}

class _SetupVaultScreenState extends State<SetupVaultScreen> {
  final _passwordCtrl = TextEditingController();
  final _confirmCtrl = TextEditingController();
  bool _obscure = true;
  bool _enableSecretKey = false;
  bool _submitting = false;
  PasswordStrength? _strength;
  String? _error;
  String? _recoveryKey;
  String? _accountSecretKey;

  void _onPasswordChanged(String value) {
    if (value.isEmpty) {
      setState(() => _strength = null);
      return;
    }
    setState(() {
      _strength = widget.controller.evaluatePassword(value);
      _error = null;
    });
  }

  void _suggestPassphrase() {
    final phrase = widget.controller.generatePassphrase(wordCount: 5, separator: '-');
    _passwordCtrl.text = phrase;
    _confirmCtrl.text = phrase;
    setState(() => _obscure = false);
    _onPasswordChanged(phrase);
  }

  Future<void> _submit() async {
    final pass = _passwordCtrl.text;
    if (pass != _confirmCtrl.text) {
      setState(() => _error = 'Master passwords do not match.');
      return;
    }
    setState(() {
      _submitting = true;
      _error = null;
    });
    try {
      final result = await widget.controller.createVault(
        masterPassword: pass,
        enableAccountSecretKey: _enableSecretKey,
      );
      if (mounted) {
        setState(() {
          _recoveryKey = result.recoveryKey;
          _accountSecretKey = result.accountSecretKey;
          _submitting = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e.toString();
          _submitting = false;
        });
      }
    }
  }

  @override
  void dispose() {
    _passwordCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);

    if (_recoveryKey != null) {
      return Scaffold(
        body: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 520),
            child: Card(
              margin: const EdgeInsets.all(24),
              child: Padding(
                padding: const EdgeInsets.all(28),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Icon(Icons.verified_user, size: 48, color: Color(0xFF34D399)),
                    const SizedBox(height: 16),
                    Text('Save Your Emergency Recovery Key',
                        style: theme.textTheme.headlineSmall, textAlign: TextAlign.center),
                    const SizedBox(height: 12),
                    Text(
                      'Aegis Vault uses zero-knowledge encryption. If you forget your Master Password, '
                      'this offline key is the ONLY way to recover your accounts.',
                      style: theme.textTheme.bodyMedium,
                    ),
                    const SizedBox(height: 16),
                    SelectableText(
                      _recoveryKey!,
                      style: const TextStyle(
                        fontFamily: 'monospace',
                        fontSize: 14,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                    if (_accountSecretKey != null) ...[
                      const SizedBox(height: 16),
                      Text('Account Secret Key (Required on New Devices):',
                          style: theme.textTheme.labelLarge),
                      const SizedBox(height: 6),
                      SelectableText(
                        _accountSecretKey!,
                        style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                      ),
                    ],
                    const SizedBox(height: 24),
                    FilledButton.icon(
                      onPressed: () {
                        setState(() {
                          _recoveryKey = null;
                          _accountSecretKey = null;
                        });
                      },
                      icon: const Icon(Icons.check_circle_outline),
                      label: const Text('I Have Saved My Recovery Key Offline'),
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      );
    }

    final score = _strength?.score ?? 0;
    final scoreColor = switch (score) {
      0 || 1 => Colors.redAccent,
      2 => Colors.orangeAccent,
      3 => Colors.lightGreenAccent,
      _ => const Color(0xFF34D399),
    };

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
            constraints: const BoxConstraints(maxWidth: 480),
            child: Card(
              child: Padding(
                padding: const EdgeInsets.all(28),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    const Icon(Icons.shield_outlined, size: 52, color: Color(0xFF60A5FA)),
                    const SizedBox(height: 12),
                    Text('Create Your Aegis Vault',
                        style: theme.textTheme.headlineSmall, textAlign: TextAlign.center),
                    const SizedBox(height: 8),
                    Text(
                      'Protected by Argon2id + XChaCha20-Poly1305 authenticated encryption.',
                      style: theme.textTheme.bodySmall,
                      textAlign: TextAlign.center,
                    ),
                    const SizedBox(height: 24),
                    TextField(
                      controller: _passwordCtrl,
                      obscureText: _obscure,
                      onChanged: _onPasswordChanged,
                      decoration: InputDecoration(
                        labelText: 'Master Password (12+ characters)',
                        border: const OutlineInputBorder(),
                        suffixIcon: IconButton(
                          icon: Icon(_obscure ? Icons.visibility : Icons.visibility_off),
                          onPressed: () => setState(() => _obscure = !_obscure),
                        ),
                      ),
                    ),
                    const SizedBox(height: 8),
                    if (_strength != null) ...[
                      LinearProgressIndicator(
                        value: (score + 1) / 5,
                        color: scoreColor,
                      ),
                      const SizedBox(height: 6),
                      Text(
                        'Strength: $score/4 • Est. crack time: ${_strength!.crackTimeDisplay}',
                        style: theme.textTheme.bodySmall?.copyWith(color: scoreColor),
                      ),
                    ],
                    Align(
                      alignment: Alignment.centerRight,
                      child: TextButton.icon(
                        onPressed: _suggestPassphrase,
                        icon: const Icon(Icons.auto_awesome, size: 18),
                        label: const Text('Generate Diceware Passphrase'),
                      ),
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      controller: _confirmCtrl,
                      obscureText: _obscure,
                      decoration: const InputDecoration(
                        labelText: 'Confirm Master Password',
                        border: OutlineInputBorder(),
                      ),
                    ),
                    const SizedBox(height: 12),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('Enable 128-bit Account Secret Key'),
                      subtitle: const Text('Recommended for zero-knowledge cloud sync'),
                      value: _enableSecretKey,
                      onChanged: (v) => setState(() => _enableSecretKey = v),
                    ),
                    if (_error != null) ...[
                      const SizedBox(height: 8),
                      Text(_error!, style: const TextStyle(color: Colors.redAccent)),
                    ],
                    const SizedBox(height: 20),
                    FilledButton(
                      onPressed: _submitting ? null : _submit,
                      child: _submitting
                          ? const SizedBox(
                              height: 18,
                              width: 18,
                              child: CircularProgressIndicator(strokeWidth: 2),
                            )
                          : const Text('Initialize Encrypted Vault'),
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
