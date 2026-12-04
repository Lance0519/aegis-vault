import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../../core/models/vault_models.dart';
import '../../core/state/vault_controller.dart';
import '../../core/theme/aegis_theme.dart';

class ProtectedExportDialog extends StatefulWidget {
  final VaultController controller;
  const ProtectedExportDialog({super.key, required this.controller});

  @override
  State<ProtectedExportDialog> createState() => _ProtectedExportDialogState();
}

class _ProtectedExportDialogState extends State<ProtectedExportDialog> {
  String _format = 'xlsx';
  final _masterPassCtrl = TextEditingController();
  final _secretKeyCtrl = TextEditingController();
  final _exportPassCtrl = TextEditingController();
  final _confirmExportPassCtrl = TextEditingController();

  bool _showSecretKey = false;
  bool _obscureExport = true;
  bool _busy = false;
  PasswordStrength? _exportStrength;
  String? _error;
  String? _savedPath;
  int _exportedCount = 0;

  void _onExportPassChanged(String value) {
    if (value.isEmpty) {
      setState(() => _exportStrength = null);
      return;
    }
    setState(() {
      _exportStrength = widget.controller.evaluatePassword(value);
      _error = null;
    });
  }

  void _generateExportPassphrase() {
    final phrase = widget.controller.generatePassphrase(wordCount: 5, separator: '-');
    _exportPassCtrl.text = phrase;
    _confirmExportPassCtrl.text = phrase;
    setState(() => _obscureExport = false);
    _onExportPassChanged(phrase);
  }

  Future<void> _runExport() async {
    if (_masterPassCtrl.text.isEmpty) {
      setState(() => _error = 'Please re-enter your Master Password to authorize export.');
      return;
    }
    if (_exportPassCtrl.text != _confirmExportPassCtrl.text) {
      setState(() => _error = 'Export passwords do not match.');
      return;
    }
    setState(() {
      _busy = true;
      _error = null;
    });

    try {
      final result = await widget.controller.exportProtectedArchive(
        masterPassword: _masterPassCtrl.text,
        accountSecretKey: _showSecretKey ? _secretKeyCtrl.text : null,
        exportPassword: _exportPassCtrl.text,
        format: _format,
      );
      _masterPassCtrl.clear();
      if (mounted) {
        setState(() {
          _savedPath = result.outputPath;
          _exportedCount = result.count;
          _busy = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e.toString();
          _busy = false;
        });
      }
    }
  }

  @override
  void dispose() {
    _masterPassCtrl.dispose();
    _secretKeyCtrl.dispose();
    _exportPassCtrl.dispose();
    _confirmExportPassCtrl.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final tokens = AegisSemanticColors.of(context);

    if (_savedPath != null) {
      return AlertDialog(
        title: Row(
          children: [
            Icon(Icons.verified_user, color: tokens.securitySafe),
            const SizedBox(width: 10),
            const Text('Encrypted Export Complete'),
          ],
        ),
        content: SizedBox(
          width: 460,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                _format == 'xlsx'
                    ? 'Exported $_exportedCount accounts into a native AES-256 password-protected Excel (.xlsx) workbook. '
                        'Double-click it in Excel or LibreOffice and enter your Export Password to open.'
                    : 'Exported $_exportedCount accounts into an AES-256 password-protected CSV archive (.csv.zip). '
                        'Open with 7-Zip, WinRAR, or macOS Archive Utility using your Export Password.',
              ),
              const SizedBox(height: 12),
              Container(
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: tokens.secretContainer,
                  borderRadius: BorderRadius.circular(8),
                ),
                child: SelectableText(
                  _savedPath!,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton.icon(
            onPressed: () {
              Clipboard.setData(ClipboardData(text: _savedPath!));
            },
            icon: const Icon(Icons.copy, size: 16),
            label: const Text('Copy Path'),
          ),
          if (Platform.isWindows)
            OutlinedButton.icon(
              onPressed: () {
                Process.run('explorer.exe', ['/select,', _savedPath!]);
              },
              icon: const Icon(Icons.folder_open, size: 16),
              label: const Text('Show in Explorer'),
            ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(),
            child: const Text('Done'),
          ),
        ],
      );
    }

    final score = _exportStrength?.score ?? 0;
    final scoreColor = score >= 3 ? tokens.securitySafe : tokens.securityWarning;

    return AlertDialog(
      title: const Row(
        children: [
          Icon(Icons.file_download_outlined),
          SizedBox(width: 10),
          Text('Password-Protected Export'),
        ],
      ),
      content: SizedBox(
        width: 470,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Text(
                'Excel (.xlsx) uses native Microsoft Office AES-256 password encryption and opens directly in Excel/LibreOffice. '
                'CSV (.csv.zip) uses WinZip AES-256 (open with 7-Zip/WinRAR/macOS). Zero plaintext files touch disk.',
              ),
              const SizedBox(height: 14),
              SegmentedButton<String>(
                segments: const [
                  ButtonSegment(
                    value: 'xlsx',
                    icon: Icon(Icons.table_chart_outlined),
                    label: Text('Excel (.xlsx)'),
                  ),
                  ButtonSegment(
                    value: 'csv',
                    icon: Icon(Icons.description_outlined),
                    label: Text('CSV (.csv.zip)'),
                  ),
                ],
                selected: {_format},
                onSelectionChanged: (set) => setState(() => _format = set.first),
              ),
              const SizedBox(height: 16),
              TextField(
                controller: _masterPassCtrl,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: 'Confirm Master Password (Re-Auth)',
                  border: OutlineInputBorder(),
                ),
              ),
              if (_showSecretKey) ...[
                const SizedBox(height: 10),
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
                  onPressed: () => setState(() => _showSecretKey = !_showSecretKey),
                  child: Text(_showSecretKey ? 'Hide Account Secret Key' : 'Include Account Secret Key'),
                ),
              ),
              const Divider(),
              const SizedBox(height: 8),
              TextField(
                controller: _exportPassCtrl,
                obscureText: _obscureExport,
                onChanged: _onExportPassChanged,
                decoration: InputDecoration(
                  labelText: 'Export Archive Password (12+ chars)',
                  border: const OutlineInputBorder(),
                  suffixIcon: Row(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      IconButton(
                        tooltip: 'Generate strong passphrase',
                        icon: const Icon(Icons.auto_awesome),
                        onPressed: _generateExportPassphrase,
                      ),
                      IconButton(
                        icon: Icon(_obscureExport ? Icons.visibility : Icons.visibility_off),
                        onPressed: () => setState(() => _obscureExport = !_obscureExport),
                      ),
                    ],
                  ),
                ),
              ),
              if (_exportStrength != null) ...[
                const SizedBox(height: 6),
                LinearProgressIndicator(value: (score + 1) / 5, color: scoreColor),
                const SizedBox(height: 4),
                Text(
                  'Archive Password Strength: $score/4',
                  style: TextStyle(fontSize: 12, color: scoreColor),
                ),
              ],
              const SizedBox(height: 10),
              TextField(
                controller: _confirmExportPassCtrl,
                obscureText: _obscureExport,
                decoration: const InputDecoration(
                  labelText: 'Confirm Export Password',
                  border: OutlineInputBorder(),
                ),
              ),
              if (_error != null) ...[
                const SizedBox(height: 10),
                Text(_error!, style: TextStyle(color: tokens.securityDanger)),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton.icon(
          onPressed: _busy ? null : _runExport,
          icon: const Icon(Icons.lock_outline, size: 18),
          label: _busy
              ? const SizedBox(
                  height: 16,
                  width: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Encrypt & Export'),
        ),
      ],
    );
  }
}
