import 'package:flutter/material.dart';
import '../../core/state/vault_controller.dart';
import '../../core/theme/aegis_theme.dart';
import '../../core/theme/color_coded_secret.dart';

class PasswordGeneratorDialog extends StatefulWidget {
  final VaultController controller;
  const PasswordGeneratorDialog({super.key, required this.controller});

  @override
  State<PasswordGeneratorDialog> createState() => _PasswordGeneratorDialogState();
}

class _PasswordGeneratorDialogState extends State<PasswordGeneratorDialog> {
  int _length = 20;
  bool _uppercase = true;
  bool _digits = true;
  bool _symbols = true;
  bool _excludeAmbiguous = false;
  late String _generated;

  @override
  void initState() {
    super.initState();
    _generated = _regenerate();
  }

  String _regenerate() {
    return widget.controller.generatePassword(
      length: _length,
      lowercase: true,
      uppercase: _uppercase,
      digits: _digits,
      symbols: _symbols,
      excludeAmbiguous: _excludeAmbiguous,
    );
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('CSPRNG Password Generator'),
      content: SizedBox(
        width: 420,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Container(
              padding: const EdgeInsets.all(14),
              decoration: BoxDecoration(
                color: AegisSemanticColors.of(context).secretContainer,
                borderRadius: BorderRadius.circular(10),
              ),
              child: ColorCodedSecretText(secret: _generated, fontSize: 16),
            ),
            const SizedBox(height: 16),
            Row(
              children: [
                Text('Length: $_length'),
                Expanded(
                  child: Slider(
                    min: 12,
                    max: 64,
                    divisions: 52,
                    value: _length.toDouble(),
                    onChanged: (v) => setState(() {
                      _length = v.round();
                      _generated = _regenerate();
                    }),
                  ),
                ),
              ],
            ),
            CheckboxListTile(
              dense: true,
              title: const Text('Uppercase (A-Z)'),
              value: _uppercase,
              onChanged: (v) => setState(() {
                _uppercase = v ?? true;
                _generated = _regenerate();
              }),
            ),
            CheckboxListTile(
              dense: true,
              title: const Text('Digits (0-9)'),
              value: _digits,
              onChanged: (v) => setState(() {
                _digits = v ?? true;
                _generated = _regenerate();
              }),
            ),
            CheckboxListTile(
              dense: true,
              title: const Text('Symbols (!@#\$...)'),
              value: _symbols,
              onChanged: (v) => setState(() {
                _symbols = v ?? true;
                _generated = _regenerate();
              }),
            ),
            CheckboxListTile(
              dense: true,
              title: const Text('Exclude ambiguous (I, l, 1, O, 0)'),
              value: _excludeAmbiguous,
              onChanged: (v) => setState(() {
                _excludeAmbiguous = v ?? false;
                _generated = _regenerate();
              }),
            ),
          ],
        ),
      ),
      actions: [
        TextButton.icon(
          onPressed: () => setState(() => _generated = _regenerate()),
          icon: const Icon(Icons.refresh),
          label: const Text('Regenerate'),
        ),
        FilledButton.icon(
          onPressed: () async {
            await widget.controller.copySecret(_generated);
            if (context.mounted) Navigator.of(context).pop(_generated);
          },
          icon: const Icon(Icons.copy),
          label: const Text('Use & Copy'),
        ),
      ],
    );
  }
}
