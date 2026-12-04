import 'package:flutter/material.dart';
import 'aegis_theme.dart';

/// Renders sensitive strings (passwords, recovery keys, secret keys) in crisp
/// monospace with distinct color-coding for letters, digits, and symbols.
class ColorCodedSecretText extends StatelessWidget {
  final String secret;
  final double fontSize;
  final bool selectable;

  const ColorCodedSecretText({
    super.key,
    required this.secret,
    this.fontSize = 15,
    this.selectable = true,
  });

  @override
  Widget build(BuildContext context) {
    final tokens = AegisSemanticColors.of(context);
    final baseColor = Theme.of(context).colorScheme.onSurface;
    final baseStyle = TextStyle(
      fontFamily: 'monospace',
      fontSize: fontSize,
      fontWeight: FontWeight.w600,
      letterSpacing: 0.6,
      color: baseColor,
    );

    final spans = <TextSpan>[];
    for (final rune in secret.runes) {
      final ch = String.fromCharCode(rune);
      final Color color;
      if (rune >= 48 && rune <= 57) {
        color = tokens.digitColor;
      } else if ((rune >= 65 && rune <= 90) || (rune >= 97 && rune <= 122)) {
        color = baseColor;
      } else {
        color = tokens.symbolColor;
      }
      spans.add(TextSpan(text: ch, style: baseStyle.copyWith(color: color)));
    }

    final span = TextSpan(children: spans);
    if (selectable) {
      return SelectableText.rich(span);
    }
    return Text.rich(span);
  }
}
