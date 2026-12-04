import 'package:flutter/material.dart';

enum AegisThemePreset {
  obsidianShield(
    id: 'obsidian_shield',
    label: 'Obsidian Shield',
    subtitle: 'Deep navy dark mode for low eye strain',
    brightness: Brightness.dark,
    previewCanvas: Color(0xFF0B1120),
    previewSurface: Color(0xFF111827),
    previewAccent: Color(0xFF3B82F6),
  ),
  stealthOled(
    id: 'stealth_oled',
    label: 'Stealth OLED',
    subtitle: 'True black canvas for AMOLED battery savings',
    brightness: Brightness.dark,
    previewCanvas: Color(0xFF000000),
    previewSurface: Color(0xFF0D1117),
    previewAccent: Color(0xFF22D3EE),
  ),
  daylightVault(
    id: 'daylight_vault',
    label: 'Daylight Vault',
    subtitle: 'Crisp high-contrast light mode for bright spaces',
    brightness: Brightness.light,
    previewCanvas: Color(0xFFF8FAFC),
    previewSurface: Color(0xFFFFFFFF),
    previewAccent: Color(0xFF1D4ED8),
  ),
  highContrastTactical(
    id: 'high_contrast_tactical',
    label: 'High-Contrast Tactical',
    subtitle: 'WCAG AAA contrast with bold focus borders',
    brightness: Brightness.dark,
    previewCanvas: Color(0xFF000000),
    previewSurface: Color(0xFF121212),
    previewAccent: Color(0xFFFACC15),
  );

  final String id;
  final String label;
  final String subtitle;
  final Brightness brightness;
  final Color previewCanvas;
  final Color previewSurface;
  final Color previewAccent;

  const AegisThemePreset({
    required this.id,
    required this.label,
    required this.subtitle,
    required this.brightness,
    required this.previewCanvas,
    required this.previewSurface,
    required this.previewAccent,
  });

  static AegisThemePreset fromId(String? id) {
    return AegisThemePreset.values.firstWhere(
      (p) => p.id == id,
      orElse: () => AegisThemePreset.obsidianShield,
    );
  }
}

@immutable
class AegisSemanticColors extends ThemeExtension<AegisSemanticColors> {
  final Color securitySafe;
  final Color securityWarning;
  final Color securityDanger;
  final Color secretContainer;
  final Color digitColor;
  final Color symbolColor;

  const AegisSemanticColors({
    required this.securitySafe,
    required this.securityWarning,
    required this.securityDanger,
    required this.secretContainer,
    required this.digitColor,
    required this.symbolColor,
  });

  static AegisSemanticColors of(BuildContext context) {
    return Theme.of(context).extension<AegisSemanticColors>() ?? _darkTokens;
  }

  static const _darkTokens = AegisSemanticColors(
    securitySafe: Color(0xFF34D399),
    securityWarning: Color(0xFFFBBF24),
    securityDanger: Color(0xFFF87171),
    secretContainer: Color(0xFF070C18),
    digitColor: Color(0xFF38BDF8),
    symbolColor: Color(0xFFFBBF24),
  );

  static const _lightTokens = AegisSemanticColors(
    securitySafe: Color(0xFF059669),
    securityWarning: Color(0xFFD97706),
    securityDanger: Color(0xFFDC2626),
    secretContainer: Color(0xFFF1F5F9),
    digitColor: Color(0xFF0369A1),
    symbolColor: Color(0xFFB45309),
  );

  static const _highContrastTokens = AegisSemanticColors(
    securitySafe: Color(0xFF4ADE80),
    securityWarning: Color(0xFFFACC15),
    securityDanger: Color(0xFFFF5A5F),
    secretContainer: Color(0xFF0A0A0A),
    digitColor: Color(0xFF00E5FF),
    symbolColor: Color(0xFFFACC15),
  );

  @override
  AegisSemanticColors copyWith({
    Color? securitySafe,
    Color? securityWarning,
    Color? securityDanger,
    Color? secretContainer,
    Color? digitColor,
    Color? symbolColor,
  }) {
    return AegisSemanticColors(
      securitySafe: securitySafe ?? this.securitySafe,
      securityWarning: securityWarning ?? this.securityWarning,
      securityDanger: securityDanger ?? this.securityDanger,
      secretContainer: secretContainer ?? this.secretContainer,
      digitColor: digitColor ?? this.digitColor,
      symbolColor: symbolColor ?? this.symbolColor,
    );
  }

  @override
  AegisSemanticColors lerp(ThemeExtension<AegisSemanticColors>? other, double t) {
    if (other is! AegisSemanticColors) return this;
    return AegisSemanticColors(
      securitySafe: Color.lerp(securitySafe, other.securitySafe, t)!,
      securityWarning: Color.lerp(securityWarning, other.securityWarning, t)!,
      securityDanger: Color.lerp(securityDanger, other.securityDanger, t)!,
      secretContainer: Color.lerp(secretContainer, other.secretContainer, t)!,
      digitColor: Color.lerp(digitColor, other.digitColor, t)!,
      symbolColor: Color.lerp(symbolColor, other.symbolColor, t)!,
    );
  }
}

class AegisTheme {
  static ThemeData build(AegisThemePreset preset) {
    return switch (preset) {
      AegisThemePreset.obsidianShield => _buildTheme(
          brightness: Brightness.dark,
          seed: const Color(0xFF3B82F6),
          canvas: const Color(0xFF0B1120),
          card: const Color(0xFF111827),
          border: const Color(0xFF1F2937),
          borderWidth: 1,
          tokens: AegisSemanticColors._darkTokens,
        ),
      AegisThemePreset.stealthOled => _buildTheme(
          brightness: Brightness.dark,
          seed: const Color(0xFF22D3EE),
          canvas: const Color(0xFF000000),
          card: const Color(0xFF0D1117),
          border: const Color(0xFF1E293B),
          borderWidth: 1,
          tokens: AegisSemanticColors._darkTokens.copyWith(
            secretContainer: const Color(0xFF05080D),
          ),
        ),
      AegisThemePreset.daylightVault => _buildTheme(
          brightness: Brightness.light,
          seed: const Color(0xFF1D4ED8),
          canvas: const Color(0xFFF8FAFC),
          card: const Color(0xFFFFFFFF),
          border: const Color(0xFFE2E8F0),
          borderWidth: 1,
          tokens: AegisSemanticColors._lightTokens,
        ),
      AegisThemePreset.highContrastTactical => _buildTheme(
          brightness: Brightness.dark,
          seed: const Color(0xFFFACC15),
          canvas: const Color(0xFF000000),
          card: const Color(0xFF121212),
          border: const Color(0xFFFACC15),
          borderWidth: 2,
          tokens: AegisSemanticColors._highContrastTokens,
        ),
    };
  }

  static ThemeData _buildTheme({
    required Brightness brightness,
    required Color seed,
    required Color canvas,
    required Color card,
    required Color border,
    required double borderWidth,
    required AegisSemanticColors tokens,
  }) {
    final scheme = ColorScheme.fromSeed(
      seedColor: seed,
      brightness: brightness,
      surface: card,
    );

    return ThemeData(
      useMaterial3: true,
      brightness: brightness,
      colorScheme: scheme,
      scaffoldBackgroundColor: canvas,
      appBarTheme: AppBarTheme(
        backgroundColor: card,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        shape: Border(bottom: BorderSide(color: border, width: borderWidth)),
      ),
      cardTheme: CardThemeData(
        color: card,
        elevation: brightness == Brightness.light ? 0 : 2,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(14),
          side: BorderSide(color: border, width: borderWidth),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: brightness == Brightness.light
            ? const Color(0xFFF1F5F9)
            : canvas.withValues(alpha: 0.7),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: border, width: borderWidth),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(10),
          borderSide: BorderSide(color: border, width: borderWidth),
        ),
      ),
      extensions: [tokens],
    );
  }
}
