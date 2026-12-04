import 'package:flutter/material.dart';
import '../../core/theme/aegis_theme.dart';
import '../../core/theme/theme_controller.dart';

class AppearanceDialog extends StatelessWidget {
  final ThemeController themeController;
  const AppearanceDialog({super.key, required this.themeController});

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: themeController,
      builder: (context, _) {
        return AlertDialog(
          title: const Row(
            children: [
              Icon(Icons.palette_outlined),
              SizedBox(width: 10),
              Text('Appearance & Themes'),
            ],
          ),
          content: SizedBox(
            width: 460,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  SwitchListTile(
                    contentPadding: EdgeInsets.zero,
                    title: const Text('Follow System Light / Dark Mode'),
                    subtitle: const Text('Auto-switches between Obsidian Shield and Daylight Vault'),
                    value: themeController.followSystem,
                    onChanged: themeController.setFollowSystem,
                  ),
                  const Divider(),
                  const SizedBox(height: 8),
                  for (final preset in AegisThemePreset.values) ...[
                    _ThemePresetCard(
                      preset: preset,
                      selected: !themeController.followSystem && themeController.preset == preset,
                      onTap: () => themeController.setPreset(preset),
                    ),
                    const SizedBox(height: 10),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            FilledButton(
              onPressed: () => Navigator.of(context).pop(),
              child: const Text('Done'),
            ),
          ],
        );
      },
    );
  }
}

class _ThemePresetCard extends StatelessWidget {
  final AegisThemePreset preset;
  final bool selected;
  final VoidCallback onTap;

  const _ThemePresetCard({
    required this.preset,
    required this.selected,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    return InkWell(
      borderRadius: BorderRadius.circular(12),
      onTap: onTap,
      child: Container(
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(12),
          border: Border.all(
            color: selected ? scheme.primary : Theme.of(context).dividerColor,
            width: selected ? 2 : 1,
          ),
        ),
        child: Row(
          children: [
            Container(
              width: 48,
              height: 36,
              decoration: BoxDecoration(
                color: preset.previewCanvas,
                borderRadius: BorderRadius.circular(8),
                border: Border.all(color: preset.previewAccent, width: 1.5),
              ),
              child: Center(
                child: Container(
                  width: 24,
                  height: 12,
                  decoration: BoxDecoration(
                    color: preset.previewSurface,
                    borderRadius: BorderRadius.circular(4),
                  ),
                  child: Align(
                    alignment: Alignment.centerRight,
                    child: Container(
                      width: 8,
                      height: 8,
                      margin: const EdgeInsets.only(right: 3),
                      decoration: BoxDecoration(
                        color: preset.previewAccent,
                        shape: BoxShape.circle,
                      ),
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(width: 14),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(preset.label, style: const TextStyle(fontWeight: FontWeight.w600)),
                  Text(preset.subtitle, style: Theme.of(context).textTheme.bodySmall),
                ],
              ),
            ),
            if (selected) Icon(Icons.check_circle, color: scheme.primary),
          ],
        ),
      ),
    );
  }
}
