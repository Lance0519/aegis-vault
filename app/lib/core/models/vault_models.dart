enum VaultItemKind {
  login('login', 'Login'),
  secureNote('secure_note', 'Secure Note'),
  paymentCard('payment_card', 'Payment Card'),
  identity('identity', 'Identity'),
  apiKey('api_key', 'API Key');

  final String wireName;
  final String label;
  const VaultItemKind(this.wireName, this.label);

  static VaultItemKind fromWire(String raw) {
    return VaultItemKind.values.firstWhere(
      (k) => k.wireName == raw,
      orElse: () => VaultItemKind.login,
    );
  }
}

class ItemSummary {
  final String itemId;
  final int revision;
  final String title;
  final String subtitle;
  final VaultItemKind kind;
  final String? folder;
  final List<String> tags;
  final bool favorite;
  final int updatedAtEpochMs;

  const ItemSummary({
    required this.itemId,
    required this.revision,
    required this.title,
    required this.subtitle,
    required this.kind,
    required this.folder,
    required this.tags,
    required this.favorite,
    required this.updatedAtEpochMs,
  });

  factory ItemSummary.fromJson(Map<String, dynamic> json) {
    return ItemSummary(
      itemId: json['item_id'] as String,
      revision: (json['revision'] as num).toInt(),
      title: json['title'] as String,
      subtitle: json['subtitle'] as String? ?? '',
      kind: VaultItemKind.fromWire(json['kind'] as String? ?? 'login'),
      folder: json['folder'] as String?,
      tags: (json['tags'] as List<dynamic>? ?? const []).cast<String>(),
      favorite: json['favorite'] as bool? ?? false,
      updatedAtEpochMs: (json['updated_at_epoch_ms'] as num).toInt(),
    );
  }
}

class LoginFields {
  final String username;
  final String password;
  final List<String> urls;
  final String? totpSecret;

  const LoginFields({
    required this.username,
    required this.password,
    this.urls = const [],
    this.totpSecret,
  });

  factory LoginFields.fromJson(Map<String, dynamic> json) => LoginFields(
        username: json['username'] as String? ?? '',
        password: json['password'] as String? ?? '',
        urls: (json['urls'] as List<dynamic>? ?? const []).cast<String>(),
        totpSecret: json['totp_secret'] as String?,
      );

  Map<String, dynamic> toJson() => {
        'username': username,
        'password': password,
        'urls': urls,
        if (totpSecret != null) 'totp_secret': totpSecret,
      };
}

class VaultItemPayload {
  final String title;
  final VaultItemKind kind;
  final String? folder;
  final List<String> tags;
  final bool favorite;
  final String notes;
  final LoginFields? login;

  const VaultItemPayload({
    required this.title,
    required this.kind,
    this.folder,
    this.tags = const [],
    this.favorite = false,
    this.notes = '',
    this.login,
  });

  factory VaultItemPayload.fromJson(Map<String, dynamic> json) {
    return VaultItemPayload(
      title: json['title'] as String? ?? '',
      kind: VaultItemKind.fromWire(json['kind'] as String? ?? 'login'),
      folder: json['folder'] as String?,
      tags: (json['tags'] as List<dynamic>? ?? const []).cast<String>(),
      favorite: json['favorite'] as bool? ?? false,
      notes: json['notes'] as String? ?? '',
      login: json['login'] != null
          ? LoginFields.fromJson(json['login'] as Map<String, dynamic>)
          : null,
    );
  }

  Map<String, dynamic> toJson() => {
        'title': title,
        'kind': kind.wireName,
        if (folder != null && folder!.isNotEmpty) 'folder': folder,
        'tags': tags,
        'favorite': favorite,
        'notes': notes,
        if (login != null) 'login': login!.toJson(),
      };
}

class PasswordStrength {
  final int score;
  final String crackTimeDisplay;
  final String? warning;
  final List<String> suggestions;
  final bool meetsMasterPolicy;

  const PasswordStrength({
    required this.score,
    required this.crackTimeDisplay,
    required this.warning,
    required this.suggestions,
    required this.meetsMasterPolicy,
  });

  factory PasswordStrength.fromJson(Map<String, dynamic> json) => PasswordStrength(
        score: (json['score'] as num).toInt(),
        crackTimeDisplay: json['crack_time_display'] as String? ?? '',
        warning: json['warning'] as String?,
        suggestions: (json['suggestions'] as List<dynamic>? ?? const []).cast<String>(),
        meetsMasterPolicy: json['meets_master_policy'] as bool? ?? false,
      );
}

class PasswordHealthReport {
  final int totalLogins;
  final List<String> weakItemIds;
  final List<List<String>> reusedGroups;

  const PasswordHealthReport({
    required this.totalLogins,
    required this.weakItemIds,
    required this.reusedGroups,
  });

  factory PasswordHealthReport.fromJson(Map<String, dynamic> json) => PasswordHealthReport(
        totalLogins: (json['total_logins'] as num).toInt(),
        weakItemIds: (json['weak_item_ids'] as List<dynamic>? ?? const []).cast<String>(),
        reusedGroups: (json['reused_groups'] as List<dynamic>? ?? const [])
            .map((g) => (g as List<dynamic>).cast<String>())
            .toList(),
      );
}
