use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::CryptoError;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|;:,.<>?";
const AMBIGUOUS: &[u8] = b"Il1O0o";

/// Curated unambiguous Diceware-style word subset for offline passphrase generation.
const PASSPHRASE_WORDS: &[&str] = &[
    "acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apex", "apron", "arbor",
    "arctic", "arrow", "aspen", "atlas", "atoll", "autumn", "badge", "basil", "beacon", "bison",
    "blade", "bliss", "bloom", "boulder", "breeze", "bridge", "bronze", "brook", "cabin", "cactus",
    "cairn", "canyon", "cargo", "carve", "cedar", "chalk", "charm", "cipher", "citadel", "clasp",
    "cliff", "cloak", "clover", "cobalt", "comet", "compass", "copper", "coral", "crane", "crest",
    "crown", "crystal", "cypress", "dagger", "dawn", "delta", "desert", "drift", "dune", "eagle",
    "echo", "eclipse", "elder", "ember", "emerald", "epoch", "falcon", "fathom", "fennel", "fern",
    "fjord", "flint", "flora", "forge", "fossil", "frost", "gale", "garnet", "glacier", "glade",
    "gleam", "granite", "grove", "harbor", "harvest", "haven", "hazel", "hearth", "helium",
    "heron", "hollow", "horizon", "indigo", "inlet", "iron", "island", "ivory", "jasper",
    "juniper", "kayak", "kelp", "kernel", "kestrel", "keystone", "kindle", "lagoon", "lantern",
    "larch", "laurel", "ledger", "lichen", "linden", "lotus", "lunar", "lynx", "magnet", "maple",
    "marble", "marsh", "meadow", "mercury", "mesa", "meteor", "mica", "mill", "mineral", "mint",
    "mirror", "mist", "monarch", "monolith", "moss", "myrtle", "nebula", "nectar", "nettle",
    "nickel", "nimbus", "north", "nutmeg", "oasis", "obsidian", "ochre", "olive", "onyx", "opal",
    "orbit", "orchid", "osprey", "otter", "owl", "oyster", "paddle", "palisade", "panther",
    "papyrus", "pebble", "pelican", "pepper", "perch", "petal", "pewter", "phoenix", "pine",
    "pinnacle", "pioneer", "plume", "polar", "poplar", "portal", "prairie", "prism", "prow",
    "pulse", "puma", "pyrite", "quartz", "quasar", "quill", "quiver", "radish", "rapids", "raven",
    "redwood", "reef", "relic", "ridge", "ripple", "river", "robin", "rowan", "ruby", "rudder",
    "rune", "sable", "saffron", "sage", "salmon", "sandal", "sapphire", "saturn", "scarab",
    "scepter", "sequoia", "shadow", "shale", "shelter", "shield", "shingle", "sierra", "signal",
    "silver", "slate", "solstice", "sonnet", "sorrel", "sparrow", "spire", "spruce", "starling",
    "steel", "stone", "storm", "stratus", "summit", "sundial", "swift", "sycamore", "talon",
    "tamarind", "tartan", "tempest", "terrace", "thistle", "timber", "titan", "topaz", "torch",
    "torrent", "tower", "trail", "trident", "tundra", "turbine", "umber", "uplift", "valley",
    "vanguard", "vault", "velvet", "verbena", "verdict", "vertex", "vesper", "vessel", "viaduct",
    "vigil", "violet", "vortex", "walnut", "warden", "watch", "weaver", "willow", "winter", "wren",
    "yarrow", "zenith", "zephyr",
];

pub const MIN_MASTER_PASSWORD_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordStrength {
    /// zxcvbn score from 0 (weakest) to 4 (strongest).
    pub score: u8,
    pub crack_time_display: String,
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
    pub meets_master_policy: bool,
}

/// Evaluates password strength using zxcvbn entropy estimation.
pub fn evaluate_password_strength(password: &str, user_inputs: &[&str]) -> PasswordStrength {
    let estimate = zxcvbn::zxcvbn(password, user_inputs);
    let score: u8 = estimate.score().into();
    let crack_time_display = estimate
        .crack_times()
        .offline_slow_hashing_1e4_per_second()
        .to_string();

    let (warning, suggestions) = match estimate.feedback() {
        Some(fb) => (
            fb.warning().map(|w| w.to_string()),
            fb.suggestions().iter().map(|s| s.to_string()).collect(),
        ),
        None => (None, Vec::new()),
    };

    let meets_master_policy = password.chars().count() >= MIN_MASTER_PASSWORD_LEN && score >= 3;

    PasswordStrength {
        score,
        crack_time_display,
        warning,
        suggestions,
        meets_master_policy,
    }
}

/// Validates that a new Master Password satisfies minimum length and entropy requirements.
pub fn enforce_master_password_policy(
    password: &str,
    user_inputs: &[&str],
) -> Result<PasswordStrength, CryptoError> {
    let strength = evaluate_password_strength(password, user_inputs);
    if password.chars().count() < MIN_MASTER_PASSWORD_LEN {
        return Err(CryptoError::WeakMasterPassword(format!(
            "master password must be at least {MIN_MASTER_PASSWORD_LEN} characters"
        )));
    }
    if strength.score < 3 {
        let reason = strength
            .warning
            .clone()
            .unwrap_or_else(|| "master password entropy is too low".to_string());
        return Err(CryptoError::WeakMasterPassword(reason));
    }
    Ok(strength)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordGeneratorConfig {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
}

impl Default for PasswordGeneratorConfig {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
        }
    }
}

/// Generates a cryptographically secure password using unbiased rejection sampling.
pub fn generate_password(
    config: &PasswordGeneratorConfig,
) -> Result<Zeroizing<String>, CryptoError> {
    if config.length < 8 || config.length > 128 {
        return Err(CryptoError::InvalidGeneratorConfig(
            "length must be between 8 and 128",
        ));
    }

    let mut groups: Vec<Vec<u8>> = Vec::new();
    let filter_set = |set: &[u8]| -> Vec<u8> {
        if config.exclude_ambiguous {
            set.iter()
                .copied()
                .filter(|b| !AMBIGUOUS.contains(b))
                .collect()
        } else {
            set.to_vec()
        }
    };

    if config.lowercase {
        groups.push(filter_set(LOWERCASE));
    }
    if config.uppercase {
        groups.push(filter_set(UPPERCASE));
    }
    if config.digits {
        groups.push(filter_set(DIGITS));
    }
    if config.symbols {
        groups.push(filter_set(SYMBOLS));
    }

    if groups.is_empty() {
        return Err(CryptoError::InvalidGeneratorConfig(
            "at least one character group must be enabled",
        ));
    }
    if config.length < groups.len() {
        return Err(CryptoError::InvalidGeneratorConfig(
            "length shorter than enabled character groups",
        ));
    }

    let mut full_pool: Vec<u8> = Vec::new();
    for g in &groups {
        full_pool.extend_from_slice(g);
    }

    let mut chars: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(config.length));
    // Guarantee at least one character from each enabled class.
    for g in &groups {
        let idx = unbiased_index(g.len());
        chars.push(g[idx]);
    }
    while chars.len() < config.length {
        let idx = unbiased_index(full_pool.len());
        chars.push(full_pool[idx]);
    }

    // Fisher-Yates shuffle with OS CSPRNG.
    for i in (1..chars.len()).rev() {
        let j = unbiased_index(i + 1);
        chars.swap(i, j);
    }

    let password = String::from_utf8(chars.to_vec())
        .map_err(|_| CryptoError::InvalidGeneratorConfig("non-utf8 charset"))?;
    Ok(Zeroizing::new(password))
}

/// Generates a random multi-word passphrase suitable for a Master Password.
pub fn generate_passphrase(
    word_count: usize,
    separator: &str,
) -> Result<Zeroizing<String>, CryptoError> {
    if !(4..=12).contains(&word_count) {
        return Err(CryptoError::InvalidGeneratorConfig(
            "word_count must be between 4 and 12",
        ));
    }

    let mut selected = Vec::with_capacity(word_count);
    for _ in 0..word_count {
        let idx = unbiased_index(PASSPHRASE_WORDS.len());
        selected.push(PASSPHRASE_WORDS[idx]);
    }
    Ok(Zeroizing::new(selected.join(separator)))
}

/// Uniformly picks an index in `0..upper` using rejection sampling to avoid modulo bias.
fn unbiased_index(upper: usize) -> usize {
    debug_assert!(upper > 0);
    let upper_u32 = upper as u32;
    let zone = u32::MAX - (u32::MAX % upper_u32);
    loop {
        let sample = OsRng.next_u32();
        if sample < zone {
            return (sample % upper_u32) as usize;
        }
    }
}
