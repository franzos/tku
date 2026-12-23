//! Persistent scrub state: the fingerprint salt and the false-positive
//! allowlist. Only salted hashes are stored — never a secret value.

use std::collections::HashMap;
use std::fs;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::atomic_write::atomic_write;
use crate::paths;
use crate::scrub::fingerprint;

const SALT_BYTES: usize = 32;

/// A detector supplied by the user in `scrub.toml`.
///
/// tku ships rules for the vendors it knows about, but every organisation has
/// internal key formats, and guessing at them from any one person's data is how
/// you end up shipping a pattern that is wrong for everyone else. This is the
/// supported way to add your own.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomDetector {
    pub id: String,
    pub pattern: String,
    /// Substrings every match must contain. Used as a prefilter — without one
    /// the pattern is run against every string in the corpus.
    #[serde(default)]
    pub literals: Vec<String>,
    /// Capture group holding the value to redact. 0 means the whole match.
    #[serde(default)]
    pub capture: usize,
    /// Keep this many leading bytes in the redaction, as `sk-or-v1-[REDACTED:…]`
    /// does. Omit to replace the whole value.
    #[serde(default)]
    pub mask_prefix: Option<usize>,
    /// Require the match to look like an opaque credential rather than code.
    /// Use for contextual patterns; leave off for a distinctive vendor prefix.
    #[serde(default)]
    pub shape: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ScrubState {
    pub salt: String,
    #[serde(default)]
    pub allow: Vec<String>,
    /// Declared last so TOML serialisation emits these tables after the scalars.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom: Vec<CustomDetector>,
}

impl ScrubState {
    pub fn new_random() -> Result<Self> {
        Ok(Self {
            salt: fingerprint::random_hex(SALT_BYTES)?,
            allow: Vec::new(),
            custom: Vec::new(),
        })
    }

    pub fn fingerprint(&self, value: &str) -> String {
        fingerprint::hash_hex(self.salt.as_bytes(), value)
    }

    /// Entries too short to identify a value are left out.
    pub fn allowed(&self) -> Allowed<'_> {
        let mut by_short: HashMap<&str, Vec<&str>> = HashMap::new();
        for entry in &self.allow {
            if let Some(short) = entry.get(..fingerprint::SHORT_LEN) {
                by_short.entry(short).or_default().push(entry);
            }
        }
        Allowed(by_short)
    }

    /// Accepts a full 64-hex hash or a prefix of one as printed in the report.
    /// Returns false when an entry already covers it.
    pub fn allow_hash(&mut self, hash: &str) -> bool {
        if self.allowed().contains(hash) {
            return false;
        }
        self.allow.push(hash.to_string());
        true
    }
}

/// The allowlist by short fingerprint, for the scan loop that tests every hit.
pub struct Allowed<'a>(HashMap<&'a str, Vec<&'a str>>);

impl Allowed<'_> {
    /// Whether an entry is `hash` or a prefix of it.
    pub fn contains(&self, hash: &str) -> bool {
        self.0
            .get(fingerprint::short(hash))
            .is_some_and(|entries| entries.iter().any(|e| hash.starts_with(e)))
    }
}

pub fn load_or_init() -> Result<ScrubState> {
    let Some(path) = paths::scrub_state_file() else {
        return ScrubState::new_random();
    };

    match fs::read_to_string(&path) {
        Ok(data) => {
            let mut state: ScrubState = toml::from_str(&data).with_context(|| {
                format!(
                    "unreadable scrub state at {}. Move it aside and re-run; \
                     regenerating the salt would invalidate every fingerprint \
                     already written into your transcripts.",
                    path.display()
                )
            })?;
            if state.salt.is_empty() {
                bail!(
                    "scrub state at {} has an empty salt. Move it aside and re-run.",
                    path.display()
                );
            }
            for entry in &mut state.allow {
                *entry = entry.trim().to_lowercase();
            }
            Ok(state)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let state = ScrubState::new_random()?;
            save(&state)?;
            Ok(state)
        }
        Err(e) => Err(e).with_context(|| format!("failed to read {}", path.display())),
    }
}

pub fn save(state: &ScrubState) -> Result<()> {
    let Some(path) = paths::scrub_state_file() else {
        return Ok(());
    };
    if let Some(parent) = path.parent() {
        paths::create_private_dir(parent)?;
    }
    let data = toml::to_string_pretty(state)?;
    atomic_write(&path, data.as_bytes(), Some(0o600))
        .with_context(|| format!("failed to write {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_is_idempotent_and_hash_only() {
        let mut s = ScrubState {
            salt: "deadbeef".into(),
            allow: Vec::new(),
            custom: Vec::new(),
        };
        let h = s.fingerprint(concat!("AKIAIO", "SFODNN7EXAMPLE"));
        assert!(s.allow_hash(&h));
        assert!(!s.allow_hash(&h));

        let allowed = s.allowed();
        assert!(allowed.contains(&s.fingerprint(concat!("AKIAIO", "SFODNN7EXAMPLE"))));
        assert!(!allowed.contains(&s.fingerprint(concat!("AKIAQN", "PYDW3K2LMNOPQR"))));
        assert!(!s.allow.iter().any(|a| a.contains("AKIA")));
    }

    #[test]
    fn state_round_trips_through_toml() {
        let mut s = ScrubState {
            salt: "abc123".into(),
            allow: Vec::new(),
            custom: Vec::new(),
        };
        let h = s.fingerprint("value-one");
        s.allow_hash(&h);
        let text = toml::to_string_pretty(&s).unwrap();
        let back: ScrubState = toml::from_str(&text).unwrap();
        assert_eq!(back.salt, "abc123");
        assert_eq!(back.allow.len(), 1);
        assert!(back.allowed().contains(&back.fingerprint("value-one")));
    }

    #[test]
    fn a_hand_written_allow_entry_is_normalized() {
        crate::storage::with_scratch_home("scrub-allow-case", || {
            let path = paths::scrub_state_file().unwrap();
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, "salt = \"s\"\nallow = [\" A3F91C04 \"]\n").unwrap();
            let state = load_or_init().unwrap();
            assert!(state.allowed().contains("a3f91c04ffff"));
        });
    }

    #[test]
    fn a_scrub_toml_written_by_toml_0_8_still_loads() {
        let text = r#"salt = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
allow = [
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
]

[[custom]]
id = "acme"
pattern = 'acme_[a-z"]{8}\d'
literals = ["acme_"]
capture = 0
mask_prefix = 5
shape = false
"#;
        let state: ScrubState = toml::from_str(text).unwrap();
        assert_eq!(
            state.salt,
            "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881"
        );
        assert_eq!(
            state.allow,
            [
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ]
        );
        assert_eq!(state.custom[0].pattern, r#"acme_[a-z"]{8}\d"#);
        assert_eq!(state.custom[0].mask_prefix, Some(5));
    }

    #[test]
    fn a_new_state_has_a_full_width_salt() {
        let s = ScrubState::new_random().unwrap();
        assert_eq!(s.salt.len(), SALT_BYTES * 2);
    }
}
