use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::{
    compute_provider_roots, discover_and_parse_with, discover_files_with, read_json, HomeFallback,
    Provider as ProviderDriver, XdgBase,
};
use crate::storage::Storage;
use crate::types::{Provider, UsageRecord};

pub struct DroidProvider;

impl ProviderDriver for DroidProvider {
    fn id(&self) -> Provider {
        Provider::Droid
    }

    fn root_dirs(&self) -> Vec<PathBuf> {
        compute_roots()
    }

    fn discover_and_parse(
        &self,
        storage: &mut dyn Storage,
        progress: Option<&dyn Fn(usize, usize)>,
        prune: bool,
    ) {
        let roots = compute_roots();
        // Filter at walk time instead of post-processing the full json set —
        // droid only ever cares about `*.settings.json`.
        let files = discover_files_with(&roots, |p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".settings.json"))
        });

        discover_and_parse_with(
            self.name(),
            files,
            storage,
            progress,
            prune,
            parse_settings_file,
        );
    }
}

fn compute_roots() -> Vec<PathBuf> {
    compute_provider_roots(
        Some("FACTORY_HOME"),
        &["sessions"],
        &[HomeFallback {
            base: XdgBase::Home,
            subpaths: &[".factory", "sessions"],
        }],
    )
}

#[derive(Deserialize)]
struct DroidSettingsJson {
    #[serde(rename = "tokenUsage")]
    token_usage: Option<DroidTokenUsage>,
    #[serde(rename = "providerLockTimestamp")]
    provider_lock_timestamp: Option<String>,
    model: Option<String>,
}

#[derive(Deserialize)]
struct DroidTokenUsage {
    #[serde(rename = "inputTokens")]
    input_tokens: Option<u64>,
    #[serde(rename = "outputTokens")]
    output_tokens: Option<u64>,
    #[serde(rename = "cacheCreationTokens")]
    cache_creation_tokens: Option<u64>,
    #[serde(rename = "cacheReadTokens")]
    cache_read_tokens: Option<u64>,
}

/// Normalize model name: strip `custom:` prefix, remove `[Provider]` brackets,
/// lowercase, dots to hyphens in Claude names, collapse multiple hyphens.
fn normalize_model(raw: &str) -> String {
    let mut s = raw.to_string();

    // Strip custom: prefix
    if let Some(rest) = s.strip_prefix("custom:") {
        s = rest.to_string();
    }

    // Remove [Provider] bracket patterns
    while let Some(start) = s.find('[') {
        if let Some(end) = s[start..].find(']') {
            s = format!("{}{}", &s[..start], &s[start + end + 1..]);
        } else {
            break;
        }
    }

    s = s.to_lowercase();
    if s.starts_with("claude") {
        s = s.replace('.', "-");
    }

    // Collapse multiple hyphens
    while s.contains("--") {
        s = s.replace("--", "-");
    }

    s.trim_matches('-').to_string()
}

fn parse_settings_file(path: &Path) -> Option<Vec<UsageRecord>> {
    let Some(settings) = read_json::<DroidSettingsJson>(path)? else {
        return Some(Vec::new());
    };

    let token_usage = match settings.token_usage {
        Some(t) => t,
        None => return Some(Vec::new()),
    };

    let input = token_usage.input_tokens.unwrap_or(0);
    let output = token_usage.output_tokens.unwrap_or(0);

    if input == 0 && output == 0 {
        return Some(Vec::new());
    }

    let cache_creation = token_usage.cache_creation_tokens.unwrap_or(0);
    let cache_read = token_usage.cache_read_tokens.unwrap_or(0);

    let model = settings
        .model
        .as_deref()
        .map(normalize_model)
        .unwrap_or_else(|| "unknown".to_string());

    // Session ID: filename stem minus .settings suffix
    let session_id = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .strip_suffix(".settings")
        .unwrap_or("unknown")
        .to_string();

    let timestamp = settings
        .provider_lock_timestamp
        .as_ref()
        .and_then(|ts| ts.parse::<DateTime<Utc>>().ok())
        .unwrap_or_else(|| {
            std::fs::metadata(path)
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .and_then(|d| DateTime::<Utc>::from_timestamp(d.as_secs() as i64, 0))
                .unwrap_or_else(Utc::now)
        });

    let message_id = format!("droid:{session_id}:{timestamp}:{input}:{output}");

    Some(vec![UsageRecord {
        provider: Provider::Droid,
        session_id,
        timestamp,
        project: "droid".to_string(),
        model,
        message_id,
        request_id: String::new(),
        input_tokens: input,
        output_tokens: output,
        cache_creation_input_tokens: cache_creation,
        cache_creation_1h_input_tokens: 0,
        cache_read_input_tokens: cache_read,
        fast_mode: false,
        account_uuid: None,
        aggregate: false,
    }])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn droid_keeps_dots_for_other_vendors() {
        for (raw, name) in [
            ("custom:Claude-Opus-4.5-[Anthropic]", "claude-opus-4-5"),
            ("gpt-5.1-codex", "gpt-5.1-codex"),
            ("custom:GLM-4.6-[Z.AI]", "glm-4.6"),
        ] {
            assert_eq!(normalize_model(raw), name);
        }
    }
}
