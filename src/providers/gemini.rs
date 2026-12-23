use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use super::{
    compute_provider_roots, discover_and_parse_with, discover_files, read_json, HomeFallback,
    Provider as ProviderDriver, XdgBase,
};
use crate::storage::Storage;
use crate::types::{Provider, UsageRecord};

pub struct GeminiProvider;

impl ProviderDriver for GeminiProvider {
    fn id(&self) -> Provider {
        Provider::Gemini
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
        let files = discover_files(&roots, "json");
        discover_and_parse_with(self.name(), files, storage, progress, prune, |path| {
            parse_session_file(path)
        });
    }
}

fn compute_roots() -> Vec<PathBuf> {
    compute_provider_roots(
        Some("GEMINI_HOME"),
        &["tmp"],
        &[HomeFallback {
            base: XdgBase::Home,
            subpaths: &[".gemini", "tmp"],
        }],
    )
}

#[derive(Deserialize)]
struct GeminiSession {
    #[serde(rename = "sessionId")]
    session_id: Option<String>,
    #[serde(rename = "projectHash")]
    project_hash: Option<String>,
    messages: Option<Vec<GeminiMessage>>,
}

#[derive(Deserialize)]
struct GeminiMessage {
    id: Option<String>,
    #[serde(rename = "type")]
    msg_type: Option<String>,
    model: Option<String>,
    tokens: Option<GeminiTokens>,
    timestamp: Option<String>,
}

#[derive(Deserialize)]
struct GeminiTokens {
    input: Option<u64>,
    output: Option<u64>,
    cached: Option<u64>,
    thoughts: Option<u64>,
    tool: Option<u64>,
}

fn parse_session_file(path: &Path) -> Option<Vec<UsageRecord>> {
    let Some(session) = read_json::<GeminiSession>(path)? else {
        return Some(Vec::new());
    };

    let session_id = session.session_id.unwrap_or_else(|| "unknown".to_string());
    let project = session
        .project_hash
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "gemini".to_string());

    let file_mtime = std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map(|d| DateTime::<Utc>::from_timestamp(d.as_secs() as i64, 0).unwrap_or_else(Utc::now));

    let messages = match session.messages {
        Some(m) => m,
        None => return Some(Vec::new()),
    };

    let mut records = Vec::new();

    for msg in &messages {
        let msg_type = match &msg.msg_type {
            Some(t) => t,
            None => continue,
        };
        if msg_type != "gemini" {
            continue;
        }

        let tokens = match &msg.tokens {
            Some(t) => t,
            None => continue,
        };

        let model = match &msg.model {
            Some(m) => m.clone(),
            None => continue,
        };

        let input = tokens.input.unwrap_or(0);
        let output = tokens.output.unwrap_or(0);
        let cached = tokens.cached.unwrap_or(0);
        let thoughts = tokens.thoughts.unwrap_or(0);
        let tool = tokens.tool.unwrap_or(0);

        if input == 0 && output == 0 && thoughts == 0 && tool == 0 {
            continue;
        }

        let timestamp = msg
            .timestamp
            .as_ref()
            .and_then(|ts| ts.parse::<DateTime<Utc>>().ok())
            .or(file_mtime)
            .unwrap_or_else(Utc::now);

        let msg_id_str = msg.id.as_deref().unwrap_or("unknown");
        let message_id = format!("gemini:{session_id}:{msg_id_str}");

        records.push(UsageRecord {
            provider: Provider::Gemini,
            session_id: session_id.clone(),
            timestamp,
            project: project.clone(),
            model,
            message_id,
            request_id: String::new(),
            // `cached` is part of `input`; `tool` and `thoughts` are counted apart.
            input_tokens: input.saturating_sub(cached).saturating_add(tool),
            output_tokens: output.saturating_add(thoughts),
            cache_creation_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_read_input_tokens: cached,
            fast_mode: false,
            account_uuid: None,
            aggregate: false,
        });
    }

    Some(records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::with_scratch_home;

    #[test]
    fn gemini_cache_is_charged_once_and_thinking_is_output() {
        with_scratch_home("gemini-tokens", || {
            let path = PathBuf::from(std::env::var_os("HOME").unwrap()).join("s.json");
            std::fs::write(
                &path,
                r#"{"sessionId":"s","messages":[
                    {"id":"a","type":"gemini","model":"m","tokens":{"input":100,"output":10,"cached":80,"thoughts":5,"tool":3,"total":118}},
                    {"id":"b","type":"gemini","model":"m","tokens":{"input":10,"output":1,"cached":80}}
                ]}"#,
            )
            .unwrap();
            let records = parse_session_file(&path).unwrap();
            let tokens =
                |r: &UsageRecord| (r.input_tokens, r.cache_read_input_tokens, r.output_tokens);
            assert_eq!(tokens(&records[0]), (23, 80, 15));
            assert_eq!(tokens(&records[1]), (0, 80, 1));
        });
    }
}
