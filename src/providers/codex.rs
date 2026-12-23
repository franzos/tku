use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};

use super::{
    compute_provider_roots, discover_and_parse_with, discover_files, parse_jsonl_lines,
    HomeFallback, Provider as ProviderDriver, XdgBase,
};
use crate::storage::Storage;
use crate::types::{Provider, UsageRecord};

pub struct CodexProvider;

impl ProviderDriver for CodexProvider {
    fn id(&self) -> Provider {
        Provider::Codex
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
        let files = discover_files(&roots, "jsonl");
        discover_and_parse_with(self.name(), files, storage, progress, prune, |path| {
            let session_id = session_id_from_path(path);
            parse_jsonl_file(path, &session_id)
        });
    }
}

fn compute_roots() -> Vec<PathBuf> {
    compute_provider_roots(
        Some("CODEX_HOME"),
        &["sessions"],
        &[
            HomeFallback {
                base: XdgBase::Home,
                subpaths: &[".codex", "sessions"],
            },
            HomeFallback {
                base: XdgBase::Config,
                subpaths: &["codex", "sessions"],
            },
        ],
    )
}

/// Session ID: relative path under sessions/, strip .jsonl, normalize to /
fn session_id_from_path(path: &Path) -> String {
    let path_str = path.to_string_lossy();
    if let Some(idx) = path_str.find("/sessions/") {
        let relative = &path_str[idx + "/sessions/".len()..];
        return relative
            .strip_suffix(".jsonl")
            .unwrap_or(relative)
            .replace('\\', "/");
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

fn project_from_cwd(parsed: &serde_json::Value) -> Option<String> {
    let cwd = parsed.get("payload")?.get("cwd")?.as_str()?;
    Some(Path::new(cwd).file_name()?.to_str()?.to_string())
}

#[derive(Clone, Copy, Default, PartialEq)]
struct TokenUsage {
    input: u64,
    output: u64,
    cached: u64,
    cache_write: u64,
}

impl TokenUsage {
    fn read(info: &serde_json::Value, name: &str) -> Option<Self> {
        let usage = info.get(name).filter(|v| v.is_object())?;
        let field = |name: &str| usage.get(name).and_then(|v| v.as_u64());
        Some(Self {
            input: field("input_tokens").unwrap_or(0),
            output: field("output_tokens").unwrap_or(0),
            cached: field("cached_input_tokens")
                .or_else(|| field("cache_read_input_tokens"))
                .unwrap_or(0),
            cache_write: field("cache_write_input_tokens").unwrap_or(0),
        })
    }

    fn since(self, prev: Self) -> Self {
        Self {
            input: self.input.saturating_sub(prev.input),
            output: self.output.saturating_sub(prev.output),
            cached: self.cached.saturating_sub(prev.cached),
            cache_write: self.cache_write.saturating_sub(prev.cache_write),
        }
    }
}

/// session_meta and turn_context lines carry the directory, turn_context the
/// model and token_count the usage.
fn parse_jsonl_file(path: &Path, session_id: &str) -> Option<Vec<UsageRecord>> {
    let mut last_model: Option<String> = None;
    let mut project: Option<String> = None;
    let mut prev_total: Option<TokenUsage> = None;

    parse_jsonl_lines(path, |line: &str| {
        // Fast path: only parse lines relevant to us
        let is_turn = line.contains("\"turn_context\"");
        if is_turn || (project.is_none() && line.contains("\"session_meta\"")) {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(line) {
                if project.is_none() {
                    project = project_from_cwd(&parsed);
                }
                if is_turn {
                    last_model = extract_model_from_turn_context(&parsed).or(last_model.take());
                }
            }
            return None;
        }

        if !line.contains("\"token_count\"") {
            return None;
        }

        let parsed: serde_json::Value = serde_json::from_str(line).ok()?;
        let project = project.as_deref().unwrap_or("codex");
        extract_token_event(&parsed, session_id, project, &last_model, &mut prev_total)
    })
}

fn extract_model_from_turn_context(parsed: &serde_json::Value) -> Option<String> {
    let payload = parsed.get("payload")?;

    // Try payload.info.model, payload.info.metadata.model, payload.model, payload.metadata.model
    if let Some(m) = payload
        .get("info")
        .and_then(|i| i.get("model"))
        .and_then(|v| v.as_str())
    {
        return Some(m.to_string());
    }
    if let Some(m) = payload
        .get("info")
        .and_then(|i| i.get("metadata"))
        .and_then(|md| md.get("model"))
        .and_then(|v| v.as_str())
    {
        return Some(m.to_string());
    }
    if let Some(m) = payload.get("model").and_then(|v| v.as_str()) {
        return Some(m.to_string());
    }
    if let Some(m) = payload
        .get("metadata")
        .and_then(|md| md.get("model"))
        .and_then(|v| v.as_str())
    {
        return Some(m.to_string());
    }

    None
}

fn extract_token_event(
    parsed: &serde_json::Value,
    session_id: &str,
    project: &str,
    last_model: &Option<String>,
    prev_total: &mut Option<TokenUsage>,
) -> Option<UsageRecord> {
    let payload = parsed.get("payload")?;

    // Verify this is a token_count event
    let event_type = payload.get("type").and_then(|v| v.as_str())?;
    if event_type != "token_count" {
        return None;
    }

    let info = payload.get("info")?;

    let timestamp_str = parsed.get("timestamp").and_then(|v| v.as_str())?;
    let timestamp: DateTime<Utc> = timestamp_str.parse().ok()?;

    // Model resolution: event fields first, then turn_context fallback
    let model = info
        .get("model")
        .and_then(|v| v.as_str())
        .or_else(|| {
            info.get("metadata")
                .and_then(|md| md.get("model"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| payload.get("model").and_then(|v| v.as_str()))
        .or_else(|| {
            payload
                .get("metadata")
                .and_then(|md| md.get("model"))
                .and_then(|v| v.as_str())
        })
        .map(|s| s.to_string())
        .or_else(|| last_model.clone())
        .unwrap_or_else(|| "unknown".to_string());

    let total = TokenUsage::read(info, "total_token_usage");
    let prev = *prev_total;
    if let Some(total) = total {
        // Codex repeats the last event when only the rate limits changed.
        if prev_total.replace(total) == Some(total) {
            return None;
        }
    }
    let usage = match TokenUsage::read(info, "last_token_usage") {
        Some(last) => last,
        None => total?.since(prev.unwrap_or_default()),
    };

    // Skip zero-token events
    if usage == TokenUsage::default() {
        return None;
    }

    let TokenUsage {
        input,
        output,
        cached,
        cache_write,
    } = usage;
    let message_id = format!("codex:{session_id}:{timestamp}:{input}:{output}");

    Some(UsageRecord {
        provider: Provider::Codex,
        session_id: session_id.to_string(),
        timestamp,
        project: project.to_string(),
        model,
        message_id,
        request_id: String::new(),
        // Codex counts cache reads and writes as part of the input.
        input_tokens: input.saturating_sub(cached).saturating_sub(cache_write),
        output_tokens: output,
        cache_creation_input_tokens: cache_write,
        cache_creation_1h_input_tokens: 0,
        cache_read_input_tokens: cached,
        fast_mode: false,
        account_uuid: None,
        aggregate: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cost::{ModelPricing, PricingMap};
    use crate::storage::{default_storage, with_scratch_home};

    const META: &str =
        r#"{"type":"session_meta","payload":{"id":"s","cwd":"/work/app","cli_version":"1"}}"#;
    const TURN: &str =
        r#"{"type":"turn_context","payload":{"cwd":"/work/other","model":"gpt-5.1-codex"}}"#;

    fn usage([input, cached, write, output]: [u64; 4]) -> String {
        format!(
            r#"{{"input_tokens":{input},"cached_input_tokens":{cached},"cache_write_input_tokens":{write},"output_tokens":{output}}}"#
        )
    }

    fn event(second: u32, total: Option<[u64; 4]>, last: Option<[u64; 4]>) -> String {
        let usage = |u: Option<[u64; 4]>| u.map_or("null".to_string(), usage);
        format!(
            r#"{{"timestamp":"2026-10-01T10:00:{second:02}Z","type":"event_msg","payload":{{"type":"token_count","info":{{"total_token_usage":{},"last_token_usage":{}}}}}}}"#,
            usage(total),
            usage(last)
        )
    }

    fn scan(lines: &[String]) -> Vec<UsageRecord> {
        with_scratch_home("codex", || {
            let path = compute_roots().remove(0).join("2026/s.jsonl");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let head = [META.to_string(), TURN.to_string()];
            std::fs::write(&path, [&head, lines].concat().join("\n")).unwrap();
            let mut store = default_storage();
            CodexProvider.discover_and_parse(store.as_mut(), None, false);
            let mut records = store.drain_all();
            records.sort_by_key(|r| r.timestamp);
            records
        })
    }

    fn tokens(records: &[UsageRecord]) -> Vec<[u64; 4]> {
        records
            .iter()
            .map(|r| {
                [
                    r.input_tokens,
                    r.cache_read_input_tokens,
                    r.cache_creation_input_tokens,
                    r.output_tokens,
                ]
            })
            .collect()
    }

    struct Gpt51Codex(ModelPricing);
    impl PricingMap for Gpt51Codex {
        fn get(&self, model: &str) -> Option<&ModelPricing> {
            (model == "gpt-5.1-codex").then_some(&self.0)
        }
    }

    #[test]
    fn codex_cached_input_is_charged_once() {
        let first = [1_000_000, 900_000, 0, 0];
        let records = scan(&[
            event(1, Some(first), Some(first)),
            event(2, None, Some([100, 40, 60, 10])),
            event(3, None, Some([10, 40, 60, 1])),
        ]);
        assert_eq!(
            tokens(&records),
            [[100_000, 900_000, 0, 0], [0, 40, 60, 10], [0, 40, 60, 1]]
        );
        assert_eq!(
            records[0].message_id,
            "codex:2026/s:2026-10-01 10:00:01 UTC:1000000:0"
        );
        assert_eq!(records[0].project, "app");

        let pricing = Gpt51Codex(ModelPricing {
            input_cost_per_token: 1.25e-6,
            output_cost_per_token: 1e-5,
            cache_read_input_token_cost: Some(1.25e-7),
            cache_creation_input_token_cost: None,
            cache_creation_1h_input_token_cost: None,
            supports_fast_mode: false,
        });
        let cost = pricing.cost_for_record(&records[0]).unwrap();
        assert!((cost - 0.2375).abs() < 1e-9, "{cost}");
    }

    #[test]
    fn a_repeated_codex_event_counts_once() {
        let (a, b) = ([10, 0, 0, 1], [30, 0, 0, 3]);
        let records = scan(&[
            event(1, Some(a), Some(a)),
            event(2, Some(a), Some(a)),
            // The total alone is measured against the previous one.
            event(3, Some(b), None),
            event(4, Some(b), Some([20, 0, 0, 2])),
            // The total restarts after a context reset.
            event(5, Some([0; 4]), Some([0; 4])),
            event(6, Some(a), Some(a)),
            event(7, None, Some(a)),
            event(8, None, Some(a)),
        ]);
        assert_eq!(tokens(&records), [a, [20, 0, 0, 2], a, a, a]);
    }
}
