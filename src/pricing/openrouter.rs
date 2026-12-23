use std::collections::HashMap;

use anyhow::Result;

use super::price;
use crate::cost::ModelPricing;

pub const URL: &str = "https://openrouter.ai/api/v1/models";

pub fn parse_openrouter_json(data: &str) -> Result<HashMap<String, ModelPricing>> {
    let raw: serde_json::Value = serde_json::from_str(data)?;
    let mut map = HashMap::new();
    let mut hyphenated = Vec::new();

    let Some(models) = raw.get("data").and_then(|d| d.as_array()) else {
        return Ok(map);
    };

    for model in models {
        let Some(id) = model.get("id").and_then(|v| v.as_str()) else {
            continue;
        };

        let pricing = model.get("pricing");

        let field = |name: &str| price(pricing.and_then(|p| p.get(name)));

        let input = field("prompt");
        let output = field("completion");

        let Some(input) = input else { continue };
        let Some(output) = output else { continue };

        let cache_read = field("input_cache_read");
        let cache_creation = field("input_cache_write");

        let mp = ModelPricing {
            input_cost_per_token: input,
            output_cost_per_token: output,
            cache_read_input_token_cost: cache_read,
            cache_creation_input_token_cost: cache_creation,
            cache_creation_1h_input_token_cost: crate::cost::resolve_cache_creation_1h_cost(
                input,
                cache_creation,
                field("input_cache_write_1h"),
            ),
            supports_fast_mode: false,
        };

        // Store under full ID (e.g. "anthropic/claude-opus-4-5")
        map.insert(id.to_string(), mp.clone());

        // Also store under short form (part after last '/')
        if let Some(short) = id.rsplit('/').next() {
            if short != id {
                map.entry(short.to_string()).or_insert_with(|| mp.clone());
            }
        }

        // OpenRouter writes "claude-opus-4.5" where Anthropic writes "claude-opus-4-5".
        if let Some(name) = id.strip_prefix("anthropic/").filter(|n| n.contains('.')) {
            hyphenated.push((name.replace('.', "-"), mp));
        }
    }

    for (name, mp) in hyphenated {
        map.entry(name).or_insert(mp);
    }

    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotted_claude_ids_match_with_hyphens() {
        let data = r#"{"data": [
            {"id": "anthropic/claude-opus-4.5", "pricing": {"prompt": "1", "completion": "1",
                "input_cache_write": "2", "input_cache_write_1h": "3"}},
            {"id": "anthropic/claude-sonnet-4.5", "pricing": {"prompt": "1", "completion": "1"}},
            {"id": "anthropic/claude-sonnet-4-5", "pricing": {"prompt": "7", "completion": "7"}},
            {"id": "openai/gpt-5.1", "pricing": {"prompt": "1", "completion": "1"}}
        ]}"#;
        let map = parse_openrouter_json(data).unwrap();
        let opus = &map["claude-opus-4-5"];
        assert_eq!(opus.cache_creation_1h_input_token_cost, Some(3.0));
        assert_eq!(map["claude-sonnet-4-5"].input_cost_per_token, 7.0);
        assert!(!map.contains_key("gpt-5-1"));
    }
}
