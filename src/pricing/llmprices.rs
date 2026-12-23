use std::collections::HashMap;

use anyhow::Result;

use super::price;
use crate::cost::{resolve_cache_creation_1h_cost, ModelPricing};

pub const URL: &str = "https://www.llm-prices.com/current-v1.json";

pub fn parse_llmprices_json(data: &str) -> Result<HashMap<String, ModelPricing>> {
    let root: serde_json::Value = serde_json::from_str(data)?;
    let mut map = HashMap::new();

    let Some(prices) = root.get("prices").and_then(|v| v.as_array()) else {
        return Ok(map);
    };

    for entry in prices {
        let Some(id) = entry.get("id").and_then(|v| v.as_str()) else {
            continue;
        };

        // Prices are per million tokens
        let per_token = |v| price(v).map(|p| p / 1_000_000.0);

        let Some(input) = per_token(entry.get("input")) else {
            continue;
        };
        let Some(output) = per_token(entry.get("output")) else {
            continue;
        };

        // Cache-write prices are keyed by lifetime: Anthropic has 5m and 1h, OpenAI 30m by default.
        let cache_write = |ttl| per_token(entry.get("cache_write").and_then(|w| w.get(ttl)));
        let cache_creation = cache_write("5m").or_else(|| cache_write("30m"));

        let mp = ModelPricing {
            input_cost_per_token: input,
            output_cost_per_token: output,
            cache_read_input_token_cost: per_token(entry.get("input_cached")),
            cache_creation_input_token_cost: cache_creation,
            cache_creation_1h_input_token_cost: resolve_cache_creation_1h_cost(
                input,
                cache_creation,
                cache_write("1h"),
            ),
            supports_fast_mode: false,
        };

        map.insert(id.to_string(), mp);
    }

    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_writes_are_read_per_lifetime() {
        let data = r#"{"prices": [
            {"id": "claude", "input": 4, "output": 20, "cache_write": {"5m": 5, "1h": 9}},
            {"id": "gpt", "input": 2, "output": 10, "cache_write": {"30m": 2.5, "12h": 5}},
            {"id": "none", "input": 2, "output": 10}
        ]}"#;
        let map = parse_llmprices_json(data).unwrap();
        assert_eq!(map["claude"].cache_creation_input_token_cost, Some(5e-6));
        assert_eq!(map["claude"].cache_creation_1h_input_token_cost, Some(9e-6));
        assert_eq!(map["gpt"].cache_creation_input_token_cost, Some(2.5e-6));
        assert_eq!(map["none"].cache_creation_input_token_cost, None);
    }
}
