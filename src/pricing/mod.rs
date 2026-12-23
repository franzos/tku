mod litellm;
mod llmprices;
mod openrouter;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::atomic_write::atomic_write;
use crate::cost::{ModelPricing, PricingMap};
use crate::paths;

const CACHE_TTL_SECS: u64 = 24 * 60 * 60;
const MAX_RESPONSE_BYTES: u64 = 50 * 1024 * 1024;

#[derive(Debug, Clone, Default, ValueEnum, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum PricingSource {
    #[default]
    Litellm,
    Openrouter,
    Llmprices,
}

impl std::fmt::Display for PricingSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PricingSource::Litellm => write!(f, "litellm"),
            PricingSource::Openrouter => write!(f, "openrouter"),
            PricingSource::Llmprices => write!(f, "llmprices"),
        }
    }
}

pub struct CachedPricing {
    map: HashMap<String, ModelPricing>,
}

impl PricingMap for CachedPricing {
    fn get(&self, model: &str) -> Option<&ModelPricing> {
        self.map.get(model)
    }
}

fn cache_path(source: &PricingSource) -> Option<PathBuf> {
    paths::pricing_cache_file(&source.to_string())
}

fn cache_is_fresh(path: &PathBuf) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|d| d.as_secs() < CACHE_TTL_SECS)
        .unwrap_or(false)
}

fn fetch_raw(source: &PricingSource) -> Result<String> {
    let url = match source {
        PricingSource::Litellm => litellm::URL,
        PricingSource::Openrouter => openrouter::URL,
        PricingSource::Llmprices => llmprices::URL,
    };
    Ok(crate::http::agent()
        .get(url)
        .call()?
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()?)
}

fn parse_raw(source: &PricingSource, data: &str) -> Result<HashMap<String, ModelPricing>> {
    let map = match source {
        PricingSource::Litellm => litellm::parse_litellm_json(data),
        PricingSource::Openrouter => openrouter::parse_openrouter_json(data),
        PricingSource::Llmprices => llmprices::parse_llmprices_json(data),
    }?;
    if map.is_empty() {
        bail!("no usable prices");
    }
    Ok(map)
}

/// A price as a number or a numeric string. OpenRouter uses -1 for variable prices.
fn price(value: Option<&Value>) -> Option<f64> {
    let value = value?;
    value
        .as_f64()
        .or_else(|| value.as_str()?.parse().ok())
        .filter(|p: &f64| p.is_finite() && *p >= 0.0)
}

pub fn load_pricing(source: &PricingSource, offline: bool) -> Result<CachedPricing> {
    load_pricing_with(source, offline, || fetch_raw(source))
}

fn load_pricing_with(
    source: &PricingSource,
    offline: bool,
    fetch: impl FnOnce() -> Result<String>,
) -> Result<CachedPricing> {
    let cache = cache_path(source);
    let cached = || {
        let data = fs::read_to_string(cache.as_ref()?).ok()?;
        let map = parse_raw(source, &data).ok()?;
        Some(CachedPricing { map })
    };

    if offline {
        return cached()
            .with_context(|| format!("--offline: no valid pricing cache found for {source}"));
    }
    if cache.as_ref().is_some_and(cache_is_fresh) {
        if let Some(pricing) = cached() {
            return Ok(pricing);
        }
    }

    let fetched = fetch()
        .with_context(|| format!("Failed to fetch pricing data from {source}"))
        .and_then(|data| {
            let map = parse_raw(source, &data).context("Failed to parse pricing data")?;
            Ok((data, map))
        });
    let (data, map) = match fetched {
        Ok(fetched) => fetched,
        Err(e) => {
            let Some(pricing) = cached() else {
                return Err(e);
            };
            eprintln!("warning: using stale {source} prices: {e:#}");
            return Ok(pricing);
        }
    };

    // Write cache atomically — tmp + fsync + rename, so a concurrent reader
    // never sees a partial file.
    if let Some(ref path) = cache {
        if let Some(parent) = path.parent() {
            if let Err(e) = paths::create_private_dir(parent) {
                eprintln!("warning: failed to create pricing cache dir: {e}");
            }
        }
        if let Err(e) = atomic_write(path, data.as_bytes(), None) {
            eprintln!("warning: failed to save pricing cache: {e}");
        }
    }

    Ok(CachedPricing { map })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::with_scratch_home;

    const GOOD: &str = r#"{"m": {"input_cost_per_token": 1e-6, "output_cost_per_token": 2e-6}}"#;

    fn write_stale(data: &str) {
        let path = cache_path(&PricingSource::Litellm).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        fs::File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
    }

    fn load(fetch: impl FnOnce() -> Result<String>) -> Result<CachedPricing> {
        load_pricing_with(&PricingSource::Litellm, false, fetch)
    }

    #[test]
    fn a_stale_price_cache_survives_a_failed_fetch() {
        with_scratch_home("pricing-stale", || {
            let path = cache_path(&PricingSource::Litellm).unwrap();
            for response in [None, Some("<html>"), Some("{}")] {
                let fetch = || response.map(String::from).context("no network");

                write_stale(GOOD);
                let pricing = load(fetch).unwrap();
                assert_eq!(pricing.get("m").unwrap().input_cost_per_token, 1e-6);
                assert_eq!(fs::read_to_string(&path).unwrap(), GOOD);

                for unusable in ["{}", "{"] {
                    write_stale(unusable);
                    assert!(load(fetch).is_err(), "{response:?} {unusable}");
                }

                fs::remove_file(&path).unwrap();
                assert!(load(fetch).is_err(), "{response:?}");
                assert!(!path.exists(), "{response:?}");
            }

            write_stale("{}");
            load(|| Ok(GOOD.to_string())).unwrap();
            assert_eq!(fs::read_to_string(&path).unwrap(), GOOD);
        });
    }

    #[test]
    fn invalid_prices_are_never_stored() {
        let litellm = r#"{
            "negative": {"input_cost_per_token": -1, "output_cost_per_token": 1e-6},
            "ok": {"input_cost_per_token": 1e-6, "output_cost_per_token": 1e-6, "cache_read_input_token_cost": -1}
        }"#;
        let openrouter = r#"{"data": [
            {"id": "negative", "pricing": {"prompt": "-1", "completion": "-1"}},
            {"id": "infinite", "pricing": {"prompt": "0.1", "completion": "inf"}},
            {"id": "nan", "pricing": {"prompt": "NaN", "completion": "0.1"}},
            {"id": "ok", "pricing": {"prompt": "0.1", "completion": "0.1", "input_cache_read": "-1"}}
        ]}"#;
        let llmprices = r#"{"prices": [
            {"id": "negative", "input": 1, "output": -1},
            {"id": "ok", "input": 1, "output": 1, "input_cached": -1}
        ]}"#;
        for (source, data) in [
            (PricingSource::Litellm, litellm),
            (PricingSource::Openrouter, openrouter),
            (PricingSource::Llmprices, llmprices),
        ] {
            let map = parse_raw(&source, data).unwrap();
            assert_eq!(map.keys().collect::<Vec<_>>(), ["ok"], "{source}");
            assert_eq!(map["ok"].cache_read_input_token_cost, None, "{source}");
        }
    }
}
