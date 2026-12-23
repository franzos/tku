use std::fs;

use serde::Deserialize;

use crate::paths;
use crate::pricing::PricingSource;

#[derive(Debug, Deserialize, Default)]
pub struct Config {
    pub pricing_source: Option<PricingSource>,
    pub currency: Option<String>,
    /// Ceiling on a single provider's cache file. Past it, records older than
    /// 180, 90 and then 30 days are collapsed to daily totals rather than dropped.
    pub cache_max_bytes: Option<u64>,
    /// Days after which a cached file whose newest record is older is rolled up
    /// to one record per (session, UTC day, project, model, account, fast mode).
    /// Totals and costs stay exact; intra-day detail is lost, so `model-burn`
    /// active time over older ranges degrades. Below 35 days, rollups reach into
    /// the 35-day subscription window. Default 180, clamped to 1..=36500.
    pub rollup_after_days: Option<u32>,
    #[serde(default)]
    pub spawn: Option<SpawnConfig>,
}

pub const DEFAULT_ROLLUP_AFTER_DAYS: u32 = 180;
const MAX_ROLLUP_AFTER_DAYS: u32 = 36_500;

impl Config {
    pub fn rollup_after_days(&self) -> u32 {
        self.rollup_after_days
            .map_or(DEFAULT_ROLLUP_AFTER_DAYS, |d| {
                d.clamp(1, MAX_ROLLUP_AFTER_DAYS)
            })
    }

    /// Stands in for a config that exists but cannot be used: its limits are
    /// unknown, so nothing may be rolled up or compacted.
    fn unusable() -> Self {
        Self {
            cache_max_bytes: Some(u64::MAX),
            rollup_after_days: Some(MAX_ROLLUP_AFTER_DAYS),
            ..Self::default()
        }
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct SpawnConfig {
    pub ephemeral: Option<bool>,
}

pub fn load_config() -> Config {
    let Some(path) = paths::config_file() else {
        return Config::default();
    };

    let data = match fs::read_to_string(&path) {
        Ok(data) => data,
        // A dangling symlink is also `NotFound`, but a config was meant to be there.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.is_symlink() => {
            return Config::default()
        }
        Err(e) => {
            eprintln!("Warning: cannot read config at {}: {e}", path.display());
            return Config::unusable();
        }
    };

    match toml::from_str(&data) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("Warning: invalid config at {}: {}", path.display(), e);
            Config::unusable()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rollup_days(toml: &str) -> u32 {
        toml::from_str::<Config>(toml).unwrap().rollup_after_days()
    }

    #[test]
    fn rollup_after_days_defaults_and_clamps() {
        assert_eq!(rollup_days(""), DEFAULT_ROLLUP_AFTER_DAYS);
        assert_eq!(rollup_days("rollup_after_days = 0"), 1);
        assert_eq!(rollup_days("rollup_after_days = 1"), 1);
        assert_eq!(rollup_days("rollup_after_days = 35"), 35);
        assert_eq!(rollup_days("rollup_after_days = 36501"), 36_500);
    }

    #[test]
    fn configured_rollup_days_reads_config_toml() {
        crate::storage::with_scratch_home("config-rollup", || {
            let path = paths::config_file().unwrap();
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            assert_eq!(
                crate::storage::bitcode_store::configured_rollup_days(),
                DEFAULT_ROLLUP_AFTER_DAYS
            );
            fs::write(&path, "rollup_after_days = 0\n").unwrap();
            assert_eq!(crate::storage::bitcode_store::configured_rollup_days(), 1);
        });
    }
}
