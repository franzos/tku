use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::cli::Command;
use crate::cost::PricingMap;
use crate::types::{AggregatedBucket, ModelBucketDetail, UsageRecord};

/// Shorten model names for display: strip `claude-` prefix and date suffixes.
/// "claude-opus-4-6" → "opus-4-6"
/// "claude-sonnet-4-5-20250929" → "sonnet-4-5"
/// "claude-haiku-4-5-20251001" → "haiku-4-5"
pub fn short_model_name(model: &str) -> String {
    let s = model.strip_prefix("claude-").unwrap_or(model);
    // Strip trailing date suffix (8 digits preceded by -)
    if s.len() > 9
        && s.as_bytes()[s.len() - 9] == b'-'
        && s[s.len() - 8..].chars().all(|c| c.is_ascii_digit())
    {
        s[..s.len() - 9].to_string()
    } else {
        s.to_string()
    }
}

/// Bucket key for grouping records.
/// For daily/monthly: the date/month string.
/// For session: "project | session_id".
pub fn bucket_key<'a>(record: &'a UsageRecord, mode: &Command) -> Cow<'a, str> {
    match mode {
        Command::Daily => record.timestamp.format("%Y-%m-%d").to_string().into(),
        Command::Monthly => record.timestamp.format("%Y-%m").to_string().into(),
        Command::Session => format!("{} | {}", record.project, record.session_id).into(),
        Command::Model => record.model.as_str().into(),
        Command::ModelBurn { .. } => record.model.as_str().into(),
        Command::Watch { .. } => "watch".into(),
        Command::Bar { .. } => "bar".into(),
        Command::Plot { .. } => "plot".into(),
        Command::Subscription { .. } => "subscription".into(),
        Command::Account { .. } => "account".into(),
        Command::Scrub { .. } => "scrub".into(),
        Command::Cache { .. } => "cache".into(),
    }
}

/// All per-key state accumulated during the hot loop, bundled to avoid
/// maintaining four separate maps keyed by the same string.
#[derive(Default)]
struct BucketState<'a> {
    bucket: AggregatedBucket,
    projects: BTreeSet<&'a str>,
    tools: BTreeSet<&'static str>,
    model_details: HashMap<&'a str, ModelBucketDetail>,
}

pub fn aggregate(
    records: &[UsageRecord],
    mode: &Command,
    pricing: &dyn PricingMap,
) -> BTreeMap<String, AggregatedBucket> {
    let mut states: HashMap<Cow<str>, BucketState> = HashMap::new();

    for r in records {
        let key = bucket_key(r, mode);
        let record_cost = pricing.cost_for_record(r);

        let state = states.entry(key).or_default();

        state.bucket.accumulate(
            r.input_tokens,
            r.output_tokens,
            r.cache_creation_input_tokens,
            r.cache_read_input_tokens,
            record_cost,
        );

        state.projects.insert(&r.project);
        state.tools.insert(r.provider.as_str());

        // Per-model detail
        let detail = state
            .model_details
            .entry(&r.model)
            .or_insert_with(|| ModelBucketDetail {
                model: r.model.clone(),
                input_tokens: 0,
                output_tokens: 0,
                cache_creation_input_tokens: 0,
                cache_read_input_tokens: 0,
                cost: None,
            });
        detail.accumulate(
            r.input_tokens,
            r.output_tokens,
            r.cache_creation_input_tokens,
            r.cache_read_input_tokens,
            record_cost,
        );
    }

    // Flatten BucketState into AggregatedBucket
    states
        .into_iter()
        .map(|(key, state)| {
            let mut bucket = state.bucket;

            let mut details: Vec<ModelBucketDetail> = state.model_details.into_values().collect();
            details.sort_by(|a, b| {
                b.cost
                    .unwrap_or(0.0)
                    .partial_cmp(&a.cost.unwrap_or(0.0))
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.model.cmp(&b.model))
            });
            bucket.models = details.iter().map(|d| short_model_name(&d.model)).collect();
            bucket.details = details;
            bucket.projects = state.projects.into_iter().map(String::from).collect();
            bucket.tools = state.tools.into_iter().map(String::from).collect();

            (key.into_owned(), bucket)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::test_support::{record, ts};
    use crate::cost::ModelPricing;

    struct NoPricing;
    impl PricingMap for NoPricing {
        fn get(&self, _: &str) -> Option<&ModelPricing> {
            None
        }
    }

    #[test]
    fn project_order_is_stable() {
        let names = ["h", "c", "a", "g", "e", "b", "f", "d"];
        let records: Vec<UsageRecord> = names
            .iter()
            .map(|name| UsageRecord {
                project: (*name).into(),
                model: (*name).into(),
                ..record(None, ts(0))
            })
            .collect();
        let buckets = aggregate(&records, &Command::Daily, &NoPricing);
        let bucket = &buckets["2026-01-01"];
        let sorted = ["a", "b", "c", "d", "e", "f", "g", "h"];
        assert_eq!(bucket.projects, sorted);
        assert_eq!(bucket.models, sorted);
    }
}
