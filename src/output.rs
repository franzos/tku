use std::collections::BTreeMap;

use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, ContentArrangement, Table};

use crate::aggregate::short_model_name;
use crate::burn;
use crate::exchange::ExchangeRate;
use crate::types::AggregatedBucket;

/// `text` for a single terminal line: control characters and bidirectional
/// overrides are shown as escapes such as `\u{1b}` and `\n`.
pub fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn format_tokens(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn column_header(col: &str) -> &str {
    match col {
        "period" => "Period",
        "input" => "Input",
        "output" => "Output",
        "cache_write" => "Cache Write",
        "cache_read" => "Cache Read",
        "cost" => "Cost",
        "models" => "Models",
        "tools" => "Tools",
        "projects" => "Projects",
        other => other,
    }
}

fn bucket_cell(col: &str, key: &str, bucket: &AggregatedBucket, exchange: &ExchangeRate) -> Cell {
    match col {
        "period" => Cell::new(printable(key)),
        "input" => Cell::new(format_tokens(bucket.input_tokens)),
        "output" => Cell::new(format_tokens(bucket.output_tokens)),
        "cache_write" => Cell::new(format_tokens(bucket.cache_creation_input_tokens)),
        "cache_read" => Cell::new(format_tokens(bucket.cache_read_input_tokens)),
        "cost" => Cell::new(exchange.format_cost(bucket.cost)),
        "models" => Cell::new(printable(&bucket.models.join(", "))),
        "tools" => Cell::new(bucket.tools.join(", ")),
        "projects" => Cell::new(printable(&bucket.projects.join(", "))),
        _ => Cell::new(""),
    }
}

fn detail_cell(
    col: &str,
    detail: &crate::types::ModelBucketDetail,
    exchange: &ExchangeRate,
) -> Cell {
    match col {
        "period" => Cell::new(format!("  {}", printable(&detail.model))),
        "input" => Cell::new(format_tokens(detail.input_tokens)),
        "output" => Cell::new(format_tokens(detail.output_tokens)),
        "cache_write" => Cell::new(format_tokens(detail.cache_creation_input_tokens)),
        "cache_read" => Cell::new(format_tokens(detail.cache_read_input_tokens)),
        "cost" => Cell::new(exchange.format_cost(detail.cost)),
        _ => Cell::new(""),
    }
}

pub fn print_table(
    buckets: &BTreeMap<String, AggregatedBucket>,
    columns: &[String],
    breakdown: bool,
    exchange: &ExchangeRate,
) {
    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED);
    table.set_content_arrangement(ContentArrangement::Dynamic);

    table.set_header(columns.iter().map(|c| Cell::new(column_header(c))));

    let mut totals = AggregatedBucket::default();

    for (key, bucket) in buckets {
        table.add_row(
            columns
                .iter()
                .map(|c| bucket_cell(c, key, bucket, exchange)),
        );

        if breakdown {
            for detail in &bucket.details {
                table.add_row(columns.iter().map(|c| detail_cell(c, detail, exchange)));
            }
        }

        totals.accumulate_from(bucket);
    }

    table.add_row(
        columns
            .iter()
            .map(|c| bucket_cell(c, "TOTAL", &totals, exchange)),
    );

    println!("{table}");
}

fn format_duration(secs: u64) -> String {
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    if hours > 0 {
        format!("{hours}h{mins:02}m")
    } else {
        format!("{mins}m")
    }
}

fn rate_cell(rate: Option<f64>, exchange: &ExchangeRate) -> Cell {
    match rate {
        Some(v) => Cell::new(exchange.format_cost(Some(v))),
        None => Cell::new("–"),
    }
}

fn tokens_rate_cell(rate: Option<f64>) -> Cell {
    match rate {
        Some(v) => Cell::new(format_tokens(v.round() as u64)),
        None => Cell::new("–"),
    }
}

fn burn_row_cells(row: &burn::ModelBurnRow, model: &str, exchange: &ExchangeRate) -> Vec<Cell> {
    vec![
        Cell::new(printable(model)),
        Cell::new(format_tokens(row.tokens)),
        Cell::new(exchange.format_cost(row.cost)),
        Cell::new(format_duration(row.active_secs)),
        tokens_rate_cell(row.tokens_per_min),
        rate_cell(row.cost_per_active_hour, exchange),
        rate_cell(row.cost_per_calendar_day, exchange),
    ]
}

pub fn print_burn_table(report: &burn::BurnReport, exchange: &ExchangeRate) {
    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED);
    table.set_content_arrangement(ContentArrangement::Dynamic);

    table.set_header(
        [
            "model",
            "tokens",
            "cost",
            "active",
            "tok/min",
            "$/act-hr",
            "$/cal-day",
        ]
        .into_iter()
        .map(Cell::new),
    );

    for row in &report.rows {
        table.add_row(burn_row_cells(row, &short_model_name(&row.model), exchange));
    }

    table.add_row(burn_row_cells(&report.total, "ALL", exchange));

    println!("{table}");
}

pub fn print_burn_json(report: &burn::BurnReport, exchange: &ExchangeRate) {
    let entry = |row: &burn::ModelBurnRow| {
        serde_json::json!({
            "model": row.model,
            "tokens": row.tokens,
            "cost": row.cost.map(|c| exchange.convert(c)),
            "active_seconds": row.active_secs,
            "tokens_per_min": row.tokens_per_min,
            "cost_per_active_hour": row.cost_per_active_hour.map(|c| exchange.convert(c)),
            "cost_per_calendar_day": row.cost_per_calendar_day.map(|c| exchange.convert(c)),
            "currency": exchange.code,
        })
    };

    let mut arr: Vec<serde_json::Value> = report.rows.iter().map(entry).collect();
    arr.push(entry(&report.total));

    println!("{}", serde_json::to_string_pretty(&arr).unwrap_or_default());
}

/// Waybar CSS class for the bar widget. Stringified for JSON consumers
/// (waybar keys CSS rules on these literal names; do not rename).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BarClass {
    Normal,
    Warning,
    Critical,
}

impl BarClass {
    fn as_str(&self) -> &'static str {
        match self {
            BarClass::Normal => "normal",
            BarClass::Warning => "warning",
            BarClass::Critical => "critical",
        }
    }

    /// Pick a class from a cost and its optional warn/critical thresholds.
    /// Critical wins over warning; either threshold being `None` disables it.
    /// Matches waybar's semantics: `>=` on the threshold trips the class.
    fn from_cost(cost: f64, warn: Option<f64>, critical: Option<f64>) -> Self {
        if critical.is_some_and(|t| cost >= t) {
            BarClass::Critical
        } else if warn.is_some_and(|t| cost >= t) {
            BarClass::Warning
        } else {
            BarClass::Normal
        }
    }
}

pub fn print_bar(
    bucket: Option<&AggregatedBucket>,
    template: &str,
    warn: Option<f64>,
    critical: Option<f64>,
    period_label: &str,
    exchange: &ExchangeRate,
) {
    let empty = AggregatedBucket::default();
    let has_usage = bucket.is_some();
    let bucket = bucket.unwrap_or(&empty);

    let cost = bucket.cost.unwrap_or(0.0);
    let converted_cost = exchange.convert(cost);
    let cost_str = exchange.format_cost(Some(cost));

    let text = template
        .replace("{cost}", &cost_str)
        .replace("{input}", &format_tokens(bucket.input_tokens))
        .replace("{output}", &format_tokens(bucket.output_tokens))
        .replace("{models}", &bucket.models.join(", "))
        .replace("{projects}", &bucket.projects.join(", "));

    let mut tooltip = if has_usage {
        format!("{}: {}", period_label, cost_str)
    } else {
        "No usage".to_string()
    };
    for detail in &bucket.details {
        let detail_cost = exchange.format_cost(detail.cost);
        tooltip.push_str(&format!(
            "\n  {}: {}",
            short_model_name(&detail.model),
            detail_cost
        ));
    }

    let class = BarClass::from_cost(converted_cost, warn, critical).as_str();

    let output = serde_json::json!({
        "text": text,
        "tooltip": tooltip,
        "class": class,
        "currency": exchange.code,
    });
    println!("{}", serde_json::to_string(&output).unwrap_or_default());
}

pub fn print_json(buckets: &BTreeMap<String, AggregatedBucket>, exchange: &ExchangeRate) {
    let json: BTreeMap<&str, serde_json::Value> = buckets
        .iter()
        .map(|(key, bucket)| {
            let details: Vec<serde_json::Value> = bucket
                .details
                .iter()
                .map(|d| {
                    serde_json::json!({
                        "model": d.model,
                        "input_tokens": d.input_tokens,
                        "output_tokens": d.output_tokens,
                        "cache_creation_input_tokens": d.cache_creation_input_tokens,
                        "cache_read_input_tokens": d.cache_read_input_tokens,
                        "cost": d.cost.map(|c| exchange.convert(c)),
                    })
                })
                .collect();

            (
                key.as_str(),
                serde_json::json!({
                    "currency": exchange.code,
                    "input_tokens": bucket.input_tokens,
                    "output_tokens": bucket.output_tokens,
                    "cache_creation_input_tokens": bucket.cache_creation_input_tokens,
                    "cache_read_input_tokens": bucket.cache_read_input_tokens,
                    "cost": bucket.cost.map(|c| exchange.convert(c)),
                    "models": bucket.models,
                    "projects": bucket.projects,
                    "details": details,
                }),
            )
        })
        .collect();

    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printable_escapes_only_what_a_terminal_acts_on() {
        assert_eq!(
            printable("a\x1b[2J\x07\x7f\u{9b}\u{202e}\u{2066}\n\r\tb"),
            r"a\u{1b}[2J\u{7}\u{7f}\u{9b}\u{202e}\u{2066}\n\r\tb"
        );
        let ordinary = "naïve \"路\" ภาษา ├─ \\n 👩\u{200d}💻";
        assert_eq!(printable(ordinary), ordinary);
    }

    #[test]
    fn bar_class_as_str_is_stable() {
        // These literal names are keyed by waybar CSS — renaming breaks users.
        assert_eq!(BarClass::Normal.as_str(), "normal");
        assert_eq!(BarClass::Warning.as_str(), "warning");
        assert_eq!(BarClass::Critical.as_str(), "critical");
    }

    #[test]
    fn from_cost_picks_critical_when_over_critical_threshold() {
        assert_eq!(
            BarClass::from_cost(10.0, Some(5.0), Some(10.0)),
            BarClass::Critical
        );
        assert_eq!(
            BarClass::from_cost(11.0, Some(5.0), Some(10.0)),
            BarClass::Critical
        );
    }

    #[test]
    fn from_cost_picks_warning_when_over_warn_but_under_critical() {
        assert_eq!(
            BarClass::from_cost(5.0, Some(5.0), Some(10.0)),
            BarClass::Warning
        );
        assert_eq!(
            BarClass::from_cost(7.5, Some(5.0), Some(10.0)),
            BarClass::Warning
        );
    }

    #[test]
    fn from_cost_picks_normal_under_both_thresholds() {
        assert_eq!(
            BarClass::from_cost(4.99, Some(5.0), Some(10.0)),
            BarClass::Normal
        );
        assert_eq!(BarClass::from_cost(0.0, None, None), BarClass::Normal);
    }

    #[test]
    fn from_cost_handles_missing_thresholds() {
        // critical alone
        assert_eq!(
            BarClass::from_cost(100.0, None, Some(10.0)),
            BarClass::Critical
        );
        // warn alone
        assert_eq!(
            BarClass::from_cost(100.0, Some(10.0), None),
            BarClass::Warning
        );
        // neither
        assert_eq!(BarClass::from_cost(100.0, None, None), BarClass::Normal);
    }
}
