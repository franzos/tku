use std::io::Write;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::Result;
use chrono::{DateTime, Local, TimeZone, Utc};
use notify::{EventKind, RecursiveMode, Watcher};

use crate::aggregate::short_model_name;
use crate::cli::{self, Command};
use crate::cost::PricingMap;
use crate::exchange::ExchangeRate;
use crate::output::printable;
use crate::progress::Progress;
use crate::types::UsageRecord;

pub fn run(
    full: bool,
    watch_interval: u64,
    cli: &cli::Cli,
    pricing_source: &crate::pricing::PricingSource,
    currency: &str,
) -> Result<()> {
    let interval = Duration::from_secs(watch_interval);

    // Load pricing and exchange rate once upfront
    let pricing = crate::pricing::load_pricing(pricing_source, cli.offline)?;
    let exchange = crate::exchange::load_exchange_rate(currency, cli.offline);

    // The first full render clears the screen, warning included.
    if full {
        render(cli, &pricing, &exchange, full)?;
        crate::warn_unknown_names(cli);
    } else {
        crate::warn_unknown_names(cli);
        render(cli, &pricing, &exchange, full)?;
    }

    // Setup file watcher
    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if let Ok(event) = res {
            match event.kind {
                EventKind::Create(_) | EventKind::Modify(_) => {
                    let _ = tx.send(());
                }
                _ => {}
            }
        }
    })?;

    let watch_paths = crate::providers::all_watch_paths();
    if watch_paths.is_empty() {
        anyhow::bail!("No provider directories found to watch.");
    }

    for path in &watch_paths {
        watcher.watch(path, RecursiveMode::Recursive)?;
    }

    // Event loop with debounce
    while let Ok(()) = rx.recv() {
        // Debounce: drain any additional events within the interval
        let deadline = Instant::now() + interval;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match rx.recv_timeout(remaining) {
                Ok(()) => continue,
                Err(mpsc::RecvTimeoutError::Timeout) => break,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            }
        }

        render(cli, &pricing, &exchange, full)?;
    }

    Ok(())
}

/// The records to show and the label of the days they cover, as of `now`.
fn load<Tz: TimeZone>(cli: &cli::Cli, now: DateTime<Utc>, tz: &Tz) -> (Vec<UsageRecord>, String) {
    let range = crate::date_range(cli, now, tz);
    let since = range.map(|r| r.cutoff());
    let records = crate::scan(cli.prune, &Progress::new(false), since);
    let label = range.map(|r| r.label()).unwrap_or_default();
    (crate::select(records, range, cli), label)
}

fn render(
    cli: &cli::Cli,
    pricing: &dyn PricingMap,
    exchange: &ExchangeRate,
    full: bool,
) -> Result<()> {
    let (records, label) = load(cli, Utc::now(), &Local);

    if full {
        render_full(&records, cli, pricing, exchange)?;
    } else {
        render_compact(&records, cli, pricing, exchange, &label)?;
    }

    Ok(())
}

fn render_compact(
    records: &[UsageRecord],
    cli: &cli::Cli,
    pricing: &dyn PricingMap,
    exchange: &ExchangeRate,
    label: &str,
) -> Result<()> {
    if records.is_empty() {
        eprint!("\x1b[2K\r{label}: {}", exchange.format_cost(Some(0.0)));
        std::io::stderr().flush()?;
        return Ok(());
    }

    let buckets = crate::aggregate::aggregate(records, &cli.effective_command(), pricing);

    let bucket = match buckets.values().next() {
        Some(b) => b,
        None => {
            eprint!("\x1b[2K\r{label}: {}", exchange.format_cost(Some(0.0)));
            std::io::stderr().flush()?;
            return Ok(());
        }
    };

    let total_cost = exchange.format_cost(bucket.cost);

    // Per-model breakdown
    let model_parts: Vec<String> = bucket
        .details
        .iter()
        .filter(|d| d.cost.is_some_and(|c| c > 0.0))
        .map(|d| {
            format!(
                "{}: {}",
                printable(&short_model_name(&d.model)),
                exchange.format_cost(d.cost)
            )
        })
        .collect();

    let line = if model_parts.is_empty() {
        format!("{label}: {total_cost}")
    } else {
        format!("{label}: {total_cost} | {}", model_parts.join(", "))
    };

    eprint!("\x1b[2K\r{line}");
    std::io::stderr().flush()?;

    Ok(())
}

fn render_full(
    records: &[UsageRecord],
    cli: &cli::Cli,
    pricing: &dyn PricingMap,
    exchange: &ExchangeRate,
) -> Result<()> {
    // Clear screen and move cursor to top-left
    print!("\x1b[2J\x1b[H");
    std::io::stdout().flush()?;

    if records.is_empty() {
        println!("No usage records found.");
        return Ok(());
    }

    // Use Daily aggregation for full table display
    let mode = Command::Daily;
    let buckets = crate::aggregate::aggregate(records, &mode, pricing);
    let columns = cli::resolve_columns(cli.columns.clone());

    crate::output::print_table(&buckets, &columns, cli.breakdown, exchange);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::test_support::{record, same_org_registry};
    use crate::types::Provider;
    use chrono::{Duration, NaiveTime};
    use clap::Parser;

    #[test]
    fn watch_and_reports_select_the_same_records() {
        crate::storage::with_scratch_home("watch-select", || {
            let path = crate::paths::registry_file("claude").unwrap();
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, serde_json::to_vec(&same_org_registry()).unwrap()).unwrap();

            let now = Utc::now();
            let today = now.date_naive().and_time(NaiveTime::MIN).and_utc();
            let rec = |id: &str, account, days| UsageRecord {
                message_id: id.into(),
                ..record(account, today + Duration::days(days))
            };
            let (alice, bob) = (Some("acct-a@org-1"), Some("acct-b@org-1"));
            let records = vec![
                rec("alice", alice, 0),
                rec("bob", bob, 0),
                rec("bob old", bob, -1),
                UsageRecord {
                    project: "Other".into(),
                    ..rec("other", alice, 0)
                },
            ];
            let codex = UsageRecord {
                provider: Provider::Codex,
                ..rec("codex", None, 0)
            };
            let mut store = crate::storage::default_storage();
            store.insert("claude", std::path::Path::new("/s.jsonl"), 1, 1, records);
            store.insert("codex", std::path::Path::new("/t.jsonl"), 1, 1, vec![codex]);
            store.force_write();
            assert!(store.flush());
            drop(store);

            let day = now.date_naive().to_string();
            let since_today = ["--from", day.as_str()];
            let cases: [(&[&str], &[&str]); 5] = [
                (&[], &["alice", "bob", "other", "codex"]),
                (&["--account", "bob"], &["bob"]),
                (&["--project", "oth"], &["other"]),
                (&["--tool", "codex"], &["codex"]),
                (&["--tool", "nope"], &[]),
            ];
            for (filter, expected) in cases {
                let parse = |command| {
                    cli::Cli::parse_from([&["tku", command], &since_today[..], filter].concat())
                };
                let ids = |records: Vec<UsageRecord>| -> Vec<String> {
                    records.into_iter().map(|r| r.message_id).collect()
                };

                let cli = parse("daily");
                let range = crate::date_range(&cli, now, &Utc);
                let since = range.map(|r| r.cutoff());
                let scanned = crate::scan(false, &Progress::new(false), since);
                assert_eq!(ids(crate::select(scanned, range, &cli)), expected);

                let (records, label) = load(&parse("watch"), now, &Utc);
                assert_eq!(ids(records), expected);
                assert_eq!(label, day);
            }
        });
    }
}
