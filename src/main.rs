mod accounts;
mod aggregate;
mod atomic_write;
mod burn;
mod cli;
mod config;
mod cost;
mod creds;
mod dedup;
mod exchange;
mod graph;
mod http;
mod lock;
mod migrate;
mod output;
mod paths;
mod pricing;
mod progress;
mod providers;
mod scrub;
mod spawn;
mod storage;
mod subscription;
mod types;
mod watch;

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::str::FromStr;

use anyhow::{bail, Result};
use chrono::{
    DateTime, Datelike, Duration, Local, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc,
};
use clap::Parser;

use cli::Cli;
use cost::PricingMap;
use output::printable;
use types::{Provider, UsageRecord};

/// Whole days as a half-open span of instants.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Range {
    from: NaiveDate,
    to: NaiveDate,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

impl Range {
    /// The days `from` to `to`, both included, as `tz` counts them.
    fn days<Tz: TimeZone>(from: NaiveDate, to: NaiveDate, tz: &Tz) -> Self {
        Self {
            from,
            to,
            start: day_start(from, tz),
            end: to
                .succ_opt()
                .map_or(DateTime::<Utc>::MAX_UTC, |next| day_start(next, tz)),
        }
    }

    fn contains(&self, at: DateTime<Utc>) -> bool {
        self.start <= at && at < self.end
    }

    /// One day before the start: a message's earliest copy decides its day, so
    /// copies from just before the range must reach `dedup`.
    fn cutoff(&self) -> DateTime<Utc> {
        self.start
            .checked_sub_signed(Duration::days(1))
            .unwrap_or(DateTime::<Utc>::MIN_UTC)
    }

    fn label(&self) -> String {
        if self.from == self.to {
            self.from.to_string()
        } else {
            format!("{} — {}", self.from, self.to)
        }
    }
}

/// The first instant of `day` in `tz`, after midnight where the clock skips it.
fn day_start<Tz: TimeZone>(day: NaiveDate, tz: &Tz) -> DateTime<Utc> {
    instant_at(day.and_time(NaiveTime::MIN), tz)
}

/// The first instant at which clocks in `tz` show `local`, or a later time where they skip it.
fn instant_at<Tz: TimeZone>(local: NaiveDateTime, tz: &Tz) -> DateTime<Utc> {
    (0..=24 * 60)
        .find_map(|minute| {
            let local = local.checked_add_signed(Duration::minutes(minute))?;
            tz.from_local_datetime(&local).earliest()
        })
        .map_or_else(|| local.and_utc(), |at| at.with_timezone(&Utc))
}

/// The span the command reports on: days in `tz` for its own periods, UTC days
/// for `--from` and `--to`. `None` when it covers every record.
fn date_range<Tz: TimeZone>(cli: &Cli, now: DateTime<Utc>, tz: &Tz) -> Option<Range> {
    let today = now.with_timezone(tz).date_naive();
    let first_day = match cli.effective_command() {
        cli::Command::Subscription { .. } => return None,
        cli::Command::Plot { period, relative } => {
            let start = graph::bucket_starts(&period, relative, now, tz)[0];
            let first_day = start.with_timezone(tz).date_naive();
            return Some(Range {
                start,
                ..Range::days(first_day, today, tz)
            });
        }
        cli::Command::Bar { period, .. } => match period {
            cli::BarPeriod::Today => today,
            cli::BarPeriod::Week => today - Duration::days(6),
            cli::BarPeriod::Month => today.with_day(1).unwrap_or(today),
        },
        cli::Command::Watch { .. } if cli.from.is_none() && cli.to.is_none() => today,
        _ => {
            let (from, to) = match (cli.from, cli.to) {
                (Some(f), Some(t)) => (f, t),
                (Some(f), None) => (f, now.date_naive()),
                (None, Some(t)) => (NaiveDate::from_ymd_opt(2020, 1, 1).unwrap_or(t), t),
                (None, None) => return None,
            };
            return Some(Range::days(from, to, &Utc));
        }
    };
    Some(Range::days(first_day, today, tz))
}

/// Refresh the store and return its records, each message once. Records older
/// than `since` are dropped first.
fn scan(
    prune: bool,
    progress: &progress::Progress,
    since: Option<DateTime<Utc>>,
) -> Vec<UsageRecord> {
    let mut store = storage::default_storage();
    providers::scan_all(store.as_mut(), progress, prune);
    store.flush();
    let mut records = store.drain_all();
    if let Some(since) = since {
        records.retain(|r| r.timestamp >= since);
    }
    dedup::dedup(records)
}

/// The records in `range` that pass `--project`, `--tool` and `--account`.
fn select(records: Vec<UsageRecord>, range: Option<Range>, cli: &Cli) -> Vec<UsageRecord> {
    let project = cli.project.as_ref().map(|p| p.to_lowercase());
    // `Some(None)` is a name no provider has, which matches no record.
    let tool = cli.tool.as_ref().map(|t| Provider::from_str(t).ok());
    let registry = accounts::load_registry("claude");
    records
        .into_iter()
        .filter(|r| range.is_none_or(|range| range.contains(r.timestamp)))
        .filter(|r| {
            project
                .as_ref()
                .is_none_or(|p| r.project.to_lowercase().contains(p))
        })
        .filter(|r| tool.is_none_or(|t| t == Some(r.provider)))
        .filter(|r| matches_account(r, cli.account.as_deref(), &registry))
        .collect()
}

fn bar_period_label(period: &cli::BarPeriod) -> &'static str {
    match period {
        cli::BarPeriod::Today => "Today",
        cli::BarPeriod::Week => "Week",
        cli::BarPeriod::Month => "Month",
    }
}

/// Does this record belong to `account`? `None` matches every record.
fn matches_account(
    record: &UsageRecord,
    account: Option<&str>,
    registry: &accounts::Registry,
) -> bool {
    let Some(name) = account else {
        return true;
    };
    record.provider == Provider::Claude
        && registry.owner_of(record.account_uuid.as_deref(), record.timestamp) == Some(name)
}

/// Tell the user when `--tool` or `--account` names nothing tku knows.
fn warn_unknown_names(cli: &Cli) {
    if let Some(tool) = &cli.tool {
        if Provider::from_str(tool).is_err() {
            eprintln!("warning: unknown tool '{tool}', no records match");
        }
    }
    if let Some(name) = &cli.account {
        let registry = accounts::load_registry("claude");
        // Records of a removed account keep its name through the switch log.
        if registry.find_by_name(name).is_none()
            && !registry.switch_log.iter().any(|e| e.name == *name)
        {
            eprintln!("warning: unknown account '{name}', no records match");
        }
    }
}

fn handle_account(action: &cli::AccountAction, offline: bool) -> Result<()> {
    match action {
        cli::AccountAction::Add { name } => accounts::add(name),
        cli::AccountAction::Use { name } => accounts::use_account(name),
        cli::AccountAction::List => accounts::list(offline),
        cli::AccountAction::Current => accounts::current(offline),
        cli::AccountAction::Rename { old, new } => accounts::rename(old, new),
        cli::AccountAction::Remove { name, force } => accounts::remove(name, *force),
        cli::AccountAction::Exec {
            name,
            ephemeral,
            clean,
            copy,
            args,
        } => {
            let code = spawn::run(name, *ephemeral, *clean, *copy, args.clone())?;
            std::process::exit(code);
        }
    }
}

fn ingest(prune: bool) -> Result<()> {
    if prune {
        bail!("cache ingest does not accept --prune");
    }
    let mut store = storage::default_storage();
    providers::scan_all(store.as_mut(), &progress::Progress::new(false), false);
    store.force_write();
    if !store.flush() {
        bail!("record cache not written");
    }
    Ok(())
}

#[cfg(feature = "sqlite")]
fn handle_cache(action: &cli::CacheAction, prune: bool) -> Result<()> {
    let cli::CacheAction::ImportSqlite { db, dry_run } = action else {
        return ingest(prune);
    };
    let path = db
        .clone()
        .or_else(paths::sqlite_db_file)
        .ok_or_else(|| anyhow::anyhow!("could not resolve a sqlite cache path"))?;

    let report = storage::import::import_sqlite(&path, *dry_run)?;
    let verb = if *dry_run { "Would import" } else { "Imported" };
    println!(
        "{verb} {} records from {} session files in {}",
        report.records,
        report.files,
        printable(&path.display().to_string())
    );
    if let Some((from, to)) = report.range {
        println!("Covering {} to {}", from.date_naive(), to.date_naive());
    }
    if report.skipped_files > 0 {
        println!(
            "Left {} files alone — the bitcode cache already has them",
            report.skipped_files
        );
    }
    Ok(())
}

#[cfg(not(feature = "sqlite"))]
fn handle_cache(action: &cli::CacheAction, prune: bool) -> Result<()> {
    if let cli::CacheAction::Ingest = action {
        return ingest(prune);
    }
    anyhow::bail!(
        "this build cannot read sqlite. Rebuild with the feature and run the import once:\n\
         \n    cargo build --release --features sqlite\n    \
         ./target/release/tku cache import-sqlite\n\n\
         It writes into the bitcode cache, so this build picks the records up afterwards."
    )
}

fn handle_scrub(mode: &cli::Command, format: &cli::OutputFormat, quiet: bool) -> Result<()> {
    let cli::Command::Scrub {
        only,
        skip,
        apply,
        stale_after,
        max_spread,
        include_wide,
        preview,
        export,
        allow,
        list_detectors,
    } = mode
    else {
        unreachable!("handle_scrub called with a non-scrub command");
    };

    let mut state = scrub::state::load_or_init()?;
    let custom = scrub::detect::build_custom(&state.custom)?;

    if *list_detectors {
        let mut table = comfy_table::Table::new();
        table.set_header(vec!["CATEGORY", "DETECTOR", "DEFAULT", "SOURCE"]);
        for d in scrub::detect::DETECTORS
            .iter()
            .chain(custom.iter().copied())
        {
            let builtin = scrub::detect::DETECTORS.iter().any(|b| b.id == d.id);
            table.add_row(vec![
                d.category.as_str(),
                d.id,
                if d.default_on { "on" } else { "off" },
                if builtin { "built-in" } else { "scrub.toml" },
            ]);
        }
        println!("{table}");
        return Ok(());
    }

    if let Some(fp) = allow {
        let fp = fp.trim().to_lowercase();
        if !(scrub::fingerprint::SHORT_LEN..=64).contains(&fp.len())
            || !fp.chars().all(|c| c.is_ascii_hexdigit())
        {
            bail!(
                "expected a fingerprint from the report ({} to 64 hex characters), not a secret value",
                scrub::fingerprint::SHORT_LEN
            );
        }
        if state.allow_hash(&fp) {
            scrub::state::save(&state)?;
            println!("allowlisted {fp}");
        } else {
            println!("{fp} is already allowlisted");
        }
        return Ok(());
    }

    // 0 would make `age < Duration::ZERO` always false, disabling the
    // live-session guard entirely.
    let minutes = (*stale_after).max(1);
    if minutes != *stale_after {
        eprintln!("--stale-after raised to 1 minute; 0 would disable the live-session guard");
    }

    let opts = scrub::Options {
        only: only.clone(),
        skip: skip.clone(),
        apply: *apply,
        stale_after: std::time::Duration::from_secs(minutes * 60),
        max_spread: *max_spread,
        include_wide: *include_wide,
        preview: preview.unwrap_or(0),
        export: export.clone(),
    };
    // Progress goes to stderr, so it stays out of `--format json` on stdout.
    let progress = progress::Progress::new(!quiet);
    let progress_cb =
        |phase: &str, current: usize, total: usize| progress.count(phase, current, total);
    let outcome = scrub::run(
        &opts,
        &state,
        progress
            .is_active()
            .then_some(&progress_cb as scrub::Progress),
    )?;
    progress.clear();

    match format {
        cli::OutputFormat::Json => scrub::report::print_json(&outcome),
        cli::OutputFormat::Table => scrub::report::print_table(&outcome),
    }
    for (path, n) in &outcome.report_only {
        eprintln!(
            "{} holds {n} finding(s) and is not rewritten: Claude Code may be using it",
            printable(&accounts::redact(path))
        );
    }
    if !outcome.failed.is_empty() {
        bail!(
            "{} file(s) with secrets were not redacted",
            outcome.failed.len()
        );
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let mode = cli.effective_command();
    // Status polls skip a held upgrade lock; the legacy write guard keeps the old store safe.
    let wait_for_lock = !matches!(mode, cli::Command::Bar { .. } | cli::Command::Watch { .. });
    migrate::run_pending(!cli.cli, wait_for_lock);

    // Account management subcommands: handled early; no record scan needed.
    if let cli::Command::Account { action } = &mode {
        return handle_account(action, cli.offline);
    }

    if let cli::Command::Scrub { .. } = &mode {
        return handle_scrub(&mode, &cli.format, cli.cli);
    }

    if let cli::Command::Cache { action } = &mode {
        return handle_cache(action, cli.prune);
    }

    let config = config::load_config();

    // Merge: CLI > config > default
    let pricing_source = cli
        .pricing_source
        .clone()
        .or(config.pricing_source)
        .unwrap_or_default();

    let currency = cli
        .currency
        .clone()
        .or(config.currency)
        .unwrap_or_else(|| "USD".to_string());

    let currency = currency.to_uppercase();
    if currency.len() != 3 || !currency.chars().all(|c| c.is_ascii_uppercase()) {
        bail!(
            "Invalid currency code: '{}'. Expected 3-letter ISO 4217 code (e.g. EUR, GBP).",
            currency
        );
    }

    let is_bar = matches!(mode, cli::Command::Bar { .. });
    let is_plot = matches!(mode, cli::Command::Plot { .. });
    let is_sub = matches!(mode, cli::Command::Subscription { .. });

    if let cli::Command::Watch { full, interval } = mode {
        return watch::run(full, interval, &cli, &pricing_source, &currency);
    }

    if is_plot && !std::io::stdout().is_terminal() {
        bail!("`tku plot` draws on a terminal, and stdout is not one");
    }

    // `sub` ignores `--tool` and rejects an unknown `--account` itself.
    if !is_sub {
        warn_unknown_names(&cli);
    }

    // Reconcile vault with live creds: if Claude Code rotated the token
    // (background refresh, /login to the same account) since our last run,
    // mirror it into the active account's vault now. Otherwise the next
    // swap-back would restore a stale token and the user would 401.
    accounts::reconcile_live_creds(is_sub && !cli.offline);

    let now = Utc::now();
    let range = date_range(&cli, now, &Local);
    let progress = progress::Progress::new(!cli.cli && !is_bar && !is_plot && !is_sub);
    let records = scan(cli.prune, &progress, range.map(|r| r.cutoff()));

    // std ignores SIGPIPE, so a closed pipe would panic; every write after this point is atomic.
    #[cfg(unix)]
    // SAFETY: SIG_DFL installs no handler.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    if let cli::Command::Subscription { live, plan, all } = mode {
        // `--all` shows every account; `--account <name>` scopes to one.
        // Combining them is contradictory, so reject the combination instead
        // of silently picking one (clap can't enforce this directly because
        // `--account` is global and `--all` is subcommand-local).
        if all && cli.account.is_some() {
            bail!("`--all` and `--account` are mutually exclusive");
        }
        if !cli.offline {
            let claude_records: Vec<&UsageRecord> = records
                .iter()
                .filter(|r| r.provider == Provider::Claude)
                .collect();
            accounts::bootstrap_via_profile_api(&claude_records);
        }
        let exchange = exchange::load_exchange_rate(&currency, cli.offline);
        let pricing = pricing::load_pricing(&pricing_source, cli.offline)?;
        if all {
            return subscription::run_all(&exchange, &records, &pricing, cli.offline);
        }
        // Pass the unfiltered record set into `subscription::run` along with
        // the `--account` selector. The subscription command needs to load
        // the matching account's stashed credentials to fetch usage from the
        // API — filtering records out here would still leave the API call
        // hitting the wrong account's token.
        return subscription::run(
            &exchange,
            &records,
            &pricing,
            cli.offline,
            live,
            plan,
            cli.account.as_deref(),
        );
    }

    let records = select(records, range, &cli);

    if let cli::Command::Plot {
        ref period,
        relative,
    } = mode
    {
        return graph::render(&records, period, relative, now);
    }

    let exchange = exchange::load_exchange_rate(&currency, cli.offline);

    if let cli::Command::Bar {
        ref period,
        ref template,
        warn,
        critical,
    } = mode
    {
        let buckets = if records.is_empty() {
            BTreeMap::new()
        } else {
            let pricing = pricing::load_pricing(&pricing_source, cli.offline)?;
            aggregate::aggregate(&records, &mode, &pricing)
        };
        output::print_bar(
            buckets.values().next(),
            template,
            warn,
            critical,
            bar_period_label(period),
            &exchange,
        );
        return Ok(());
    }

    if records.is_empty() {
        eprintln!("No usage records found.");
        if cli.format == cli::OutputFormat::Json {
            let is_burn = matches!(mode, cli::Command::ModelBurn { .. });
            println!("{}", if is_burn { "[]" } else { "{}" });
        }
        return Ok(());
    }

    eprintln!("Found {} usage records.", records.len());

    let pricing = pricing::load_pricing(&pricing_source, cli.offline)?;

    let unpriced = pricing.unpriced_models(&records);
    if !unpriced.is_empty() {
        eprintln!("No pricing data for: {}", printable(&unpriced.join(", ")));
    }

    if let cli::Command::ModelBurn { idle_gap } = mode {
        let report = burn::compute(&records, &pricing, idle_gap);
        match cli.format {
            cli::OutputFormat::Json => output::print_burn_json(&report, &exchange),
            cli::OutputFormat::Table => output::print_burn_table(&report, &exchange),
        }
        return Ok(());
    }

    let buckets = aggregate::aggregate(&records, &mode, &pricing);

    let columns = cli::resolve_columns(cli.columns);

    match cli.format {
        cli::OutputFormat::Json => output::print_json(&buckets, &exchange),
        cli::OutputFormat::Table => {
            output::print_table(&buckets, &columns, cli.breakdown, &exchange)
        }
    }

    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use accounts::test_support::{record, same_org_registry, ts};
    use chrono::{FixedOffset, MappedLocalTime};

    pub(crate) fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    pub(crate) fn hours(offset: i32) -> FixedOffset {
        FixedOffset::east_opt(offset * 3600).unwrap()
    }

    fn span(args: &[&str], now: &str, tz: &impl TimeZone) -> (DateTime<Utc>, DateTime<Utc>) {
        let cli = Cli::parse_from([&["tku"], args].concat());
        let range = date_range(&cli, at(now), tz).unwrap();
        (range.start, range.end)
    }

    #[test]
    fn today_is_the_local_day() {
        let (east, west) = (hours(14), hours(-8));
        for command in ["bar", "watch"] {
            assert_eq!(
                span(&[command], "2026-01-10T23:30:00Z", &east),
                (at("2026-01-10T10:00:00Z"), at("2026-01-11T10:00:00Z"))
            );
            assert_eq!(
                span(&[command], "2026-01-10T03:00:00Z", &west),
                (at("2026-01-09T08:00:00Z"), at("2026-01-10T08:00:00Z"))
            );
        }
        assert_eq!(
            span(&["bar", "--period", "month"], "2026-02-01T03:00:00Z", &west),
            (at("2026-01-01T08:00:00Z"), at("2026-02-01T08:00:00Z"))
        );
        assert_eq!(
            span(&["plot", "1w"], "2026-01-10T23:30:00Z", &east),
            (at("2026-01-04T10:00:00Z"), at("2026-01-11T10:00:00Z"))
        );
        assert_eq!(
            span(&["plot", "1d", "--relative"], "2026-01-10T23:30:00Z", &east),
            (at("2026-01-09T23:30:00Z"), at("2026-01-11T10:00:00Z"))
        );
    }

    #[test]
    fn explicit_dates_stay_utc_days() {
        let now = "2026-01-10T23:30:00Z";
        for tz in [hours(14), hours(-8)] {
            for command in ["daily", "watch"] {
                assert_eq!(
                    span(
                        &[command, "--from", "2026-01-02", "--to", "2026-01-03"],
                        now,
                        &tz
                    ),
                    (at("2026-01-02T00:00:00Z"), at("2026-01-04T00:00:00Z"))
                );
                assert_eq!(
                    span(&[command, "--from", "2026-01-02"], now, &tz),
                    (at("2026-01-02T00:00:00Z"), at("2026-01-11T00:00:00Z"))
                );
            }
        }
    }

    #[test]
    fn commands_without_a_range_read_every_record() {
        for args in [
            &["tku"][..],
            &["tku", "sub"],
            &["tku", "sub", "--from", "2026-01-02"],
        ] {
            let cli = Cli::parse_from(args);
            assert_eq!(date_range(&cli, at("2026-01-10T00:00:00Z"), &Utc), None);
        }
    }

    #[test]
    fn dates_at_the_ends_of_the_calendar_are_usable() {
        let (min, max) = (NaiveDate::MIN.to_string(), NaiveDate::MAX.to_string());
        for (from, to) in [(min.as_str(), max.as_str()), ("0001-01-01", "9999-12-31")] {
            let from = format!("--from={from}");
            let to = format!("--to={to}");
            let cli = Cli::parse_from(["tku", &from, &to]);
            let range = date_range(&cli, Utc::now(), &Utc).unwrap();
            assert!(range.cutoff() <= range.start);
            assert!(range.contains(at("2026-01-10T00:00:00Z")));
        }
        let cli = Cli::parse_from(["tku", "--from", "9999-12-31", "--to", "0001-01-01"]);
        let range = date_range(&cli, Utc::now(), &Utc).unwrap();
        assert!(!range.contains(at("2026-01-10T00:00:00Z")));
    }

    /// The clock change at 2018-11-04T03:00Z, from UTC+`BEFORE` to UTC+`AFTER`.
    #[derive(Clone)]
    pub(crate) struct ClockChange<const BEFORE: i32, const AFTER: i32>;

    /// Local midnight of 2018-11-04 does not exist.
    pub(crate) const SKIPS_MIDNIGHT: ClockChange<-3, -2> = ClockChange;

    /// The last hour of 2018-11-03 happens twice.
    pub(crate) const REPEATS_AN_HOUR: ClockChange<-3, -4> = ClockChange;

    impl<const BEFORE: i32, const AFTER: i32> TimeZone for ClockChange<BEFORE, AFTER> {
        type Offset = FixedOffset;

        fn from_offset(_: &FixedOffset) -> Self {
            Self
        }

        fn offset_from_local_date(&self, date: &NaiveDate) -> MappedLocalTime<FixedOffset> {
            self.offset_from_local_datetime(&date.and_time(NaiveTime::MIN))
        }

        fn offset_from_local_datetime(&self, t: &NaiveDateTime) -> MappedLocalTime<FixedOffset> {
            let change = at("2018-11-04T03:00:00Z").naive_utc();
            let is_before = *t < change + hours(BEFORE);
            let is_after = *t >= change + hours(AFTER);
            match (is_before, is_after) {
                (true, true) => MappedLocalTime::Ambiguous(hours(BEFORE), hours(AFTER)),
                (true, false) => MappedLocalTime::Single(hours(BEFORE)),
                (false, true) => MappedLocalTime::Single(hours(AFTER)),
                (false, false) => MappedLocalTime::None,
            }
        }

        fn offset_from_utc_date(&self, date: &NaiveDate) -> FixedOffset {
            self.offset_from_utc_datetime(&date.and_time(NaiveTime::MIN))
        }

        fn offset_from_utc_datetime(&self, t: &NaiveDateTime) -> FixedOffset {
            hours(if *t < at("2018-11-04T03:00:00Z").naive_utc() {
                BEFORE
            } else {
                AFTER
            })
        }
    }

    #[test]
    fn a_day_without_a_midnight_starts_when_the_clock_jumps() {
        assert_eq!(
            span(&["bar"], "2018-11-04T12:00:00Z", &SKIPS_MIDNIGHT),
            (at("2018-11-04T03:00:00Z"), at("2018-11-05T02:00:00Z"))
        );
    }

    #[test]
    fn the_cutoff_keeps_the_whole_first_day() {
        storage::with_scratch_home("cutoff", || {
            let now = Utc::now();
            for tz in [hours(14), hours(-8)] {
                let cli = Cli::parse_from(["tku", "bar"]);
                let range = date_range(&cli, now, &tz).unwrap();
                let copy = |id: &str, seconds| UsageRecord {
                    message_id: id.into(),
                    ..record(None, range.start + Duration::seconds(seconds))
                };
                let mut store = storage::default_storage();
                let files = [
                    vec![copy("yesterday", -1), copy("old", -25 * 3600)],
                    vec![
                        copy("first", 0),
                        copy("last", 24 * 3600 - 1),
                        copy("next day", 24 * 3600),
                        copy("yesterday", 1),
                    ],
                ];
                for (path, records) in ["/a.jsonl", "/b.jsonl"].iter().zip(files) {
                    store.insert("claude", std::path::Path::new(path), 1, 1, records);
                }
                store.force_write();
                assert!(store.flush());
                drop(store);

                let scanned = scan(false, &progress::Progress::new(false), Some(range.cutoff()));
                assert!(scanned.iter().all(|r| r.message_id != "old"));
                let kept = select(scanned, Some(range), &cli);
                let ids: Vec<&str> = kept.iter().map(|r| r.message_id.as_str()).collect();
                assert_eq!(ids, ["first", "last"]);
            }
        });
    }

    #[test]
    fn matches_account_separates_same_org_accounts() {
        let registry = same_org_registry();
        let a = record(Some("acct-a@org-1"), ts(5));
        let b = record(Some("acct-b@org-1"), ts(5));
        assert!(matches_account(&a, Some("alice"), &registry));
        assert!(!matches_account(&a, Some("bob"), &registry));
        assert!(matches_account(&b, Some("bob"), &registry));
        assert!(!matches_account(&b, Some("alice"), &registry));
    }

    #[test]
    fn matches_account_unknown_tag_falls_back_to_switch_log() {
        let registry = same_org_registry();
        let during_bob = record(Some("acct-gone"), ts(1));
        assert!(matches_account(&during_bob, Some("bob"), &registry));
        assert!(!matches_account(&during_bob, Some("alice"), &registry));
        let before_log = record(Some("acct-gone"), ts(-1));
        assert!(matches_account(&before_log, Some("alice"), &registry));
        assert!(!matches_account(&before_log, Some("bob"), &registry));
    }
}
