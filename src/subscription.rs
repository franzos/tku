use std::collections::BTreeMap;
use std::fs;

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use comfy_table::{presets::UTF8_FULL_CONDENSED, Cell, ContentArrangement, Table};
use serde::{Deserialize, Serialize};

use crate::accounts::redact;
use crate::atomic_write::atomic_write;
use crate::cost::PricingMap;
use crate::exchange::ExchangeRate;
use crate::paths;
use crate::types::{Provider, UsageRecord};

const USAGE_API_URL: &str = "https://api.anthropic.com/api/oauth/usage";
const PROFILE_API_URL: &str = "https://api.anthropic.com/api/oauth/profile";
const ANTHROPIC_BETA: &str = "oauth-2025-04-20";
const PROFILE_CACHE_TTL_HOURS: i64 = 24;

/// Calibration thresholds — we fetch from the API when the estimated %
/// crosses one of these, to reconcile the local estimate with truth.
const CALIBRATION_THRESHOLDS: &[f64] = &[
    2.5, 5.0, 10.0, 30.0, 50.0, 70.0, 90.0, 95.0, 96.0, 97.0, 98.0, 99.0, 100.0,
];

/// A fetch can confirm a value that gives no reliable ratio, so such a row is
/// asked about once per interval, not on every run.
const RECHECK_MINUTES: i64 = 10;

// --- API response ---

#[derive(Debug, Deserialize)]
struct UsageResponse {
    five_hour: Option<UsageWindow>,
    seven_day: Option<UsageWindow>,
    // Legacy flat per-model windows. Anthropic moved model-scoped limits into
    // the `limits[]` array below; these now come back `null`. Kept as a
    // fallback for older API responses.
    seven_day_sonnet: Option<UsageWindow>,
    seven_day_opus: Option<UsageWindow>,
    #[allow(dead_code)]
    seven_day_cowork: Option<UsageWindow>,
    #[allow(dead_code)]
    seven_day_oauth_apps: Option<UsageWindow>,
    #[serde(default)]
    limits: Vec<LimitEntry>,
    extra_usage: Option<ExtraUsage>,
}

/// One entry of the reshaped usage API's `limits[]` array. Model-scoped weekly
/// windows (Fable, Opus, Sonnet, …) live here now, keyed by
/// `scope.model.display_name`. Unknown fields are ignored by serde.
#[derive(Debug, Deserialize)]
struct LimitEntry {
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    percent: f64,
    #[serde(default)]
    scope: Option<LimitScope>,
}

#[derive(Debug, Deserialize)]
struct LimitScope {
    #[serde(default)]
    model: Option<LimitModel>,
}

#[derive(Debug, Deserialize)]
struct LimitModel {
    #[serde(default)]
    display_name: Option<String>,
}

impl UsageResponse {
    /// Per-model weekly limits from the new `limits[]` array, as
    /// `(display_name, percent)`, in API order. Falls back to the legacy flat
    /// `seven_day_opus`/`seven_day_sonnet` fields when `limits[]` is absent.
    fn scoped_model_limits(&self) -> Vec<(String, f64)> {
        let scoped: Vec<(String, f64)> = self
            .limits
            .iter()
            .filter(|l| l.group.as_deref() == Some("weekly"))
            .filter_map(|l| {
                let name = l.scope.as_ref()?.model.as_ref()?.display_name.clone()?;
                Some((name, l.percent))
            })
            .collect();
        if !scoped.is_empty() {
            return scoped;
        }
        let mut legacy = Vec::new();
        if let Some(w) = &self.seven_day_sonnet {
            legacy.push(("Sonnet".to_string(), w.utilization));
        }
        if let Some(w) = &self.seven_day_opus {
            legacy.push(("Opus".to_string(), w.utilization));
        }
        legacy
    }

    /// Utilization % for a single model by display name, across both the new
    /// `limits[]` array and the legacy flat fields.
    fn model_limit_pct(&self, name: &str) -> Option<f64> {
        self.scoped_model_limits()
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, pct)| pct)
    }
}

#[derive(Debug, Deserialize)]
struct UsageWindow {
    utilization: f64,
    resets_at: Option<String>,
}

impl UsageWindow {
    fn cycle_end(&self) -> Option<DateTime<Utc>> {
        self.resets_at.as_ref()?.parse().ok().map(round_to_minute)
    }
}

#[derive(Debug, Deserialize)]
struct ExtraUsage {
    is_enabled: bool,
    // null while extra usage is disabled
    monthly_limit: Option<f64>,
    used_credits: Option<f64>,
    #[serde(default)]
    currency: Option<String>,
}

// --- Profile API response (live plan detection) ---

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileResponse {
    #[serde(default)]
    account: Option<ProfileAccount>,
    #[serde(default)]
    organization: Option<ProfileOrganization>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileAccount {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    has_claude_max: Option<bool>,
    #[serde(default)]
    has_claude_pro: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileOrganization {
    #[serde(default)]
    pub uuid: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    rate_limit_tier: Option<String>,
    #[serde(default)]
    organization_type: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct CachedProfile {
    captured_at: DateTime<Utc>,
    profile: ProfileResponse,
}

// --- OAuth credentials ---

#[derive(Clone, Deserialize)]
struct Credentials {
    #[serde(rename = "claudeAiOauth")]
    claude_ai_oauth: Option<OAuthCredentials>,
}

#[derive(Clone, Deserialize)]
struct OAuthCredentials {
    #[serde(rename = "accessToken")]
    access_token: String,
    #[serde(rename = "expiresAt")]
    expires_at: u64,
    #[serde(rename = "subscriptionType")]
    subscription_type: Option<String>,
    #[serde(rename = "rateLimitTier")]
    rate_limit_tier: Option<String>,
}

// --- Snapshot persistence ---

/// Current on-disk format (v2): a version tag plus a map of
/// `account id → snapshots`. This lets us keep separate cycle
/// histories per account when the user swaps credentials.
#[derive(Debug, Serialize, Deserialize)]
struct OnDiskStore {
    version: u32,
    #[serde(default)]
    accounts: BTreeMap<String, AccountSnapshots>,
}

impl OnDiskStore {
    fn default_v2() -> Self {
        Self {
            version: 2,
            accounts: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AccountSnapshots {
    #[serde(default)]
    snapshots: Vec<CycleSnapshot>,
}

/// Per-account view that the rest of the module operates on.
/// Loaded from / saved into a single slot in the on-disk `OnDiskStore`.
#[derive(Debug, Default)]
struct SnapshotStore {
    id: String,
    snapshots: Vec<CycleSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CycleSnapshot {
    cycle_end: DateTime<Utc>,
    utilization: f64,
    captured_at: DateTime<Utc>,
    /// Local $ cost at the time of the last API calibration.
    /// Used to estimate current % between API calls.
    #[serde(default)]
    cost_at_calibration: Option<f64>,
    /// Plan in effect when this snapshot was captured. `None` for legacy
    /// snapshots written before plan-tagging existed.
    #[serde(default)]
    plan: Option<Plan>,
}

/// Whether the current % value came from the API or was estimated locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UsageSource {
    Live,
    Estimated,
    Cached,
}

// --- Public entry point ---

pub fn run(
    exchange: &ExchangeRate,
    records: &[UsageRecord],
    pricing: &dyn PricingMap,
    offline: bool,
    live: bool,
    plan: bool,
    account: Option<&str>,
) -> Result<()> {
    // When `--account` is specified, load that account's stashed credentials
    // and the id it was registered under. Otherwise fall back to the
    // currently-active Claude Code login. The subscription/usage API is
    // per-account: we have to use the matching OAuth token, or we'd be
    // reporting the wrong account's window.
    let registry = crate::accounts::load_registry("claude");

    // Plan mode with multiple registered accounts is ambiguous — the
    // recommendation is per-account, so we refuse to guess.
    if plan && account.is_none() && registry.accounts.len() > 1 {
        bail!(
            "Multiple Claude accounts registered. Specify --account <name>, or use `tku sub --all` for an overview."
        );
    }

    let store = crate::creds::live()?;
    // The live login is refreshed by Claude Code, a stashed one only after a switch.
    let mut uses_stash = false;
    let (creds, requested_id) = if let Some(name) = account {
        let acct = registry.find_by_name(name).ok_or_else(|| {
            anyhow::anyhow!(
                "Account '{name}' not found. Run `tku account list` to see available accounts."
            )
        })?;
        // If the requested account is also the currently active one, prefer
        // the live login. Claude Code refreshes the live access token on
        // each run but never writes back to the stashed copy, so the stash
        // for the active account drifts stale and would otherwise fail the
        // expiry check below.
        let use_live = registry.latest_switch().is_some_and(|s| s.id == acct.id);
        let creds = if use_live {
            read_live_credentials(&store)
                .and_then(|c| {
                    c.ok_or_else(|| anyhow::anyhow!("No Claude Code login ({})", store.describe()))
                })
                .with_context(|| {
                    format!("Cannot load live credentials while account '{name}' is active")
                })?
        } else {
            uses_stash = true;
            let path = crate::accounts::stashed_creds_path("claude", name)
                .ok_or_else(|| anyhow::anyhow!("cannot determine stash path"))?;
            if !path.exists() {
                bail!(
                    "Stashed credentials missing for '{name}': {}. Re-add with `tku account add`.",
                    redact(&path)
                );
            }
            let data = fs::read_to_string(&path)
                .with_context(|| format!("Cannot read {}", redact(&path)))?;
            serde_json::from_str(&data).context("Failed to parse stashed credentials")?
        };
        (creds, Some(acct.id.clone()))
    } else {
        let creds = read_live_credentials(&store)
            .with_context(|| {
                format!("Could not read the Claude Code login ({})", store.describe())
            })?
            .with_context(|| {
                format!(
                    "Claude Code login not found ({}). Sign in to Claude Code to create it. `tku sub` supports Claude subscriptions only.",
                    store.describe()
                )
            })?;
        (creds, None)
    };

    let Some(oauth) = creds.claude_ai_oauth else {
        bail!("No Claude OAuth token in this login. Sign in to Claude Code to create one.");
    };

    // Snapshots are keyed by the requested account, else the latest switch
    // entry, so they don't get stranded under an "unknown" key.
    let account_id = requested_id
        .or_else(|| registry.latest_switch().map(|s| s.id.clone()))
        .unwrap_or_else(|| "unknown".to_string());

    let now_ms = Utc::now().timestamp_millis() as u64;
    let expired = now_ms > oauth.expires_at;
    if expired && !offline {
        match account {
            Some(name) if uses_stash => eprintln!(
                "OAuth token of account '{name}' expired, showing saved usage. Switch to it with `tku account use {name}` and run Claude Code once to refresh."
            ),
            Some(name) => eprintln!(
                "OAuth token of account '{name}' expired, showing saved usage. Run Claude Code to refresh your session."
            ),
            None => eprintln!(
                "Claude OAuth token expired, showing saved usage. Run Claude Code to refresh your session."
            ),
        }
    }
    let can_fetch = may_fetch(offline, expired);

    let claude_records = records.iter().filter(|r| r.provider == Provider::Claude);
    let claude_records: Vec<&UsageRecord> = match account {
        None => active_account_records(claude_records, &registry),
        Some(name) => records_owned_by(claude_records, name, &registry),
    };

    let mut store = load_snapshots(&account_id);

    // Try to determine cycle boundaries from existing snapshots first
    let cached_cycle = current_cycle_from_snapshots(&store);

    let fetch = can_fetch
        && (live
            || cached_cycle.is_none_or(|(start, end)| {
                let now = Utc::now();
                let cost_now = cost_in_range(&claude_records, start, now, pricing);
                needs_fetch(find_snapshot(&store, end), cost_now.unwrap_or(0.0), now)
            }));

    let usage = if fetch {
        match fetch_usage(&oauth.access_token) {
            Ok(u) => Some(u),
            Err(_) => {
                // Opaque message — don't interpolate the underlying error
                // chain, which can include the request URL and other details
                // we'd rather not echo to stderr by default. Detailed
                // diagnostics belong behind a future `--verbose` flag.
                eprintln!("usage: failed to fetch usage (check credentials / network)");
                None
            }
        }
    } else {
        None
    };

    let seven_day = usage.as_ref().and_then(|u| u.seven_day.as_ref());

    let resets_at = seven_day.and_then(UsageWindow::cycle_end);

    let resets_at = match resets_at {
        Some(r) => r,
        None => {
            if let Some((_, end)) = cached_cycle {
                end
            } else {
                bail!(
                    "Cannot determine billing cycle: no saved usage for this account. Run with network access and a valid login to fetch it."
                );
            }
        }
    };

    let cycle_start = resets_at - Duration::days(7);
    let current_cost = cost_in_range(&claude_records, cycle_start, Utc::now(), pricing);

    // Live plan: profile API → cached profile → OAuth claims. Falling back
    // silently keeps offline runs working; a stale-after-switch state is
    // bounded by the 24h profile cache.
    let (live_plan, profile) = resolve_live_plan(&oauth.access_token, &account_id, !can_fetch);
    let oauth_plan = detect_plan(&oauth);
    let resolved_plan = live_plan.or(oauth_plan);

    // Save snapshot for current cycle when we got live data
    if let Some(w) = &seven_day {
        save_snapshot(
            resets_at,
            w.utilization,
            current_cost,
            resolved_plan,
            &mut store,
        );
    }

    if plan {
        return run_plan_mode(&oauth, &store, resets_at, exchange, resolved_plan, &usage);
    }

    let cycles = compute_cycles(resets_at, 4);

    // Resolve current week's utilization + source
    let (current_pct, current_source) = resolve_current_usage(
        usage.as_ref(),
        &store,
        resets_at,
        &claude_records,
        pricing,
        current_cost,
    );

    // Header. Prefer the live profile's tier label; fall back to OAuth
    // claims (which can be stale after a plan switch on anthropic.com).
    let sub_type = oauth.subscription_type.as_deref().unwrap_or("unknown");
    let tier = oauth.rate_limit_tier.as_deref().unwrap_or("");
    let tier_label = profile
        .as_ref()
        .and_then(format_tier_from_profile)
        .unwrap_or_else(|| format_tier(sub_type, tier));

    if let Some(pct) = current_pct {
        let prefix = match current_source {
            UsageSource::Estimated => "~",
            _ => "",
        };
        let reset_local = resets_at.with_timezone(&chrono::Local);
        eprintln!(
            "{} — {}{:.0}% used, resets {}",
            tier_label,
            prefix,
            pct,
            reset_local.format("%b %-d, %-I:%M%P")
        );
    } else {
        eprintln!("{} (offline — showing cached data)", tier_label);
    }

    // Pace projection bar
    if let Some(pct) = current_pct {
        if pct > 0.0 {
            let now = Utc::now();
            let elapsed = now.signed_duration_since(cycle_start);
            let elapsed_h = elapsed.num_minutes() as f64 / 60.0;
            let rate_per_h = pct / elapsed_h;
            let cycle_remaining_h =
                resets_at.signed_duration_since(now).num_minutes() as f64 / 60.0;
            let projected = (pct + rate_per_h * cycle_remaining_h).min(200.0);

            const BAR_W: usize = 30;
            let used_w = ((pct / 100.0) * BAR_W as f64).round() as usize;
            let proj_w = if projected > pct {
                (((projected - pct) / 100.0) * BAR_W as f64).round() as usize
            } else {
                0
            };
            let used_w = used_w.min(BAR_W);
            let proj_w = proj_w.min(BAR_W - used_w);
            let free_w = BAR_W - used_w - proj_w;

            let bar = format!(
                "{}{}{}",
                "█".repeat(used_w),
                "▒".repeat(proj_w),
                "░".repeat(free_w),
            );

            if pct >= 100.0 {
                eprintln!("{} ▸ at capacity", bar);
            } else if projected >= 100.0 {
                eprintln!(
                    "{} ▸ hits 100% in {}",
                    bar,
                    format_duration_short((100.0 - pct) / rate_per_h)
                );
            } else {
                eprintln!(
                    "{} ▸ ~{:.0}% at reset, {} left",
                    bar,
                    projected,
                    format_duration_short(cycle_remaining_h)
                );
            }
        }
    }

    eprintln!();

    // Table
    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        Cell::new("Period"),
        Cell::new("Usage"),
        Cell::new("Cost"),
        Cell::new("$/1%"),
        Cell::new("Overage"),
    ]);

    for (i, (start, end)) in cycles.iter().enumerate() {
        let is_current = i == cycles.len() - 1;
        let period_label = format!("{} → {}", start.format("%b %-d"), end.format("%b %-d"));

        let (usage_pct, source) = if is_current {
            (current_pct, current_source)
        } else {
            let saved = find_snapshot(&store, *end).map(|s| s.utilization);
            (saved, UsageSource::Cached)
        };

        let usage_str = match (usage_pct, source) {
            (Some(pct), UsageSource::Estimated) => format!("~{:.0}%", pct),
            (Some(pct), _) => format!("{:.0}%", pct),
            (None, _) => "—".to_string(),
        };

        let cost = cost_in_range(&claude_records, *start, *end, pricing);
        let cost_str = exchange.format_cost(cost);

        let cost_per_pct = match (usage_pct, cost) {
            (Some(pct), Some(c)) if pct > 0.0 => exchange.format_cost(Some(c / pct)),
            _ => "—".to_string(),
        };

        let overage_str = if is_current {
            format_overage(
                usage.as_ref().and_then(|u| u.extra_usage.as_ref()),
                exchange,
                offline,
            )
        } else {
            "—".to_string()
        };

        table.add_row(vec![
            Cell::new(&period_label),
            Cell::new(&usage_str),
            Cell::new(&cost_str),
            Cell::new(&cost_per_pct),
            Cell::new(&overage_str),
        ]);

        // Sub-rows for current period (only when we have live API data)
        if is_current {
            if let Some(ref u) = usage {
                if let Some(ref w) = u.five_hour {
                    table.add_row(vec![
                        Cell::new("  └─ 5h window"),
                        Cell::new(format!("{:.0}%", w.utilization)),
                        Cell::new(""),
                        Cell::new(""),
                        Cell::new(""),
                    ]);
                }
                for (name, pct) in u.scoped_model_limits() {
                    if pct > 0.0 {
                        table.add_row(vec![
                            Cell::new(format!("  └─ {}", crate::output::printable(&name))),
                            Cell::new(format!("{:.0}%", pct)),
                            Cell::new(""),
                            Cell::new(""),
                            Cell::new(""),
                        ]);
                    }
                }
            }
        }
    }

    println!("{table}");

    Ok(())
}

// --- Calibration logic ---

/// Check if the estimated % has crossed any calibration threshold
/// above the last real (API-confirmed) utilization.
fn should_calibrate(last_real_pct: f64, estimated_pct: f64) -> bool {
    CALIBRATION_THRESHOLDS
        .iter()
        .any(|&t| last_real_pct < t && estimated_pct >= t)
}

/// Utilization scaled by the cost since the last fetch; `None` without a usable calibration.
fn estimate(snap: &CycleSnapshot, cost_now: f64) -> Option<f64> {
    let cal_cost = snap.cost_at_calibration?;
    (snap.utilization > 0.0 && cal_cost > 0.0).then(|| cost_now / (cal_cost / snap.utilization))
}

fn may_fetch(offline: bool, expired: bool) -> bool {
    !offline && !expired
}

/// Whether the saved row of the current cycle has to be confirmed by the API.
fn needs_fetch(snap: Option<&CycleSnapshot>, cost_now: f64, now: DateTime<Utc>) -> bool {
    let Some(snap) = snap else {
        return true;
    };
    let estimated = estimate(snap, cost_now);
    // Usage never drops within a cycle, so a lower estimate means the calibration is off.
    if estimated
        .is_some_and(|e| should_calibrate(snap.utilization, e) || e < snap.utilization - 1.0)
    {
        return true;
    }
    // A capture from the future, taken before the clock was corrected, is due as well.
    let age = now - snap.captured_at;
    (estimated.is_none() || snap.utilization < 2.5)
        && (age < Duration::zero() || age >= Duration::minutes(RECHECK_MINUTES))
}

/// Resolve the current week's utilization and its source.
fn resolve_current_usage(
    usage: Option<&UsageResponse>,
    store: &SnapshotStore,
    cycle_end: DateTime<Utc>,
    records: &[&UsageRecord],
    pricing: &dyn PricingMap,
    current_cost: Option<f64>,
) -> (Option<f64>, UsageSource) {
    // Live data takes priority
    if let Some(u) = usage {
        if let Some(ref w) = u.seven_day {
            return (Some(w.utilization), UsageSource::Live);
        }
    }

    // Try to estimate from snapshot
    if let Some(snap) = find_snapshot(store, cycle_end) {
        let cycle_start = cycle_end - Duration::days(7);
        let cost_now =
            current_cost.or_else(|| cost_in_range(records, cycle_start, Utc::now(), pricing));
        if let Some(estimated) = estimate(snap, cost_now.unwrap_or(0.0)) {
            // Usage never drops within a cycle, so the confirmed value is the lower bound.
            return (
                Some(estimated.max(snap.utilization)),
                UsageSource::Estimated,
            );
        }
        // Snapshot exists but can't estimate — return cached value
        return (Some(snap.utilization), UsageSource::Cached);
    }

    (None, UsageSource::Cached)
}

// --- Implementation ---

fn read_live_credentials(store: &crate::creds::Store) -> Result<Option<Credentials>> {
    let Some(bytes) = store.read()? else {
        return Ok(None);
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .context("Failed to parse credentials")
}

fn fetch_usage(access_token: &str) -> Result<UsageResponse> {
    let body = crate::http::agent()
        .get(USAGE_API_URL)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("anthropic-beta", ANTHROPIC_BETA)
        .call()
        .context("Failed to call usage API")?
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_string()
        .context("Failed to read usage response")?;
    serde_json::from_str(&body).context("Failed to parse usage response")
}

/// Identity of a login: its account key, its org, and the
/// `.claude.json:oauthAccount` blob to restore after a credential swap.
pub struct AccountIdentity {
    pub account_uuid: String,
    pub org_uuid: String,
    pub oauth_account: serde_json::Value,
}

impl AccountIdentity {
    /// Registry key of this login.
    pub fn id(&self) -> String {
        crate::accounts::account_key(&self.account_uuid, &self.org_uuid)
    }
}

/// Fetch the live account identity from the profile API: the account and
/// org UUIDs plus an `oauthAccount` blob matching Claude Code's
/// `.claude.json` shape, so `accounts::use_account` can keep that file's
/// identity in sync with the swapped credentials. Also primes the plan cache
/// under `cache_key`, or under the identity's own id when `None`.
pub fn fetch_account_identity(
    access_token: &str,
    cache_key: Option<&str>,
) -> Result<AccountIdentity> {
    cache_identity_profile(&fetch_profile(access_token)?, cache_key)
}

fn cache_identity_profile(
    profile: &ProfileResponse,
    cache_key: Option<&str>,
) -> Result<AccountIdentity> {
    let identity = identity_from_profile(profile)?;
    let key = cache_key.map_or_else(|| identity.id(), String::from);
    save_cached_profile(&key, profile);
    Ok(identity)
}

fn identity_from_profile(profile: &ProfileResponse) -> Result<AccountIdentity> {
    let account = profile
        .account
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Profile API did not return account block"))?;
    let organization = profile
        .organization
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Profile API did not return organization block"))?;
    let account_uuid = account
        .uuid
        .clone()
        .ok_or_else(|| anyhow::anyhow!("Profile API did not return account.uuid"))?;
    let org_uuid = organization
        .uuid
        .clone()
        .ok_or_else(|| anyhow::anyhow!("Profile API did not return organization.uuid"))?;
    // Claude Code's `.claude.json:oauthAccount` shape. `organizationRole`
    // and `workspaceRole` aren't returned by the profile endpoint; default
    // them to safe values — the UI display reads name/email/uuid, and
    // permission checks happen server-side against the access token.
    let oauth_account = serde_json::json!({
        "accountUuid": account_uuid,
        "emailAddress": account.email,
        "organizationUuid": org_uuid,
        "organizationName": organization.name,
        "organizationRole": "member",
        "workspaceRole": serde_json::Value::Null,
    });
    Ok(AccountIdentity {
        account_uuid,
        org_uuid,
        oauth_account,
    })
}

fn fetch_profile(access_token: &str) -> Result<ProfileResponse> {
    let body = crate::http::agent()
        .get(PROFILE_API_URL)
        .header("Authorization", &format!("Bearer {access_token}"))
        .header("anthropic-beta", ANTHROPIC_BETA)
        .call()
        .context("Failed to call profile API")?
        .body_mut()
        .with_config()
        .limit(1024 * 1024)
        .read_to_string()
        .context("Failed to read profile response")?;
    serde_json::from_str(&body).context("Failed to parse profile response")
}

fn profile_cache_path(account_id: &str) -> Option<std::path::PathBuf> {
    paths::profile_cache_file(account_id)
}

fn load_cached_profile(account_id: &str) -> Option<ProfileResponse> {
    let path = profile_cache_path(account_id)?;
    let data = fs::read_to_string(&path).ok()?;
    let cached: CachedProfile = serde_json::from_str(&data).ok()?;
    let age = Utc::now().signed_duration_since(cached.captured_at);
    if age > Duration::hours(PROFILE_CACHE_TTL_HOURS) {
        return None;
    }
    Some(cached.profile)
}

fn save_cached_profile(account_id: &str, profile: &ProfileResponse) {
    let Some(path) = profile_cache_path(account_id) else {
        return;
    };
    if let Some(parent) = path.parent() {
        if let Err(e) = paths::create_private_dir(parent) {
            eprintln!("warning: failed to create profile cache dir: {e}");
            return;
        }
    }
    let cached = CachedProfile {
        captured_at: Utc::now(),
        profile: profile.clone(),
    };
    match serde_json::to_string_pretty(&cached) {
        Ok(data) => {
            if let Err(e) = atomic_write(&path, data.as_bytes(), Some(0o600)) {
                eprintln!("warning: failed to save profile cache: {e}");
            }
        }
        Err(e) => eprintln!("warning: failed to serialize profile cache: {e}"),
    }
}

/// Fetch the live plan for an account, with 24h cache. Honors `--offline`
/// (returns None without touching the network or cache freshness check).
/// Network failures fall back to a stale cache when present, then None.
fn resolve_live_plan(
    access_token: &str,
    account_id: &str,
    offline: bool,
) -> (Option<Plan>, Option<ProfileResponse>) {
    if offline {
        return (None, None);
    }
    if let Some(p) = load_cached_profile(account_id) {
        let plan = plan_from_profile(&p);
        return (plan, Some(p));
    }
    match fetch_profile(access_token) {
        Ok(p) => {
            save_cached_profile(account_id, &p);
            let plan = plan_from_profile(&p);
            (plan, Some(p))
        }
        Err(_) => (None, None),
    }
}

/// Map a profile response onto a `Plan`. Prefers `organization.rate_limit_tier`
/// (the source of truth for active tier), falls back to the boolean flags on
/// `account` for the Pro/Max distinction when tier is missing.
fn plan_from_profile(p: &ProfileResponse) -> Option<Plan> {
    if let Some(org) = &p.organization {
        if let Some(plan) = resolve_plan(
            None,
            org.rate_limit_tier.as_deref(),
            org.organization_type.as_deref(),
        ) {
            return Some(plan);
        }
    }
    if let Some(acc) = &p.account {
        if acc.has_claude_max == Some(true) {
            return Some(Plan::Max5x);
        }
        if acc.has_claude_pro == Some(true) {
            return Some(Plan::Pro);
        }
    }
    None
}

/// Format a tier label from a profile response, mirroring `format_tier` for
/// OAuth claims. Used when the live profile is the source of truth.
fn format_tier_from_profile(p: &ProfileResponse) -> Option<String> {
    let plan = plan_from_profile(p)?;
    Some(plan.label().to_string())
}

fn snapshot_path() -> Option<std::path::PathBuf> {
    paths::subscription_snapshot_file("claude")
}

/// Parse the on-disk store, transparently migrating v1 (flat `snapshots`)
/// to v2 (per-account map). All legacy snapshots are attributed to `migration_id`
/// — correct for single-account users (99% case); multi-account users who
/// swapped manually before tku had account support have already-conflated
/// data that can't be retroactively split.
fn parse_on_disk(data: &str, migration_id: &str) -> OnDiskStore {
    parse_known(data, migration_id).unwrap_or_else(OnDiskStore::default_v2)
}

/// [`parse_on_disk`], or `None` when `data` is neither a v1 nor a v2 store.
fn parse_known(data: &str, migration_id: &str) -> Option<OnDiskStore> {
    #[derive(Deserialize)]
    struct V2Probe {
        version: u32,
        #[serde(default)]
        accounts: BTreeMap<String, AccountSnapshots>,
    }
    if let Ok(v2) = serde_json::from_str::<V2Probe>(data) {
        // A newer version may hold fields this build would drop on save.
        return (v2.version == 2).then_some(OnDiskStore {
            version: v2.version,
            accounts: v2.accounts,
        });
    }

    #[derive(Deserialize)]
    struct V1 {
        snapshots: Vec<CycleSnapshot>,
    }
    if let Ok(v1) = serde_json::from_str::<V1>(data) {
        let mut accounts = BTreeMap::new();
        accounts.insert(
            migration_id.to_string(),
            AccountSnapshots {
                snapshots: v1.snapshots,
            },
        );
        return Some(OnDiskStore {
            version: 2,
            accounts,
        });
    }

    None
}

/// [`parse_known`], with an empty file counting as an empty store.
fn parse_store(data: &str, migration_id: &str) -> Result<OnDiskStore> {
    if data.trim().is_empty() {
        return Ok(OnDiskStore::default_v2());
    }
    parse_known(data, migration_id).context("unrecognized format")
}

/// The store on disk; empty when the file does not exist.
fn read_on_disk(path: &std::path::Path, migration_id: &str) -> Result<OnDiskStore> {
    let data = match fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        read => read.with_context(|| format!("cannot read {}", redact(path)))?,
    };
    parse_store(&data, migration_id).with_context(|| format!("cannot parse {}", redact(path)))
}

/// Snapshots taken before the account was registered live under "unknown";
/// move them under the resolved account so cycle history and calibration carry over.
pub fn adopt_unknown_snapshots(id: &str) {
    let Some(path) = snapshot_path() else { return };
    let Ok(data) = fs::read_to_string(&path) else {
        return;
    };
    let mut on_disk = parse_on_disk(&data, id);
    if on_disk.accounts.contains_key(id) {
        return;
    }
    let Some(unknown) = on_disk.accounts.remove("unknown") else {
        return;
    };
    on_disk.accounts.insert(id.to_string(), unknown);
    match serde_json::to_string_pretty(&on_disk) {
        Ok(data) => {
            if let Err(e) = atomic_write(&path, data.as_bytes(), Some(0o600)) {
                eprintln!("warning: failed to migrate snapshot history: {e}");
            }
        }
        Err(e) => eprintln!("warning: failed to serialize snapshot history: {e}"),
    }
}

/// Move the snapshots of account `old` under `new`, merging when `new`
/// already has some. No-op when the file or `old` is absent.
pub fn rekey_snapshots(old: &str, new: &str) -> Result<()> {
    let Some(path) = snapshot_path() else {
        return Ok(());
    };
    let Ok(data) = fs::read_to_string(&path) else {
        return Ok(());
    };
    let mut on_disk = parse_on_disk(&data, old);
    let Some(moved) = on_disk.accounts.remove(old) else {
        return Ok(());
    };
    let merged = match on_disk.accounts.remove(new) {
        Some(existing) => merge_snapshots(existing.snapshots, moved.snapshots),
        None => moved.snapshots,
    };
    on_disk
        .accounts
        .insert(new.to_string(), AccountSnapshots { snapshots: merged });
    let data = serde_json::to_string_pretty(&on_disk)?;
    atomic_write(&path, data.as_bytes(), Some(0o600))?;
    Ok(())
}

/// Two raw store files merged per account through [`merge_snapshots`]. Errors
/// when either is not a v1 or v2 store, so an unknown shape is never replaced.
pub(crate) fn merge_store_files(dest: &str, src: &str) -> Result<String> {
    let mut merged = parse_store(dest, "unknown").context("destination is not a snapshot store")?;
    for (id, theirs) in parse_store(src, "unknown")
        .context("source is not a snapshot store")?
        .accounts
    {
        let snapshots = match merged.accounts.remove(&id) {
            Some(ours) => merge_snapshots(ours.snapshots, theirs.snapshots),
            None => theirs.snapshots,
        };
        merged.accounts.insert(id, AccountSnapshots { snapshots });
    }
    Ok(serde_json::to_string_pretty(&merged)?)
}

/// Union of two histories: their captures applied in the order they were
/// taken, so a row without a plan joins the tagged row of its cycle.
fn merge_snapshots(a: Vec<CycleSnapshot>, b: Vec<CycleSnapshot>) -> Vec<CycleSnapshot> {
    let mut all: Vec<CycleSnapshot> = a.into_iter().chain(b).collect();
    all.sort_by_key(|s| s.captured_at);
    let mut merged = Vec::new();
    for s in all {
        apply_snapshot(
            &mut merged,
            s.cycle_end,
            s.utilization,
            s.cost_at_calibration,
            s.plan,
            s.captured_at,
        );
    }
    merged
}

fn account_history(on_disk: &OnDiskStore, id: &str) -> Vec<CycleSnapshot> {
    let saved = on_disk.accounts.get(id).map(|a| a.snapshots.clone());
    merge_snapshots(saved.unwrap_or_default(), Vec::new())
}

fn load_snapshots(id: &str) -> SnapshotStore {
    let Some(path) = snapshot_path() else {
        return SnapshotStore {
            id: id.to_string(),
            snapshots: Vec::new(),
        };
    };
    let on_disk = read_on_disk(&path, id).unwrap_or_else(|e| {
        eprintln!("warning: usage history not loaded: {e:#}");
        OnDiskStore::default_v2()
    });
    SnapshotStore {
        id: id.to_string(),
        snapshots: account_history(&on_disk, id),
    }
}

/// Record one capture: one row per cycle and plan. A capture without a plan
/// updates the latest row of its cycle, and a row without one takes the plan
/// of the next capture.
fn apply_snapshot(
    snapshots: &mut Vec<CycleSnapshot>,
    cycle_end: DateTime<Utc>,
    utilization: f64,
    cost: Option<f64>,
    plan: Option<Plan>,
    now: DateTime<Utc>,
) {
    let latest = latest_in_cycle(snapshots, cycle_end);
    let row = match (latest, plan) {
        (Some(i), Some(new)) if snapshots[i].plan.is_some_and(|old| old != new) => {
            let target = round_to_minute(cycle_end);
            snapshots
                .iter()
                .position(|s| s.plan == plan && round_to_minute(s.cycle_end) == target)
        }
        _ => latest,
    };

    if let Some(i) = row {
        let existing = &mut snapshots[i];
        existing.cycle_end = cycle_end;
        existing.utilization = utilization;
        existing.captured_at = now;
        existing.cost_at_calibration = cost;
        if plan.is_some() {
            existing.plan = plan;
        }
    } else {
        snapshots.push(CycleSnapshot {
            cycle_end,
            utilization,
            captured_at: now,
            cost_at_calibration: cost,
            plan,
        });
    }

    snapshots.sort_by_key(|s| s.cycle_end);
}

fn save_snapshot(
    cycle_end: DateTime<Utc>,
    utilization: f64,
    cost: Option<f64>,
    plan: Option<Plan>,
    store: &mut SnapshotStore,
) {
    let Some(path) = snapshot_path() else { return };
    if let Some(parent) = path.parent() {
        if let Err(e) = paths::create_private_dir(parent) {
            eprintln!("warning: failed to create snapshot dir: {e}");
        }
    }

    // Start from the rows on disk: the load may have failed, or another run saved since.
    let on_disk = read_on_disk(&path, &store.id);
    if let Ok(on_disk) = &on_disk {
        store.snapshots = account_history(on_disk, &store.id);
    }
    apply_snapshot(
        &mut store.snapshots,
        cycle_end,
        utilization,
        cost,
        plan,
        Utc::now(),
    );

    let mut on_disk = match on_disk {
        Ok(on_disk) => on_disk,
        Err(e) => {
            eprintln!("warning: snapshot not saved: {e:#}");
            return;
        }
    };
    on_disk.accounts.insert(
        store.id.clone(),
        AccountSnapshots {
            snapshots: store.snapshots.clone(),
        },
    );

    match serde_json::to_string_pretty(&on_disk) {
        Ok(data) => {
            // Sensitive-class data (cycle utilization per account) — mode 0600 on
            // Unix so other users on a shared host can't read it.
            if let Err(e) = atomic_write(&path, data.as_bytes(), Some(0o600)) {
                eprintln!("warning: failed to save snapshot: {e}");
            }
        }
        Err(e) => {
            eprintln!("warning: failed to serialize snapshot: {e}");
        }
    }
}

/// Round to the nearest minute for stable matching: across calls, `resets_at`
/// jitters by up to a second around a full minute.
fn round_to_minute(dt: DateTime<Utc>) -> DateTime<Utc> {
    use chrono::Timelike;
    dt.checked_add_signed(Duration::seconds(30))
        .unwrap_or(dt)
        .with_nanosecond(0)
        .and_then(|d: DateTime<Utc>| d.with_second(0))
        .unwrap_or(dt)
}

/// Index of the latest capture in a cycle, which has one row per plan.
fn latest_in_cycle(snapshots: &[CycleSnapshot], cycle_end: DateTime<Utc>) -> Option<usize> {
    let target = round_to_minute(cycle_end);
    snapshots
        .iter()
        .enumerate()
        .filter(|(_, s)| round_to_minute(s.cycle_end) == target)
        .max_by_key(|(_, s)| s.captured_at)
        .map(|(i, _)| i)
}

fn find_snapshot(store: &SnapshotStore, cycle_end: DateTime<Utc>) -> Option<&CycleSnapshot> {
    latest_in_cycle(&store.snapshots, cycle_end).map(|i| &store.snapshots[i])
}

/// The current cycle, continued from the latest capture. A row with a later end
/// can be of another login that was live for a while.
fn current_cycle_from_snapshots(store: &SnapshotStore) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
    let latest = store.snapshots.iter().max_by_key(|s| s.captured_at)?;
    let mut end = round_to_minute(latest.cycle_end);
    let now = Utc::now();
    while end <= now {
        end += Duration::days(7);
    }
    Some((end - Duration::days(7), end))
}

fn compute_cycles(resets_at: DateTime<Utc>, count: usize) -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
    let mut cycles = Vec::with_capacity(count);
    let mut end = resets_at;
    for _ in 0..count {
        let start = end - Duration::days(7);
        cycles.push((start, end));
        end = start;
    }
    cycles.reverse();
    cycles
}

fn cost_in_range(
    records: &[&UsageRecord],
    start: DateTime<Utc>,
    end: DateTime<Utc>,
    pricing: &dyn PricingMap,
) -> Option<f64> {
    let mut total = 0.0;
    for r in records {
        if r.timestamp >= start && r.timestamp < end {
            if let Some(c) = pricing.cost_for_record(r) {
                total += c;
            }
        }
    }
    Some(total)
}

fn format_tier(sub_type: &str, tier: &str) -> String {
    format_plan_label(Some(sub_type), Some(tier))
}

/// Shared label for the OAuth-claims inputs behind both `tku sub` and
/// `tku account list`, so the two can't drift apart on the same account.
/// An unrecognised future tier string still passes through verbatim.
pub(crate) fn format_plan_label(sub_type: Option<&str>, rate_tier: Option<&str>) -> String {
    if let Some(plan) = resolve_plan(sub_type, rate_tier, None) {
        return plan.label().to_string();
    }
    let tier = rate_tier.unwrap_or("");
    let multiplier = if tier.contains("20x") {
        " (20x)"
    } else if tier.contains("5x") {
        " (5x)"
    } else {
        ""
    };
    format!("{}{}", sub_type.unwrap_or("unknown"), multiplier)
}

fn format_duration_short(hours: f64) -> String {
    let total_minutes = (hours * 60.0).round() as i64;
    let days = total_minutes / (24 * 60);
    let remaining = total_minutes % (24 * 60);
    let h = remaining / 60;
    let m = remaining % 60;
    match (days, h, m) {
        (0, 0, m) => format!("{m}m"),
        (0, h, 0) => format!("{h}h"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, 0, _) => format!("{d}d"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

// --- Plan recommendation ---

/// Claude subscription plans we can reason about.
/// Prices are Anthropic's public USD rates as of early 2026; may drift.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Plan {
    Pro,
    Max5x,
    Max20x,
    TeamStandard,
    TeamPremium,
    Enterprise,
}

impl Plan {
    /// Usage capacity expressed in "Pro units" — Anthropic describes
    /// Max as 5×/20× Pro's weekly limit.
    ///
    /// Seat plans get 1.0 rather than an invented multiplier: `run_plan_mode`
    /// returns before the recommendation math for them.
    fn pro_units(self) -> f64 {
        match self {
            Plan::Pro => 1.0,
            Plan::Max5x => 5.0,
            Plan::Max20x => 20.0,
            Plan::TeamStandard | Plan::TeamPremium | Plan::Enterprise => 1.0,
        }
    }

    /// `None` for Enterprise, which is negotiated per contract.
    fn price_usd(self) -> Option<f64> {
        match self {
            Plan::Pro => Some(20.0),
            Plan::Max5x => Some(100.0),
            Plan::Max20x => Some(200.0),
            Plan::TeamStandard => Some(25.0),
            Plan::TeamPremium => Some(125.0),
            Plan::Enterprise => None,
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Plan::Pro => "Claude Pro",
            Plan::Max5x => "Claude Max (5x)",
            Plan::Max20x => "Claude Max (20x)",
            Plan::TeamStandard => "Claude Team",
            Plan::TeamPremium => "Claude Team (Premium)",
            Plan::Enterprise => "Claude Enterprise",
        }
    }

    /// Pro and Max only: an organisation seat isn't the user's to change.
    fn is_self_serve(self) -> bool {
        matches!(self, Plan::Pro | Plan::Max5x | Plan::Max20x)
    }

    fn downgrade(self) -> Option<Plan> {
        match self {
            Plan::Max5x => Some(Plan::Pro),
            Plan::Max20x => Some(Plan::Max5x),
            _ => None,
        }
    }

    fn upgrade(self) -> Option<Plan> {
        match self {
            Plan::Pro => Some(Plan::Max5x),
            Plan::Max5x => Some(Plan::Max20x),
            _ => None,
        }
    }
}

/// The one place a plan is decided, from whichever of the three signals a
/// caller has. `organization_type` is checked before the rate-limit tier
/// because a Team seat reports a Max-shaped tier (`default_claude_max_5x`)
/// and would otherwise be read as personal Max — at the wrong price, and
/// inconsistently between `account list` and `sub`.
pub(crate) fn resolve_plan(
    sub_type: Option<&str>,
    rate_tier: Option<&str>,
    org_type: Option<&str>,
) -> Option<Plan> {
    let sub = sub_type.unwrap_or("");
    let tier = rate_tier.unwrap_or("");

    if org_type == Some("claude_team") || sub == "team" {
        return Some(if tier.contains("5x") || tier.contains("20x") {
            Plan::TeamPremium
        } else {
            Plan::TeamStandard
        });
    }
    if org_type == Some("claude_enterprise") || sub == "enterprise" {
        return Some(Plan::Enterprise);
    }

    if tier.contains("20x") {
        return Some(Plan::Max20x);
    }
    if tier.contains("5x") {
        return Some(Plan::Max5x);
    }
    match sub {
        "max" => Some(Plan::Max5x),
        "pro" => Some(Plan::Pro),
        _ => {
            if tier.contains("max") || org_type == Some("claude_max") {
                Some(Plan::Max5x)
            } else if tier.contains("pro") || org_type == Some("claude_pro") {
                Some(Plan::Pro)
            } else {
                None
            }
        }
    }
}

fn detect_plan(oauth: &OAuthCredentials) -> Option<Plan> {
    resolve_plan(
        oauth.subscription_type.as_deref(),
        oauth.rate_limit_tier.as_deref(),
        None,
    )
}

#[derive(Debug)]
enum Recommendation {
    Stay,
    Downgrade(Plan),
    Upgrade(Plan),
}

/// Project a utilization % from `from` to `to`, scaled by Pro-unit capacity.
fn project_pct(pct: f64, from: Plan, to: Plan) -> f64 {
    pct * from.pro_units() / to.pro_units()
}

/// Decide whether to recommend a plan change.
/// - Upgrade: at least 2 of the recent cycles hit ≥95%, or avg ≥85%.
/// - Downgrade: peak cycle projected onto the lower plan stays ≤85%.
/// - Otherwise: stay.
fn recommend(current: Plan, utilizations: &[f64]) -> Recommendation {
    if utilizations.is_empty() {
        return Recommendation::Stay;
    }
    let avg = utilizations.iter().sum::<f64>() / utilizations.len() as f64;
    let max = utilizations.iter().cloned().fold(0.0_f64, f64::max);
    let near_cap = utilizations.iter().filter(|&&x| x >= 95.0).count();

    if let Some(higher) = current.upgrade() {
        if near_cap >= 2 || avg >= 85.0 {
            return Recommendation::Upgrade(higher);
        }
    }

    if let Some(lower) = current.downgrade() {
        if project_pct(max, current, lower) <= 85.0 {
            return Recommendation::Downgrade(lower);
        }
    }

    Recommendation::Stay
}

/// Monthly difference between two plans, `None` when either is negotiated.
fn price_delta(from: Plan, to: Plan) -> Option<f64> {
    Some(from.price_usd()? - to.price_usd()?)
}

fn run_plan_mode(
    oauth: &OAuthCredentials,
    store: &SnapshotStore,
    current_cycle_end: DateTime<Utc>,
    exchange: &ExchangeRate,
    live_plan: Option<Plan>,
    usage: &Option<UsageResponse>,
) -> Result<()> {
    // Live profile is the source of truth; OAuth claims are the fallback.
    let Some(current) = live_plan.or_else(|| detect_plan(oauth)) else {
        bail!(
            "Unsupported subscription type '{}'. Plan recommendations only cover Claude Pro and Max (5x / 20x).",
            oauth.subscription_type.as_deref().unwrap_or("unknown")
        );
    };

    // Use completed cycles only — exclude the in-progress current cycle.
    // Snapshots for past cycles retain the last captured utilization for that week.
    let target_end = round_to_minute(current_cycle_end);
    let mut completed: Vec<&CycleSnapshot> = store
        .snapshots
        .iter()
        .filter(|s| round_to_minute(s.cycle_end) != target_end)
        .collect();
    completed.sort_by_key(|s| s.cycle_end);
    let recent: Vec<&CycleSnapshot> = completed.iter().rev().take(4).rev().copied().collect();

    // Partition by provenance: native (current plan) drives the heuristic,
    // foreign goes to the table only (re-projected), unknown is excluded.
    let native: Vec<&CycleSnapshot> = recent
        .iter()
        .copied()
        .filter(|s| s.plan == Some(current))
        .collect();
    let foreign: Vec<&CycleSnapshot> = recent
        .iter()
        .copied()
        .filter(|s| matches!(s.plan, Some(p) if p != current))
        .collect();
    let mixed_plans = !foreign.is_empty() || recent.iter().any(|s| s.plan.is_none());

    eprintln!(
        "{} — {}/month",
        current.label(),
        match current.price_usd() {
            Some(p) => exchange.format_cost(Some(p)),
            None => "negotiated".to_string(),
        }
    );
    eprintln!();

    // An organisation seat isn't the user's to switch, so the recommendation
    // math is meaningless for it.
    if !current.is_self_serve() {
        eprintln!("Seat managed by your organisation — no plan change to recommend.");
        return Ok(());
    }

    let native_utilizations: Vec<f64> = native.iter().map(|s| s.utilization).collect();
    let opus_pct = usage.as_ref().and_then(|u| u.model_limit_pct("Opus"));

    enum Synth {
        None,
        Recent,                     // post-switch, no useful data yet
        Partial { projected: f64 }, // in-progress current cycle, ≥48h
    }

    let synth = if native.is_empty() {
        // Post-switch: try the in-progress cycle as a single synthetic point
        // when we have at least 48h of history on the new plan.
        let cycle_start = current_cycle_end - Duration::days(7);
        let elapsed_h = Utc::now().signed_duration_since(cycle_start).num_minutes() as f64 / 60.0;
        let live_pct = usage
            .as_ref()
            .and_then(|u| u.seven_day.as_ref())
            .map(|w| w.utilization);
        match (live_pct, elapsed_h >= 48.0) {
            (Some(pct), true) if pct > 0.0 => {
                let cycle_remaining_h = current_cycle_end
                    .signed_duration_since(Utc::now())
                    .num_minutes() as f64
                    / 60.0;
                let rate_per_h = pct / elapsed_h;
                let projected = (pct + rate_per_h * cycle_remaining_h).min(200.0);
                Synth::Partial { projected }
            }
            _ => Synth::Recent,
        }
    } else {
        Synth::None
    };

    let (avg, max, rec): (f64, f64, Recommendation) = if !native.is_empty() {
        let avg = native_utilizations.iter().sum::<f64>() / native_utilizations.len() as f64;
        let max = native_utilizations.iter().cloned().fold(0.0_f64, f64::max);
        let mut rec = recommend(current, &native_utilizations);
        // Opus-share guard: per-snapshot Opus history isn't stored, so we
        // only block on the live current-cycle figure. If Opus is hot,
        // Pro's tighter Opus tier would throttle hard; defer the downgrade.
        if let Recommendation::Downgrade(Plan::Pro) = rec {
            if let Some(opus) = opus_pct {
                if opus >= 25.0 {
                    eprintln!(
                        "Pro downgrade skipped — Opus usage on current cycle (~{:.0}%) suggests Pro's tier limits would throttle hard.",
                        opus
                    );
                    rec = Recommendation::Stay;
                }
            }
        }
        (avg, max, rec)
    } else if let Synth::Partial { projected } = synth {
        let utils = vec![projected];
        let mut rec = recommend(current, &utils);
        if let Recommendation::Downgrade(Plan::Pro) = rec {
            if let Some(opus) = opus_pct {
                if opus >= 25.0 {
                    eprintln!(
                        "Pro downgrade skipped — Opus usage on current cycle (~{:.0}%) suggests Pro's tier limits would throttle hard.",
                        opus
                    );
                    rec = Recommendation::Stay;
                }
            }
        }
        (projected, projected, rec)
    } else {
        (0.0, 0.0, Recommendation::Stay)
    };

    // Headline. Special-case the post-switch "no native data, no useful
    // partial cycle" case — show the table but defer the explanatory note
    // to *after* the table so the recommendation slot stays visually clean.
    let recent_switch = native.is_empty() && matches!(synth, Synth::Recent);
    let mut printed_recommendation = false;
    if recent_switch {
        // Note rendered post-table; nothing here.
    } else {
        printed_recommendation = true;
        let cycle_count_label = if native.is_empty() {
            "1 (partial cycle)".to_string()
        } else {
            format!("{}", native.len())
        };
        match rec {
            Recommendation::Downgrade(to) => {
                let savings = price_delta(current, to);
                let proj_avg = project_pct(avg, current, to);
                let proj_max = project_pct(max, current, to);
                eprintln!(
                    "▸ Recommend: downgrade to {} — save ~{}/month",
                    to.label(),
                    exchange.format_cost(savings)
                );
                eprintln!();
                eprintln!(
                    "  {}-cycle average was {:.0}% (peak {:.0}%). On {}, this projects to",
                    cycle_count_label,
                    avg,
                    max,
                    to.label()
                );
                eprintln!(
                    "  ~{:.0}% avg (~{:.0}% peak) — comfortable headroom.",
                    proj_avg, proj_max
                );
            }
            Recommendation::Upgrade(to) => {
                let extra = price_delta(to, current);
                eprintln!(
                    "▸ Recommend: upgrade to {} — +{}/month",
                    to.label(),
                    exchange.format_cost(extra)
                );
                eprintln!();
                let near_cap = native_utilizations.iter().filter(|&&x| x >= 95.0).count();
                if near_cap >= 2 {
                    eprintln!(
                        "  You've hit ≥95% utilization in {} of the last {} cycles.",
                        near_cap,
                        native.len()
                    );
                } else {
                    eprintln!(
                        "  {}-cycle average is {:.0}% — consistently near capacity.",
                        cycle_count_label, avg
                    );
                }
                eprintln!(
                    "  {} offers {:.0}× more headroom for the same workload.",
                    to.label(),
                    to.pro_units() / current.pro_units()
                );
            }
            Recommendation::Stay => {
                eprintln!("▸ Recommend: stay on {}", current.label());
                eprintln!();
                if native.is_empty() {
                    eprintln!(
                        "  Partial-cycle projection: ~{:.0}% on {}.",
                        max,
                        current.label()
                    );
                } else {
                    eprintln!(
                        "  {}-cycle average was {:.0}% (peak {:.0}%).",
                        cycle_count_label, avg, max
                    );
                }
                if let Some(lower) = current.downgrade() {
                    let proj_max = project_pct(max, current, lower);
                    eprintln!(
                        "  Downgrading to {} would push peak to ~{:.0}% — too tight.",
                        lower.label(),
                        proj_max
                    );
                } else {
                    eprintln!("  Utilization is in a comfortable range for this plan.");
                }
            }
        }
    }

    if native.is_empty() && matches!(synth, Synth::Recent) && recent.len() < 2 && foreign.is_empty()
    {
        // Fresh install or genuinely no data — preserve the original guidance.
        eprintln!();
        eprintln!("Run `tku sub` over a few weekly cycles first — recommendations need");
        eprintln!("at least 2 completed cycles to be meaningful.");
        return Ok(());
    }

    if printed_recommendation {
        eprintln!();
    }

    // Cycle table
    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    // Ascending tier order, regardless of which is current. Current keeps a
    // bare label; others get an "on " prefix so the user can still spot it.
    const TIER_ORDER: [Plan; 3] = [Plan::Pro, Plan::Max5x, Plan::Max20x];
    let mut header = vec![Cell::new("Period")];
    if mixed_plans {
        header.push(Cell::new("Plan"));
    }
    for plan in TIER_ORDER {
        let label = if plan == current {
            plan.label().to_string()
        } else {
            format!("on {}", plan.label())
        };
        header.push(Cell::new(label));
    }
    table.set_header(header);

    for snap in &recent {
        let start = snap.cycle_end - Duration::days(7);
        let period_label = format!(
            "{} → {}",
            start.format("%b %-d"),
            snap.cycle_end.format("%b %-d")
        );
        // Re-project foreign snapshots onto current; unknown stay as `?`.
        let snap_plan = snap.plan;
        let on_current_pct: Option<f64> = match snap_plan {
            Some(p) if p == current => Some(snap.utilization),
            Some(p) => Some(project_pct(snap.utilization, p, current)),
            None => None,
        };

        let mut row = vec![Cell::new(&period_label)];
        if mixed_plans {
            let plan_cell = match snap_plan {
                Some(p) => p.label().to_string(),
                None => "?".to_string(),
            };
            row.push(Cell::new(plan_cell));
        }
        let project_from = on_current_pct;
        for plan in TIER_ORDER {
            let cell = match project_from {
                Some(p) if plan == current => format!("{:.0}%", p),
                Some(p) => format_projection(project_pct(p, current, plan)),
                None => "?".to_string(),
            };
            row.push(Cell::new(cell));
        }
        table.add_row(row);
    }

    println!("{table}");

    eprintln!();
    if printed_recommendation {
        let cycles_used = if native.is_empty() {
            "a partial cycle on the new plan".to_string()
        } else {
            format!(
                "{} completed weekly cycle{}",
                native.len(),
                if native.len() == 1 { "" } else { "s" }
            )
        };
        eprintln!("Based on {}. Seasonal patterns or", cycles_used);
        eprintln!("upcoming projects may shift your actual needs.");
    } else if recent_switch {
        eprintln!(
            "Note: just switched to {}. A recommendation will appear once",
            current.label()
        );
        eprintln!("there's ~48h of usage on the new plan, or one completed cycle.");
    }

    Ok(())
}

fn format_projection(pct: f64) -> String {
    if pct > 100.0 {
        format!(">100% (~{:.0}%)", pct)
    } else {
        format!("~{:.0}%", pct)
    }
}

fn format_overage(extra: Option<&ExtraUsage>, exchange: &ExchangeRate, offline: bool) -> String {
    let Some(extra) = extra else {
        return "\u{2014}".to_string();
    };
    if !extra.is_enabled {
        return "disabled".to_string();
    }
    // API returns cents, in the account's own billing currency.
    let currency = extra.currency.as_deref().unwrap_or("USD");
    let cents = |c: Option<f64>| match c {
        Some(c) => exchange.format_cost(Some(exchange.to_usd(c / 100.0, currency, offline))),
        None => "\u{2014}".to_string(),
    };
    format!(
        "{} / {}",
        cents(extra.used_credits),
        cents(extra.monthly_limit)
    )
}

// --- Cross-account view (`tku sub --all`) ---

/// One row in the cross-account overview. Each account has its own billing
/// cycle, plan, and OAuth token, so the only thing we sum across rows is
/// the cost column — usage % comparisons are deliberately left to the user.
struct AccountRow {
    name: String,
    is_active: bool,
    plan_label: String,
    seven_day_pct: Option<f64>,
    seven_day_source: UsageSource,
    five_hour_pct: Option<f64>,
    resets_at: Option<DateTime<Utc>>,
    cost: Option<f64>,
    note: Option<String>,
}

/// Render a one-row-per-account overview of every registered Claude account.
///
/// Per-account behavior:
/// - Currently-active account uses the live Claude Code login (fresh token;
///   Claude Code refreshes it on every run).
/// - Inactive accounts use their stashed credentials. If the stashed token
///   has expired, we skip the API call and fall back to the cached snapshot;
///   the user is told to switch in and re-auth to get fresh data.
/// - Cost is always computed locally from records; it works fully offline.
pub fn run_all(
    exchange: &ExchangeRate,
    records: &[UsageRecord],
    pricing: &dyn PricingMap,
    offline: bool,
) -> Result<()> {
    let registry = crate::accounts::load_registry("claude");
    if registry.accounts.is_empty() {
        eprintln!("No accounts registered.");
        eprintln!();
        eprintln!("Run `tku sub` once to auto-register your current account, or");
        eprintln!("`tku account add <name>` to register additional accounts.");
        return Ok(());
    }

    let active_id = registry.latest_switch().map(|s| s.id.clone());

    let claude_records: Vec<&UsageRecord> = records
        .iter()
        .filter(|r| r.provider == Provider::Claude)
        .collect();

    // Live creds load once — cheap, and avoids re-reading + re-parsing per
    // active-account match (there's only ever one active, but this also
    // keeps the inactive branch from accidentally touching the live login).
    let live_creds = crate::creds::live()
        .ok()
        .and_then(|store| read_live_credentials(&store).ok().flatten());

    let rows: Vec<AccountRow> = registry
        .accounts
        .iter()
        .map(|account| {
            let is_active = active_id.as_deref() == Some(account.id.as_str());
            gather_account_row(
                account,
                is_active,
                live_creds.clone(),
                &claude_records,
                &registry,
                pricing,
                offline,
            )
        })
        .collect();

    let mut table = Table::new();
    table.load_style(UTF8_FULL_CONDENSED);
    table.set_content_arrangement(ContentArrangement::Dynamic);
    table.set_header(vec![
        Cell::new("Account"),
        Cell::new("Plan"),
        Cell::new("7-day"),
        Cell::new("5h"),
        Cell::new("Resets"),
        Cell::new("Cost"),
    ]);

    let mut total_cost = 0.0;
    let mut any_cost = false;
    for row in &rows {
        let name_cell = if row.is_active {
            format!("* {}", row.name)
        } else {
            format!("  {}", row.name)
        };
        let name_with_note = match &row.note {
            Some(n) => format!("{name_cell}\n  ({n})"),
            None => name_cell,
        };

        let seven_str = match (row.seven_day_pct, row.seven_day_source) {
            (Some(p), UsageSource::Estimated) => format!("~{:.0}%", p),
            (Some(p), _) => format!("{:.0}%", p),
            (None, _) => "—".to_string(),
        };
        let five_str = match row.five_hour_pct {
            Some(p) => format!("{:.0}%", p),
            None => "—".to_string(),
        };
        let resets_str = row
            .resets_at
            .map(|r| {
                r.with_timezone(&chrono::Local)
                    .format("%b %-d, %-I:%M%P")
                    .to_string()
            })
            .unwrap_or_else(|| "—".to_string());
        let cost_str = exchange.format_cost(row.cost);
        if let Some(c) = row.cost {
            total_cost += c;
            any_cost = true;
        }

        table.add_row(vec![
            Cell::new(name_with_note),
            Cell::new(&row.plan_label),
            Cell::new(&seven_str),
            Cell::new(&five_str),
            Cell::new(&resets_str),
            Cell::new(&cost_str),
        ]);
    }

    // Summing usage % across accounts on different cycles isn't meaningful,
    // so the TOTAL row only fills the cost column. Skip the row entirely
    // when there's a single account — it would just duplicate the data.
    if rows.len() > 1 && any_cost {
        table.add_row(vec![
            Cell::new("TOTAL"),
            Cell::new(""),
            Cell::new(""),
            Cell::new(""),
            Cell::new(""),
            Cell::new(exchange.format_cost(Some(total_cost))),
        ]);
    }

    println!("{table}");
    eprintln!();
    eprintln!("* = currently active. Run `tku sub --account <name>` for full details.");

    Ok(())
}

fn records_owned_by<'a>(
    records: impl IntoIterator<Item = &'a UsageRecord>,
    name: &str,
    registry: &crate::accounts::Registry,
) -> Vec<&'a UsageRecord> {
    records
        .into_iter()
        .filter(|r| registry.owner_of(r.account_uuid.as_deref(), r.timestamp) == Some(name))
        .collect()
}

/// Records of the active account and those no registered account owns;
/// every record while no switch is logged.
fn active_account_records<'a>(
    records: impl Iterator<Item = &'a UsageRecord>,
    registry: &crate::accounts::Registry,
) -> Vec<&'a UsageRecord> {
    let Some(active) = registry.latest_switch() else {
        return records.collect();
    };
    records
        .filter(|r| {
            registry
                .owner_of(r.account_uuid.as_deref(), r.timestamp)
                .and_then(|name| registry.find_by_name(name))
                .is_none_or(|owner| owner.id == active.id)
        })
        .collect()
}

fn gather_account_row(
    account: &crate::accounts::Account,
    is_active: bool,
    live_creds: Option<Credentials>,
    claude_records: &[&UsageRecord],
    registry: &crate::accounts::Registry,
    pricing: &dyn PricingMap,
    offline: bool,
) -> AccountRow {
    let account_records = records_owned_by(claude_records.iter().copied(), &account.name, registry);

    let creds = if is_active {
        live_creds
    } else {
        let path = crate::accounts::stashed_creds_path("claude", &account.name);
        path.filter(|p| p.exists())
            .and_then(|p| fs::read_to_string(&p).ok())
            .and_then(|d| serde_json::from_str::<Credentials>(&d).ok())
    };

    let oauth = creds.as_ref().and_then(|c| c.claude_ai_oauth.as_ref());

    let now_ms = Utc::now().timestamp_millis() as u64;
    let creds_fresh = oauth.map(|o| now_ms <= o.expires_at).unwrap_or(false);

    let mut store = load_snapshots(&account.id);
    let cached_cycle = current_cycle_from_snapshots(&store);

    // Live profile only for the active account — inactive tokens may be
    // stale and we don't want to spam the API per-account on every run.
    let live_plan = if is_active && creds_fresh {
        oauth.and_then(|o| resolve_live_plan(&o.access_token, &account.id, offline).0)
    } else {
        None
    };

    // Plan label: live profile (active) → OAuth claims → most-recent snapshot's
    // tagged plan → registry-stamped subscription_type at registration time.
    //
    // Claims sit ahead of the snapshot tag because they describe the account as
    // it stands now, while a tag records what some past cycle ran on — and a tag
    // written before Team seats were modelled says Max for a Team account, which
    // is exactly the `account list` / `sub` disagreement this resolver exists to
    // end. The tag still drives the native/foreign cycle partition.
    let claims = oauth
        .map(|o| (o.subscription_type.as_deref(), o.rate_limit_tier.as_deref()))
        .unwrap_or((
            account.subscription_type.as_deref(),
            account.rate_limit_tier.as_deref(),
        ));
    let plan_label = if let Some(p) = live_plan {
        p.label().to_string()
    } else if let Some(p) = resolve_plan(claims.0, claims.1, None) {
        p.label().to_string()
    } else if let Some(p) = store
        .snapshots
        .iter()
        .max_by_key(|s| s.captured_at)
        .and_then(|s| s.plan)
    {
        p.label().to_string()
    } else {
        format_plan_label(claims.0, claims.1)
    };

    // Fetch unless we're offline or the token's stale. Inactive accounts
    // with stashed-but-expired tokens degrade gracefully to cached data —
    // we don't want a dead account to break the whole overview.
    let usage = if offline || !creds_fresh {
        None
    } else {
        oauth.and_then(|o| fetch_usage(&o.access_token).ok())
    };

    let resolved_plan = live_plan.or_else(|| oauth.and_then(detect_plan));

    let mut note = None;
    if !creds_fresh && oauth.is_some() && !is_active {
        note = Some("token expired — `tku account use` to refresh".to_string());
    } else if oauth.is_none() && !is_active {
        note = Some("no stashed credentials".to_string());
    }

    let seven_day = usage.as_ref().and_then(|u| u.seven_day.as_ref());
    let resets_at = seven_day
        .and_then(UsageWindow::cycle_end)
        .or_else(|| cached_cycle.map(|(_, end)| end));

    let cost = match resets_at {
        Some(end) => {
            let start = end - Duration::days(7);
            let upper = end.min(Utc::now());
            cost_in_range(&account_records, start, upper, pricing)
        }
        None => None,
    };

    // Persist fresh API data under this account's UUID so a later `--all`
    // run can show the % even if this account's token has since expired.
    if let (Some(end), Some(w)) = (resets_at, &seven_day) {
        save_snapshot(end, w.utilization, cost, resolved_plan, &mut store);
    }

    // Reuse the same Live → Estimated → Cached resolution the single-account
    // view uses, so a cycle with cached snapshot + cost data shows the
    // "~XX%" estimate instead of the stale calibration value.
    let (seven_day_pct, seven_day_source) = match resets_at {
        Some(end) => {
            resolve_current_usage(usage.as_ref(), &store, end, &account_records, pricing, cost)
        }
        None => (None, UsageSource::Cached),
    };

    let five_hour_pct = usage
        .as_ref()
        .and_then(|u| u.five_hour.as_ref())
        .map(|w| w.utilization);

    AccountRow {
        name: account.name.clone(),
        is_active,
        plan_label,
        seven_day_pct,
        seven_day_source,
        five_hour_pct,
        resets_at,
        cost,
        note,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1_SAMPLE: &str = r#"{
        "snapshots": [
            {
                "cycle_end": "2026-04-01T10:00:00Z",
                "utilization": 18.0,
                "captured_at": "2026-03-28T10:00:00Z",
                "cost_at_calibration": 42.5
            },
            {
                "cycle_end": "2026-04-08T10:00:00Z",
                "utilization": 22.0,
                "captured_at": "2026-04-05T10:00:00Z",
                "cost_at_calibration": 51.0
            }
        ]
    }"#;

    const V2_SAMPLE: &str = r#"{
        "version": 2,
        "accounts": {
            "org-aaa": {
                "snapshots": [
                    {
                        "cycle_end": "2026-04-01T10:00:00Z",
                        "utilization": 18.0,
                        "captured_at": "2026-03-28T10:00:00Z",
                        "cost_at_calibration": 42.5
                    }
                ]
            },
            "org-bbb": {
                "snapshots": []
            }
        }
    }"#;

    // Reshaped usage API: per-model limits live in `limits[]` keyed by
    // `scope.model.display_name`; the flat `seven_day_opus`/`_sonnet` fields
    // now come back null.
    const USAGE_LIMITS_SAMPLE: &str = r#"{
        "five_hour": { "utilization": 5.0, "resets_at": "2026-07-13T11:30:00Z" },
        "seven_day": { "utilization": 45.0, "resets_at": "2026-07-18T17:00:00Z" },
        "seven_day_opus": null,
        "seven_day_sonnet": null,
        "seven_day_omelette": null,
        "tangelo": null,
        "limits": [
            { "kind": "session", "group": "session", "percent": 5, "is_active": false },
            { "kind": "weekly_all", "group": "weekly", "percent": 45, "is_active": true, "scope": null },
            { "kind": "weekly_scoped", "group": "weekly", "percent": 12,
              "scope": { "model": { "id": null, "display_name": "Fable" } }, "is_active": true },
            { "kind": "weekly_scoped", "group": "weekly", "percent": 30,
              "scope": { "model": { "id": null, "display_name": "Opus" } }, "is_active": true }
        ]
    }"#;

    #[test]
    fn parses_scoped_model_limits_from_new_array() {
        let u: UsageResponse = serde_json::from_str(USAGE_LIMITS_SAMPLE).unwrap();
        // weekly_all (no model scope) is excluded; per-model entries survive in order.
        assert_eq!(
            u.scoped_model_limits(),
            vec![("Fable".to_string(), 12.0), ("Opus".to_string(), 30.0)]
        );
        assert_eq!(u.model_limit_pct("fable"), Some(12.0));
        assert_eq!(u.model_limit_pct("Opus"), Some(30.0));
        assert_eq!(u.model_limit_pct("Sonnet"), None);
    }

    #[test]
    fn falls_back_to_legacy_flat_windows_when_limits_absent() {
        // Older API shape: no `limits[]`, model usage in flat fields.
        let legacy = r#"{
            "five_hour": { "utilization": 3.0 },
            "seven_day": { "utilization": 40.0 },
            "seven_day_sonnet": { "utilization": 20.0 },
            "seven_day_opus": { "utilization": 55.0 }
        }"#;
        let u: UsageResponse = serde_json::from_str(legacy).unwrap();
        assert_eq!(
            u.scoped_model_limits(),
            vec![("Sonnet".to_string(), 20.0), ("Opus".to_string(), 55.0)]
        );
        assert_eq!(u.model_limit_pct("Opus"), Some(55.0));
    }

    #[test]
    fn parses_disabled_extra_usage_with_null_amounts() {
        let u: UsageResponse = serde_json::from_str(
            r#"{ "extra_usage": { "is_enabled": false, "monthly_limit": null, "used_credits": null } }"#,
        )
        .unwrap();
        assert!(!u.extra_usage.unwrap().is_enabled);
    }

    #[test]
    fn migrates_v1_to_v2_under_current_org() {
        let store = parse_on_disk(V1_SAMPLE, "org-abc-123");
        assert_eq!(store.version, 2);
        assert_eq!(store.accounts.len(), 1);
        let bucket = store
            .accounts
            .get("org-abc-123")
            .expect("v1 snapshots should migrate under migration_org key");
        assert_eq!(bucket.snapshots.len(), 2);
        assert_eq!(bucket.snapshots[0].utilization, 18.0);
        assert_eq!(bucket.snapshots[0].cost_at_calibration, Some(42.5));
        assert_eq!(bucket.snapshots[1].utilization, 22.0);
    }

    #[test]
    fn preserves_v2_format_ignoring_migration_org() {
        let store = parse_on_disk(V2_SAMPLE, "org-should-be-ignored");
        assert_eq!(store.version, 2);
        assert_eq!(store.accounts.len(), 2);
        assert!(store.accounts.contains_key("org-aaa"));
        assert!(store.accounts.contains_key("org-bbb"));
        assert!(!store.accounts.contains_key("org-should-be-ignored"));
        assert_eq!(store.accounts["org-aaa"].snapshots.len(), 1);
        assert_eq!(store.accounts["org-bbb"].snapshots.len(), 0);
    }

    #[test]
    fn handles_empty_input() {
        let store = parse_on_disk("", "org-abc");
        assert_eq!(store.version, 2);
        assert!(store.accounts.is_empty());
    }

    #[test]
    fn handles_corrupt_input() {
        let store = parse_on_disk("not valid json", "org-abc");
        assert_eq!(store.version, 2);
        assert!(store.accounts.is_empty());
    }

    #[test]
    fn migration_roundtrips_through_v2() {
        // v1 → parse → serialize → parse again should land on identical v2 content.
        let store = parse_on_disk(V1_SAMPLE, "org-abc-123");
        let serialized = serde_json::to_string_pretty(&store).expect("serialize");
        let reparsed = parse_on_disk(&serialized, "org-should-not-matter-now");
        assert_eq!(reparsed.version, 2);
        assert_eq!(reparsed.accounts.len(), 1);
        assert_eq!(reparsed.accounts["org-abc-123"].snapshots.len(), 2);
    }

    // --- Plan serde + provenance tests ---

    #[test]
    fn plan_serializes_to_stable_strings() {
        assert_eq!(serde_json::to_string(&Plan::Pro).unwrap(), "\"pro\"");
        assert_eq!(serde_json::to_string(&Plan::Max5x).unwrap(), "\"max5x\"");
        assert_eq!(serde_json::to_string(&Plan::Max20x).unwrap(), "\"max20x\"");
    }

    #[test]
    fn plan_roundtrips_through_serde() {
        for p in [Plan::Pro, Plan::Max5x, Plan::Max20x] {
            let s = serde_json::to_string(&p).unwrap();
            let back: Plan = serde_json::from_str(&s).unwrap();
            assert_eq!(p, back);
        }
    }

    const V2_WITH_PLAN: &str = r#"{
        "version": 2,
        "accounts": {
            "org-aaa": {
                "snapshots": [
                    {
                        "cycle_end": "2026-04-01T10:00:00Z",
                        "utilization": 18.0,
                        "captured_at": "2026-03-28T10:00:00Z",
                        "cost_at_calibration": 42.5,
                        "plan": "max5x"
                    }
                ]
            }
        }
    }"#;

    #[test]
    fn snapshot_with_plan_roundtrips() {
        let store = parse_on_disk(V2_WITH_PLAN, "ignored");
        let snap = &store.accounts["org-aaa"].snapshots[0];
        assert_eq!(snap.plan, Some(Plan::Max5x));

        let serialized = serde_json::to_string_pretty(&store).expect("serialize");
        let reparsed = parse_on_disk(&serialized, "ignored");
        let snap2 = &reparsed.accounts["org-aaa"].snapshots[0];
        assert_eq!(snap2.plan, Some(Plan::Max5x));
        assert_eq!(snap2.utilization, 18.0);
    }

    #[test]
    fn snapshot_without_plan_field_loads_as_none() {
        // V2_SAMPLE has no `plan` field on its snapshot.
        let store = parse_on_disk(V2_SAMPLE, "ignored");
        let snap = &store.accounts["org-aaa"].snapshots[0];
        assert_eq!(snap.plan, None);
        // And re-serializes cleanly.
        let serialized = serde_json::to_string(&store).expect("serialize");
        assert!(serialized.contains("org-aaa"));
    }

    // --- recommend() native-only correctness ---

    #[test]
    fn recommend_with_natives_preserves_existing_behavior() {
        // High avg → upgrade.
        let rec = recommend(Plan::Max5x, &[88.0, 90.0, 92.0, 87.0]);
        assert!(matches!(rec, Recommendation::Upgrade(Plan::Max20x)));

        // Two near-cap cycles → upgrade.
        let rec = recommend(Plan::Pro, &[96.0, 95.0, 60.0]);
        assert!(matches!(rec, Recommendation::Upgrade(Plan::Max5x)));

        // Comfortable headroom on a lower plan → downgrade.
        // Max5x(15%) projected onto Pro = 15 * 5 = 75% ≤ 85 → downgrade.
        let rec = recommend(Plan::Max5x, &[10.0, 12.0, 15.0]);
        assert!(matches!(rec, Recommendation::Downgrade(Plan::Pro)));

        // Stay: utilization in mid-band on Max5x.
        // peak=50 → on Pro = 250% > 85 → no downgrade. avg=43 < 85 → no upgrade.
        let rec = recommend(Plan::Max5x, &[40.0, 50.0, 40.0]);
        assert!(matches!(rec, Recommendation::Stay));
    }

    #[test]
    fn recommend_with_empty_returns_stay() {
        let rec = recommend(Plan::Max5x, &[]);
        assert!(matches!(rec, Recommendation::Stay));
    }

    #[test]
    fn run_plan_native_only_filter_skips_foreign_evidence() {
        // The yo-yo regression: comfortable old-plan cycles must not
        // trigger an immediate re-upgrade after a downgrade.
        // We exercise the partition by simulating what `run_plan_mode`
        // does: feed only natives into recommend().
        let snaps = [
            // Foreign (pre-downgrade Max5x cycles, very low utilization)
            CycleSnapshot {
                cycle_end: "2026-04-01T10:00:00Z".parse().unwrap(),
                utilization: 10.0,
                captured_at: "2026-03-28T10:00:00Z".parse().unwrap(),
                cost_at_calibration: None,
                plan: Some(Plan::Max5x),
            },
            CycleSnapshot {
                cycle_end: "2026-04-08T10:00:00Z".parse().unwrap(),
                utilization: 12.0,
                captured_at: "2026-04-05T10:00:00Z".parse().unwrap(),
                cost_at_calibration: None,
                plan: Some(Plan::Max5x),
            },
        ];
        let current = Plan::Pro;
        let native: Vec<&CycleSnapshot> =
            snaps.iter().filter(|s| s.plan == Some(current)).collect();
        let utils: Vec<f64> = native.iter().map(|s| s.utilization).collect();
        let rec = recommend(current, &utils);
        // No native data → Stay, regardless of the comfortable foreign cycles.
        assert!(matches!(rec, Recommendation::Stay));
    }

    #[test]
    fn recommend_mixed_plans_uses_only_natives() {
        let snaps = [
            // Foreign pre-upgrade Pro cycles at 96% — would trigger upgrade
            // if naively included, but they're foreign now.
            CycleSnapshot {
                cycle_end: "2026-04-01T10:00:00Z".parse().unwrap(),
                utilization: 96.0,
                captured_at: "2026-03-28T10:00:00Z".parse().unwrap(),
                cost_at_calibration: None,
                plan: Some(Plan::Pro),
            },
            CycleSnapshot {
                cycle_end: "2026-04-08T10:00:00Z".parse().unwrap(),
                utilization: 95.0,
                captured_at: "2026-04-05T10:00:00Z".parse().unwrap(),
                cost_at_calibration: None,
                plan: Some(Plan::Pro),
            },
            // Native Max5x cycles at moderate utilization.
            CycleSnapshot {
                cycle_end: "2026-04-15T10:00:00Z".parse().unwrap(),
                utilization: 30.0,
                captured_at: "2026-04-12T10:00:00Z".parse().unwrap(),
                cost_at_calibration: None,
                plan: Some(Plan::Max5x),
            },
            CycleSnapshot {
                cycle_end: "2026-04-22T10:00:00Z".parse().unwrap(),
                utilization: 35.0,
                captured_at: "2026-04-19T10:00:00Z".parse().unwrap(),
                cost_at_calibration: None,
                plan: Some(Plan::Max5x),
            },
        ];
        let current = Plan::Max5x;
        let utils: Vec<f64> = snaps
            .iter()
            .filter(|s| s.plan == Some(current))
            .map(|s| s.utilization)
            .collect();
        let rec = recommend(current, &utils);
        // peak=35% on Max5x → on Pro = 175% > 85, can't downgrade.
        // avg=32.5% → no upgrade. → Stay.
        assert!(matches!(rec, Recommendation::Stay));
    }

    #[test]
    fn save_snapshot_forks_on_plan_change() {
        // Same cycle_end, different plans → two entries, not one mutation.
        let mut snaps: Vec<CycleSnapshot> = Vec::new();
        let cycle_end: DateTime<Utc> = "2026-04-15T10:00:00Z".parse().unwrap();
        let t1: DateTime<Utc> = "2026-04-13T10:00:00Z".parse().unwrap();
        let t2: DateTime<Utc> = "2026-04-14T10:00:00Z".parse().unwrap();

        apply_snapshot(
            &mut snaps,
            cycle_end,
            40.0,
            Some(120.0),
            Some(Plan::Max5x),
            t1,
        );
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].plan, Some(Plan::Max5x));

        apply_snapshot(
            &mut snaps,
            cycle_end,
            80.0,
            Some(180.0),
            Some(Plan::Pro),
            t2,
        );
        assert_eq!(snaps.len(), 2, "plan change should fork rather than mutate");

        // Original Max5x entry preserved as-is.
        let max5x = snaps
            .iter()
            .find(|s| s.plan == Some(Plan::Max5x))
            .expect("max5x entry preserved");
        assert_eq!(max5x.utilization, 40.0);
        assert_eq!(max5x.captured_at, t1);

        // New Pro entry appended.
        let pro = snaps
            .iter()
            .find(|s| s.plan == Some(Plan::Pro))
            .expect("pro entry appended");
        assert_eq!(pro.utilization, 80.0);
        assert_eq!(pro.captured_at, t2);
    }

    #[test]
    fn save_snapshot_updates_in_place_when_plan_unchanged() {
        let mut snaps: Vec<CycleSnapshot> = Vec::new();
        let cycle_end: DateTime<Utc> = "2026-04-15T10:00:00Z".parse().unwrap();
        let t1: DateTime<Utc> = "2026-04-13T10:00:00Z".parse().unwrap();
        let t2: DateTime<Utc> = "2026-04-14T10:00:00Z".parse().unwrap();
        apply_snapshot(&mut snaps, cycle_end, 40.0, None, Some(Plan::Max5x), t1);
        apply_snapshot(&mut snaps, cycle_end, 55.0, None, Some(Plan::Max5x), t2);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].utilization, 55.0);
        assert_eq!(snaps[0].captured_at, t2);
    }

    #[test]
    fn a_team_seat_is_not_read_as_personal_max() {
        // Profile API: organization_type wins over a Max-shaped tier string.
        assert_eq!(
            resolve_plan(None, Some("default_claude_max_5x"), Some("claude_team")),
            Some(Plan::TeamPremium)
        );
        // OAuth claims only, which is all `account list` has.
        assert_eq!(
            resolve_plan(Some("team"), Some("default_claude_max_5x"), None),
            Some(Plan::TeamPremium)
        );
        // Both formatters must therefore agree on the same account.
        assert_eq!(
            format_plan_label(Some("team"), Some("default_claude_max_5x")),
            "Claude Team (Premium)"
        );
        assert_eq!(
            format_tier("team", "default_claude_max_5x"),
            "Claude Team (Premium)"
        );
        assert_eq!(Plan::TeamPremium.price_usd(), Some(125.0));
    }

    #[test]
    fn personal_plans_and_enterprise_still_resolve() {
        assert_eq!(
            resolve_plan(Some("max"), Some("default_claude_max_20x"), None),
            Some(Plan::Max20x)
        );
        assert_eq!(
            resolve_plan(Some("max"), Some("default_claude_max_5x"), None),
            Some(Plan::Max5x)
        );
        assert_eq!(resolve_plan(Some("pro"), None, None), Some(Plan::Pro));
        assert_eq!(
            resolve_plan(None, None, Some("claude_enterprise")),
            Some(Plan::Enterprise)
        );
        assert_eq!(Plan::Enterprise.price_usd(), None);
        assert_eq!(
            resolve_plan(Some("team"), None, None),
            Some(Plan::TeamStandard)
        );
        assert_eq!(Plan::TeamStandard.price_usd(), Some(25.0));
    }

    #[test]
    fn an_unrecognised_tier_string_still_passes_through() {
        assert_eq!(
            resolve_plan(Some("ultra"), Some("default_ultra"), None),
            None
        );
        assert_eq!(
            format_plan_label(Some("ultra"), Some("default_ultra")),
            "ultra"
        );
        assert_eq!(format_plan_label(None, None), "unknown");
    }

    #[test]
    fn only_pro_and_max_get_a_recommendation() {
        assert!(Plan::Pro.is_self_serve());
        assert!(Plan::Max20x.is_self_serve());
        assert!(!Plan::TeamPremium.is_self_serve());
        assert!(!Plan::Enterprise.is_self_serve());
        // No neighbouring plan to climb to or from, either.
        assert_eq!(Plan::TeamPremium.upgrade(), None);
        assert_eq!(Plan::TeamPremium.downgrade(), None);
        assert!(matches!(
            recommend(Plan::TeamPremium, &[99.0, 99.0, 99.0]),
            Recommendation::Stay
        ));
    }

    fn eur_at(rate: f64) -> ExchangeRate {
        ExchangeRate {
            symbol: "\u{20ac}".to_string(),
            rate,
            code: "EUR".to_string(),
        }
    }

    #[test]
    fn eur_overage_credits_are_not_converted_twice() {
        let extra = ExtraUsage {
            is_enabled: true,
            monthly_limit: Some(5000.0),
            used_credits: Some(1234.0),
            currency: Some("EUR".to_string()),
        };
        // 1234 cents is already EUR 12.34, so it must display as EUR 12.34
        // rather than the EUR 11.11 a second USD->EUR pass would produce.
        assert_eq!(
            format_overage(Some(&extra), &eur_at(0.9), true),
            "\u{20ac}12.34 / \u{20ac}50.00"
        );
    }

    #[test]
    fn enabled_overage_with_null_limit_shows_unknown_limit() {
        let extra = ExtraUsage {
            is_enabled: true,
            monthly_limit: None,
            used_credits: Some(1234.0),
            currency: Some("EUR".to_string()),
        };
        assert_eq!(
            format_overage(Some(&extra), &eur_at(0.9), true),
            "\u{20ac}12.34 / \u{2014}"
        );
    }

    #[test]
    fn enabled_overage_with_null_used_shows_unknown_used() {
        let extra = ExtraUsage {
            is_enabled: true,
            monthly_limit: Some(5000.0),
            used_credits: None,
            currency: Some("EUR".to_string()),
        };
        assert_eq!(
            format_overage(Some(&extra), &eur_at(0.9), true),
            "\u{2014} / \u{20ac}50.00"
        );
    }

    #[test]
    fn overage_credits_without_a_currency_are_treated_as_usd() {
        let extra = ExtraUsage {
            is_enabled: true,
            monthly_limit: Some(5000.0),
            used_credits: Some(1234.0),
            currency: None,
        };
        assert_eq!(
            format_overage(Some(&extra), &eur_at(0.9), true),
            "\u{20ac}11.11 / \u{20ac}45.00"
        );
    }

    fn profile(account_uuid: Option<&str>, org_uuid: Option<&str>) -> ProfileResponse {
        serde_json::from_value(serde_json::json!({
            "account": { "uuid": account_uuid, "email": "a@example.com" },
            "organization": { "uuid": org_uuid, "name": "Org" },
        }))
        .unwrap()
    }

    #[test]
    fn identity_requires_account_uuid() {
        let err = identity_from_profile(&profile(None, Some("org-1")))
            .err()
            .unwrap();
        assert!(err.to_string().contains("account.uuid"), "{err}");
    }

    #[test]
    fn identity_requires_org_uuid() {
        let err = identity_from_profile(&profile(Some("acct-1"), None))
            .err()
            .unwrap();
        assert!(err.to_string().contains("organization.uuid"), "{err}");
    }

    #[test]
    fn identity_blob_carries_both_uuids() {
        let identity = identity_from_profile(&profile(Some("acct-1"), Some("org-1"))).unwrap();
        assert_eq!(identity.account_uuid, "acct-1");
        assert_eq!(identity.org_uuid, "org-1");
        assert_eq!(identity.oauth_account["accountUuid"], "acct-1");
        assert_eq!(identity.oauth_account["organizationUuid"], "org-1");
        assert_eq!(identity.oauth_account["emailAddress"], "a@example.com");
        assert_eq!(identity.id(), "acct-1@org-1");
    }

    #[test]
    fn identity_cache_is_saved_under_the_given_key() {
        let dir = scratch_home("profile-key");
        let home = paths::TestHome::set(&dir);
        let p = profile(Some("acct-1"), Some("org-1"));

        cache_identity_profile(&p, Some("org-1")).unwrap();
        assert!(load_cached_profile("org-1").is_some());
        assert!(load_cached_profile("acct-1@org-1").is_none());

        cache_identity_profile(&p, None).unwrap();
        assert!(load_cached_profile("acct-1@org-1").is_some());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    fn scratch_home(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tku-sub-test-{tag}-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir_all(dir.join("cache")).unwrap();
        fs::create_dir_all(dir.join("data")).unwrap();
        dir
    }

    fn snap(
        cycle_end: &str,
        captured_at: &str,
        utilization: f64,
        plan: Option<Plan>,
    ) -> CycleSnapshot {
        CycleSnapshot {
            cycle_end: cycle_end.parse().unwrap(),
            utilization,
            captured_at: captured_at.parse().unwrap(),
            cost_at_calibration: None,
            plan,
        }
    }

    fn write_store(accounts: &[(&str, Vec<CycleSnapshot>)]) {
        let mut on_disk = OnDiskStore::default_v2();
        for (id, snapshots) in accounts {
            on_disk.accounts.insert(
                (*id).to_string(),
                AccountSnapshots {
                    snapshots: snapshots.clone(),
                },
            );
        }
        let data = serde_json::to_string_pretty(&on_disk).unwrap();
        fs::write(snapshot_path().unwrap(), data).unwrap();
    }

    fn read_store() -> OnDiskStore {
        parse_on_disk(
            &fs::read_to_string(snapshot_path().unwrap()).unwrap(),
            "none",
        )
    }

    #[test]
    fn rekey_snapshots_moves_key() {
        let dir = scratch_home("move");
        let home = paths::TestHome::set(&dir);

        rekey_snapshots("org-1", "acct-1").unwrap();
        assert!(!snapshot_path().unwrap().exists());

        write_store(&[
            (
                "org-1",
                vec![snap(
                    "2026-04-01T10:00:00Z",
                    "2026-03-30T10:00:00Z",
                    10.0,
                    None,
                )],
            ),
            (
                "org-2",
                vec![snap(
                    "2026-04-01T10:00:00Z",
                    "2026-03-30T10:00:00Z",
                    20.0,
                    None,
                )],
            ),
        ]);
        let before = fs::read_to_string(snapshot_path().unwrap()).unwrap();
        rekey_snapshots("missing", "acct-9").unwrap();
        assert_eq!(
            fs::read_to_string(snapshot_path().unwrap()).unwrap(),
            before
        );

        rekey_snapshots("org-1", "acct-1").unwrap();
        let store = read_store();
        assert!(!store.accounts.contains_key("org-1"));
        assert_eq!(store.accounts["acct-1"].snapshots[0].utilization, 10.0);
        assert_eq!(store.accounts["org-2"].snapshots[0].utilization, 20.0);
        assert_eq!(store.version, 2);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_snapshots_merges_dedups_and_sorts() {
        let dir = scratch_home("merge");
        let home = paths::TestHome::set(&dir);

        let weeks = |start: i64, n: i64| -> Vec<CycleSnapshot> {
            (start..start + n)
                .map(|w| CycleSnapshot {
                    cycle_end: "2026-01-01T10:00:00Z".parse::<DateTime<Utc>>().unwrap()
                        + Duration::weeks(w),
                    utilization: 1.0,
                    captured_at: "2025-12-01T00:00:00Z".parse().unwrap(),
                    cost_at_calibration: None,
                    plan: Some(Plan::Max5x),
                })
                .collect()
        };
        let mut old = weeks(0, 8);
        old.push(snap(
            "2026-06-01T09:59:59.8Z",
            "2026-05-30T10:00:00Z",
            30.0,
            Some(Plan::Pro),
        ));
        let mut new = weeks(8, 8);
        new.push(snap(
            "2026-06-01T10:00:00.2Z",
            "2026-05-31T10:00:00Z",
            40.0,
            Some(Plan::Pro),
        ));
        new.push(snap(
            "2026-06-01T10:00:00Z",
            "2026-05-29T10:00:00Z",
            50.0,
            Some(Plan::Max5x),
        ));
        write_store(&[("org-1", old), ("acct-1", new)]);

        rekey_snapshots("org-1", "acct-1").unwrap();
        let store = read_store();
        assert!(!store.accounts.contains_key("org-1"));
        let merged = &store.accounts["acct-1"].snapshots;
        assert_eq!(merged.len(), 18);
        assert!(merged.windows(2).all(|w| w[0].cycle_end <= w[1].cycle_end));
        let june: Vec<_> = merged
            .iter()
            .filter(|s| s.cycle_end.format("%Y-%m-%d").to_string() == "2026-06-01")
            .collect();
        assert_eq!(june.len(), 2);
        assert!(june
            .iter()
            .any(|s| s.plan == Some(Plan::Pro) && s.utilization == 40.0));
        assert!(june
            .iter()
            .any(|s| s.plan == Some(Plan::Max5x) && s.utilization == 50.0));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    fn owned_ids(records: &[UsageRecord], name: &str) -> Vec<String> {
        let registry = crate::accounts::test_support::same_org_registry();
        records_owned_by(records, name, &registry)
            .into_iter()
            .map(|r| r.message_id.clone())
            .collect()
    }

    struct UnitPricing(crate::cost::ModelPricing);
    impl PricingMap for UnitPricing {
        fn get(&self, _model: &str) -> Option<&crate::cost::ModelPricing> {
            Some(&self.0)
        }
    }

    fn unit_pricing() -> UnitPricing {
        UnitPricing(crate::cost::ModelPricing {
            input_cost_per_token: 1.0,
            output_cost_per_token: 1.0,
            cache_read_input_token_cost: None,
            cache_creation_input_token_cost: None,
            cache_creation_1h_input_token_cost: None,
            supports_fast_mode: false,
        })
    }

    /// Offline row cost of `name` in `same_org_registry`, each record priced at 2.0, with a
    /// cached cycle around now for both accounts.
    fn row_cost(records: &[UsageRecord], name: &str) -> Option<f64> {
        let dir = scratch_home("row");
        let home = paths::TestHome::set(&dir);
        let now = Utc::now();
        let cycle = vec![snap(
            &(now + Duration::days(3)).to_rfc3339(),
            &now.to_rfc3339(),
            10.0,
            None,
        )];
        write_store(&[("acct-a@org-1", cycle.clone()), ("acct-b@org-1", cycle)]);

        let registry = crate::accounts::test_support::same_org_registry();
        let account = registry.find_by_name(name).unwrap();
        let refs: Vec<&UsageRecord> = records.iter().collect();
        let pricing = unit_pricing();
        let row = gather_account_row(account, false, None, &refs, &registry, &pricing, true);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
        row.cost
    }

    #[test]
    fn gather_account_row_filters_same_org_accounts_separately() {
        use crate::accounts::test_support::record;
        let hour_ago = Utc::now() - Duration::hours(1);
        let records = [
            record(Some("acct-a@org-1"), hour_ago),
            record(Some("acct-b@org-1"), hour_ago),
            record(Some("acct-b@org-1"), hour_ago),
        ];
        assert_eq!(row_cost(&records, "alice"), Some(2.0));
        assert_eq!(row_cost(&records, "bob"), Some(4.0));
    }

    #[test]
    fn records_owned_by_unknown_tag_falls_back_to_switch_log() {
        use crate::accounts::test_support::{record, ts};
        let mut during_bob = record(Some("acct-gone"), ts(1));
        during_bob.message_id = "bob".into();
        let mut untagged = record(None, ts(5));
        untagged.message_id = "alice".into();
        let mut before_log = record(Some("acct-gone"), ts(-1));
        before_log.message_id = "before-log".into();
        let records = [during_bob, untagged, before_log];
        assert_eq!(owned_ids(&records, "bob"), ["bob"]);
        assert_eq!(owned_ids(&records, "alice"), ["alice", "before-log"]);
    }

    #[test]
    fn gather_account_row_unknown_tag_falls_back_to_switch_log() {
        use crate::accounts::test_support::record;
        let records = [record(Some("acct-gone"), Utc::now() - Duration::hours(1))];
        assert_eq!(row_cost(&records, "alice"), Some(2.0));
        assert_eq!(row_cost(&records, "bob"), Some(0.0));
    }

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    #[test]
    fn jitter_around_the_hour_is_one_cycle() {
        let before = at("2026-07-18T17:59:59.8Z");
        let after = at("2026-07-18T18:00:00.2Z");
        let mut snapshots = Vec::new();
        let captured = at("2026-07-14T10:00:00Z");
        apply_snapshot(&mut snapshots, before, 10.0, None, None, captured);
        let later = captured + Duration::hours(1);
        apply_snapshot(&mut snapshots, after, 20.0, None, None, later);
        assert_eq!(snapshots.len(), 1);
        assert_eq!(snapshots[0].utilization, 20.0);

        let new_year = at("2027-01-01T00:00:00Z");
        assert_eq!(round_to_minute(at("2026-12-31T23:59:59.8Z")), new_year);
        assert_eq!(round_to_minute(at("2027-01-01T00:00:29.9Z")), new_year);
        let max = DateTime::<Utc>::MAX_UTC;
        assert!(max - round_to_minute(max) < Duration::minutes(1));
    }

    #[test]
    fn stored_duplicate_cycles_merge_on_load() {
        let dir = scratch_home("load");
        let home = paths::TestHome::set(&dir);
        let (early, late) = ("2026-07-18T16:59:59.9Z", "2026-07-18T17:00:00.4Z");
        write_store(&[(
            "acct-1",
            vec![
                snap(early, "2026-07-14T10:00:00Z", 74.0, Some(Plan::Max20x)),
                snap(late, "2026-07-13T10:00:00Z", 46.0, Some(Plan::Max20x)),
                snap(late, "2026-07-12T10:00:00Z", 90.0, Some(Plan::Pro)),
                snap(late, "2026-07-12T11:00:00Z", 92.0, None),
                snap(early, "2026-07-11T10:00:00Z", 5.0, None),
                snap("2026-07-25T17:00:00Z", "2026-07-20T10:00:00Z", 7.0, None),
            ],
        )]);

        let rows: Vec<_> = load_snapshots("acct-1")
            .snapshots
            .iter()
            .map(|s| (s.plan, s.utilization))
            .collect();
        assert_eq!(
            rows,
            [
                (Some(Plan::Max20x), 74.0),
                (Some(Plan::Pro), 92.0),
                (None, 7.0)
            ]
        );

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_third_capture_after_a_plan_change_does_not_fork() {
        let cycle_end = at("2026-07-18T17:00:00Z");
        let mut snapshots = Vec::new();
        let mut capture = |hour, pct, plan| {
            let now = at("2026-07-14T10:00:00Z") + Duration::hours(hour);
            apply_snapshot(&mut snapshots, cycle_end, pct, None, plan, now);
            let mut rows: Vec<_> = snapshots.iter().map(|s| (s.utilization, s.plan)).collect();
            rows.sort_by(|a, b| a.0.total_cmp(&b.0));
            rows
        };
        let (max, pro) = (Some(Plan::Max5x), Some(Plan::Pro));
        capture(0, 10.0, max);
        capture(1, 50.0, pro);
        assert_eq!(capture(2, 60.0, pro), [(10.0, max), (60.0, pro)]);
        assert_eq!(capture(3, 65.0, None), [(10.0, max), (65.0, pro)]);
        assert_eq!(capture(4, 20.0, max), [(20.0, max), (65.0, pro)]);
    }

    #[test]
    fn history_is_not_capped() {
        let mut snapshots = Vec::new();
        for week in 0..30 {
            let cycle_end = at("2026-01-01T10:00:00Z") + Duration::weeks(week);
            let captured = cycle_end - Duration::days(1);
            apply_snapshot(&mut snapshots, cycle_end, 1.0, None, None, captured);
        }
        assert_eq!(snapshots.len(), 30);
        assert_eq!(merge_snapshots(snapshots, Vec::new()).len(), 30);
    }

    #[test]
    fn sub_counts_only_the_active_account() {
        use crate::accounts::test_support::{record, same_org_registry, ts};
        let records = [
            record(Some("acct-a@org-1"), ts(5)),
            record(Some("acct-b@org-1"), ts(5)),
            record(None, ts(1)),
            record(None, ts(3)),
        ];
        let kept = |registry: &crate::accounts::Registry| -> Vec<usize> {
            let kept = active_account_records(records.iter(), registry);
            (0..records.len())
                .filter(|&i| kept.iter().any(|r| std::ptr::eq(*r, &records[i])))
                .collect()
        };

        let mut registry = same_org_registry();
        assert_eq!(kept(&registry), [0, 3]);
        registry.accounts.retain(|a| a.name == "alice");
        assert_eq!(kept(&registry), [0, 1, 2, 3]);

        let mut registry = same_org_registry();
        registry.switch_log.clear();
        assert_eq!(kept(&registry), [0, 1, 2, 3]);
        assert_eq!(kept(&Default::default()), [0, 1, 2, 3]);
    }

    #[test]
    fn an_estimate_below_the_confirmed_value_fetches() {
        let captured = at("2026-07-14T10:00:00Z");
        let row = |utilization, cost| CycleSnapshot {
            cost_at_calibration: cost,
            ..snap(
                "2026-07-18T17:00:00Z",
                "2026-07-14T10:00:00Z",
                utilization,
                None,
            )
        };
        let fetches = |utilization, cost, cost_now, minutes| {
            let now = captured + Duration::minutes(minutes);
            needs_fetch(Some(&row(utilization, cost)), cost_now, now)
        };
        assert!(fetches(20.0, Some(200.0), 180.0, 1));
        assert!(!fetches(20.0, Some(200.0), 190.0, 1));
        assert!(!fetches(20.0, Some(200.0), 200.0, 60));
        assert!(fetches(20.0, Some(200.0), 300.0, 1));

        for (utilization, cost) in [
            (20.0, Some(0.0)),
            (20.0, Some(-1.0)),
            (20.0, None),
            (0.0, Some(0.0)),
            (1.0, Some(10.0)),
        ] {
            let cost_now = cost.unwrap_or(0.0);
            assert!(!fetches(utilization, cost, cost_now, 1));
            assert!(fetches(utilization, cost, cost_now, RECHECK_MINUTES));
        }
        assert!(needs_fetch(None, 0.0, captured));
        assert!(fetches(1.0, Some(10.0), 10.0, -60));

        assert!(may_fetch(false, false));
        assert!(!may_fetch(false, true) && !may_fetch(true, false));
    }

    #[test]
    fn an_estimate_is_never_below_the_confirmed_value() {
        let end = "2026-07-18T17:00:00Z";
        let store = SnapshotStore {
            id: "a".into(),
            snapshots: vec![CycleSnapshot {
                cost_at_calibration: Some(200.0),
                ..snap(end, "2026-07-14T10:00:00Z", 20.0, None)
            }],
        };
        for (cost, shown) in [(100.0, 20.0), (300.0, 30.0)] {
            let (pct, _) =
                resolve_current_usage(None, &store, at(end), &[], &unit_pricing(), Some(cost));
            assert_eq!(pct, Some(shown));
        }
    }

    #[test]
    fn the_latest_capture_decides_the_current_cycle() {
        let now = Utc::now();
        let row = |ends_in, captured_ago| {
            snap(
                &(now + Duration::hours(ends_in)).to_rfc3339(),
                &(now - Duration::hours(captured_ago)).to_rfc3339(),
                10.0,
                None,
            )
        };
        let store = SnapshotStore {
            id: "a".into(),
            snapshots: vec![row(48, 1), row(96, 5)],
        };
        let (_, end) = current_cycle_from_snapshots(&store).unwrap();
        assert_eq!(end, round_to_minute(now + Duration::hours(48)));
    }

    #[test]
    fn a_newer_store_version_is_not_read() {
        let newer = r#"{"version":3,"accounts":{},"snapshots":[]}"#;
        assert!(parse_store(newer, "a").is_err());
    }

    #[test]
    fn jitter_does_not_move_the_shown_reset() {
        for resets_at in ["2026-07-18T16:59:59.8Z", "2026-07-18T17:00:00.2Z"] {
            let window = UsageWindow {
                utilization: 1.0,
                resets_at: Some(resets_at.into()),
            };
            assert_eq!(window.cycle_end(), Some(at("2026-07-18T17:00:00Z")));
        }
    }

    #[test]
    fn an_unreadable_history_is_not_overwritten() {
        let dir = scratch_home("unreadable");
        let home = paths::TestHome::set(&dir);
        let path = snapshot_path().unwrap();
        let cycle_end = at("2026-07-18T17:00:00Z");

        fs::write(&path, b"{\"version\": 2, \"accounts\"").unwrap();
        let mut store = load_snapshots("acct-1");
        save_snapshot(cycle_end, 10.0, None, None, &mut store);
        assert_eq!(fs::read(&path).unwrap(), b"{\"version\": 2, \"accounts\"");

        let old = snap("2026-07-11T17:00:00Z", "2026-07-10T10:00:00Z", 5.0, None);
        write_store(&[("acct-1", vec![old])]);
        save_snapshot(cycle_end, 10.0, None, None, &mut store);
        assert_eq!(read_store().accounts["acct-1"].snapshots.len(), 2);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_expired_token_shows_saved_usage() {
        let dir = scratch_home("expired");
        let home = paths::TestHome::set(&dir);
        let now = Utc::now();
        write_store(&[(
            "acct-b@org-1",
            vec![snap(
                &(now + Duration::days(3)).to_rfc3339(),
                &now.to_rfc3339(),
                10.0,
                None,
            )],
        )]);
        let registry = crate::accounts::test_support::same_org_registry();
        let stash = crate::accounts::stashed_creds_path("claude", "bob").unwrap();
        fs::create_dir_all(stash.parent().unwrap()).unwrap();
        let login = r#"{"claudeAiOauth":{"accessToken":"fake","expiresAt":1}}"#;
        fs::write(&stash, login).unwrap();
        let registry_file = paths::registry_file("claude").unwrap();
        fs::write(registry_file, serde_json::to_string(&registry).unwrap()).unwrap();

        let usd = ExchangeRate::usd();
        let result = run(&usd, &[], &unit_pricing(), true, false, false, Some("bob"));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
        result.unwrap();
    }
}
