use chrono::NaiveDate;
use clap::{Parser, Subcommand, ValueEnum};

use crate::pricing::PricingSource;

#[derive(Parser, Debug)]
#[command(
    name = "tku",
    version,
    about = "Token usage and cost tracker for LLM coding tools"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    /// Start date filter (YYYY-MM-DD)
    #[arg(long, global = true)]
    pub from: Option<NaiveDate>,

    /// End date filter (YYYY-MM-DD)
    #[arg(long, global = true)]
    pub to: Option<NaiveDate>,

    /// Output format: table (default), json
    #[arg(long, global = true, default_value = "table")]
    pub format: OutputFormat,

    /// Use cached pricing only, don't fetch. `account list` and `account current`
    /// skip the profile API lookup
    #[arg(long, global = true)]
    pub offline: bool,

    /// Show per-model breakdown within each period
    #[arg(long, global = true)]
    pub breakdown: bool,

    /// Filter by project name (substring match)
    #[arg(long, global = true)]
    pub project: Option<String>,

    /// Filter by tool (e.g. claude, codex, pi, amp)
    #[arg(long, global = true)]
    pub tool: Option<String>,

    /// Filter records to a specific account (requires prior `tku account add`).
    /// For now only Claude accounts are supported.
    #[arg(long, global = true)]
    pub account: Option<String>,

    /// Columns to display (comma-separated).
    /// Use +col to add, -col to remove from defaults, or plain names to replace.
    /// Available: period,input,output,cache_write,cache_read,cost,models,tools,projects
    #[arg(long, global = true, value_delimiter = ',', allow_hyphen_values = true)]
    pub columns: Option<Vec<String>>,

    /// Pricing source: litellm, openrouter, llmprices
    #[arg(long, global = true)]
    pub pricing_source: Option<PricingSource>,

    /// Currency code (ISO 4217) for cost display, e.g. EUR, GBP
    #[arg(long, global = true)]
    pub currency: Option<String>,

    /// Suppress progress output (for scripting)
    #[arg(long, global = true)]
    pub cli: bool,

    /// Permanently delete cached records whose source file is gone.
    /// Those records are usually the only remaining copy — leave this off
    /// unless you specifically want the history deleted.
    #[arg(long, global = true)]
    pub prune: bool,
}

pub const DEFAULT_COLUMNS: &[&str] = &[
    "period",
    "input",
    "output",
    "cache_write",
    "cache_read",
    "cost",
    "models",
    "tools",
];

/// Resolve `--columns` into a final list.
/// - No flag → defaults
/// - All prefixed with +/- → modify defaults (e.g. `+projects,-cache_write`)
/// - Plain names → explicit replacement (e.g. `period,cost,models`)
pub fn resolve_columns(raw: Option<Vec<String>>) -> Vec<String> {
    let Some(raw) = raw else {
        return DEFAULT_COLUMNS.iter().map(|s| s.to_string()).collect();
    };

    let is_modifier = raw.iter().all(|c| c.starts_with('+') || c.starts_with('-'));

    if !is_modifier {
        return raw;
    }

    let mut cols: Vec<String> = DEFAULT_COLUMNS.iter().map(|s| s.to_string()).collect();
    for entry in &raw {
        if let Some(name) = entry.strip_prefix('+') {
            if !cols.iter().any(|c| c == name) {
                cols.push(name.to_string());
            }
        } else if let Some(name) = entry.strip_prefix('-') {
            cols.retain(|c| c != name);
        }
    }
    cols
}

#[derive(Subcommand, Debug, Clone)]
pub enum Command {
    /// Aggregate by day (default)
    Daily,
    /// Aggregate by month
    Monthly,
    /// Aggregate by session
    Session,
    /// Aggregate by model
    Model,
    /// Per-model burn rate: tokens/cost consumed per active minute/hour and sustained per calendar day
    ModelBurn {
        /// Cap idle gaps between consecutive messages at this many minutes when computing active time.
        /// Use a large value (e.g. 9999) to recover raw session-span behaviour.
        #[arg(long, default_value = "5")]
        idle_gap: u64,
    },
    /// Live-updating cost monitor
    Watch {
        /// Show full table instead of compact summary line
        #[arg(long)]
        full: bool,
        /// Minimum seconds between refreshes (debounce)
        #[arg(long, default_value = "10")]
        interval: u64,
    },
    /// Show a bar chart of token usage over time
    Plot {
        /// Period: 1d, 1w, 1m (default: 1m)
        #[arg(default_value = "1m")]
        period: GraphPeriod,
        /// Use relative time window (last N hours/days from now)
        #[arg(long)]
        relative: bool,
    },
    /// Show Claude Max/Pro subscription usage overview
    #[command(visible_alias = "sub")]
    Subscription {
        /// Force live API fetch instead of using estimated usage
        #[arg(long)]
        live: bool,
        /// Recommend whether to upgrade or downgrade your plan
        #[arg(long, conflicts_with = "all")]
        plan: bool,
        /// Show a compact one-row-per-account overview across all registered accounts
        #[arg(long)]
        all: bool,
    },
    /// Switch between multiple Claude logins and track usage per account
    #[command(
        long_about = "Switch between multiple Claude logins and track usage per account.

tku doesn't do the OAuth login itself — Claude Code does. `tku account` just
keeps a labeled copy of each login and swaps the live Claude Code login in and
out on demand.

On Linux the live login is ~/.claude/.credentials.json. On macOS it is the
Keychain item `Claude Code-credentials`, which tku reads and writes through
the system `security` tool; the first run may show a Keychain access prompt.

Typical workflow for two accounts:

    # already logged into account A via Claude Code
    tku account add work

    # log into account B (Claude Code drives this, not tku)
    claude /logout
    claude /login

    tku account add personal

    # from now on:
    tku account use work
    tku account use personal"
    )]
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Output JSON for status bars (waybar, i3bar, polybar)
    Bar {
        /// Timeframe to summarize
        #[arg(long, default_value = "today")]
        period: BarPeriod,
        /// Format string for the text field. Placeholders: {cost}, {input}, {output}, {models}, {projects}
        #[arg(long, default_value = "{cost}")]
        template: String,
        /// Cost threshold that sets class to "warning"
        #[arg(long)]
        warn: Option<f64>,
        /// Cost threshold that sets class to "critical"
        #[arg(long)]
        critical: Option<f64>,
    },
    /// Find and redact secrets in local agent session files
    #[command(
        long_about = "Find and redact secrets across local agent session stores.

Reports by default and changes nothing. `--apply` rewrites in place: it splices
the secret out of the raw bytes, re-parses the result and compares it to the
original as a tree, and refuses to write unless every difference is explained by
a redaction. Files modified in the last few minutes are skipped so a live
session is never rewritten under itself. `~/.claude.json` is reported but never
rewritten, because Claude Code may be using it.

Redaction is not rotation. A key found here already went to a model API and
still exists in filesystem snapshots, in backups, and in the disk blocks the
rewrite merely unlinked. Rotate it; scrubbing only removes local copies.

There is no backup, by design: a copy of exactly the files known to hold secrets
is a concentrated plaintext store in a new location. On a copy-on-write
filesystem, `cp -a --reflink=auto ~/.claude ~/.claude.pre-scrub` gives you an
undo for free if you want one."
    )]
    Scrub {
        /// Only these categories or detector ids (secrets, pii, ip, or e.g. jwt)
        #[arg(long, value_delimiter = ',')]
        only: Option<Vec<String>>,
        /// Exclude these categories or detector ids
        #[arg(long, value_delimiter = ',')]
        skip: Vec<String>,
        /// Redact in place instead of only reporting. Exits with 1 when a file that
        /// holds a secret could not be redacted
        #[arg(long)]
        apply: bool,
        /// Treat files untouched for this many minutes as safe to rewrite (minimum 1)
        #[arg(long, default_value = "5")]
        stale_after: u64,
        /// Contextual matches in more than this many files are reported but not swept
        #[arg(long, default_value = "5")]
        max_spread: usize,
        /// Sweep contextual matches even when they exceed --max-spread
        #[arg(long)]
        include_wide: bool,
        /// Show up to N occurrences per finding, with the exact before/after edit
        #[arg(long, value_name = "N", num_args = 0..=1, default_missing_value = "3")]
        preview: Option<usize>,
        /// Write every detected secret, in plaintext, to FILE as JSON (mode 0600), before
        /// anything is redacted. FILE must not exist
        #[arg(long, value_name = "FILE")]
        export: Option<std::path::PathBuf>,
        /// Ignore a finding from now on, by the fingerprint shown in the report. Covers
        /// every full fingerprint that starts with it; at least 8 characters
        #[arg(long, conflicts_with = "apply", value_name = "FINGERPRINT")]
        allow: Option<String>,
        /// List every detector with its category and default state
        #[arg(long)]
        list_detectors: bool,
    },
    /// Inspect and maintain the parsed-session cache
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum CacheAction {
    /// Merge records from a sqlite cache into the bitcode cache
    #[command(
        long_about = "Merge records from a sqlite cache into the bitcode cache.

The two backends are chosen at compile time and never share a file, so a build
that switches from one to the other stops seeing the older store's records.
Nothing was deleted — the data is simply in a file the running binary doesn't
open. This copies it across.

Reading sqlite needs a build with the feature compiled in:

    cargo build --release --features sqlite
    ./target/release/tku cache import-sqlite

The import always writes to the bitcode cache, whichever backend this build
defaults to, so the normal build picks the records up afterwards. Paths already
present in the bitcode cache are left alone: a live file's current parse always
wins over whatever the older store recorded for it."
    )]
    ImportSqlite {
        /// Sqlite database to read (default: records.db in the data dir).
        /// Not `--from`: that is the global date filter.
        #[arg(long, value_name = "FILE")]
        db: Option<std::path::PathBuf>,
        /// Report what would be imported without writing
        #[arg(long)]
        dry_run: bool,
    },
    /// Scan every provider into the cache and exit silently (for a `SessionEnd` hook)
    Ingest,
}

#[derive(Subcommand, Debug, Clone)]
pub enum AccountAction {
    /// Save your current Claude login as <name> so you can switch back to it later
    #[command(
        long_about = "Save your current Claude login as <name> so you can switch back to it later.

tku reads the live Claude Code login and stashes a copy. It cannot drive
Claude Code's OAuth flow itself.

On macOS the live login is the Keychain item `Claude Code-credentials`, which
tku reads through the system `security` tool; the first run may show a
Keychain access prompt.

To register a *different* account, log out of Claude Code first and log back
in with the other one:

    claude /logout
    claude /login
    tku account add <other-name>"
    )]
    Add { name: String },
    /// Switch to a saved login (replaces the live Claude Code login)
    #[command(long_about = "Switch the active Claude login to <name>.

Replaces the live Claude Code login with the saved copy. A live login that is
not saved under any account is copied to a `.previous.credentials.json` file
first, and the command that restores it is printed. On macOS the live login is the
Keychain item `Claude Code-credentials`, which tku writes through the system
`security` tool; the first run may show a Keychain access prompt.

Running and new Claude Code sessions pick up the new login on their next token
refresh — no re-launch or re-login unless the refresh token itself has expired.")]
    Use { name: String },
    /// List saved accounts and show which one is active
    List,
    /// Show which saved account is currently active
    Current,
    /// Rename a saved account
    Rename { old: String, new: String },
    /// Forget a saved account (deletes the stashed login; usage history is preserved)
    Remove {
        name: String,
        /// Allow removing the currently-active account
        #[arg(long, short)]
        force: bool,
    },
    /// Run a command as <name> in an isolated Claude config, without touching ~/.claude
    #[command(
        long_about = "Run a command with a private CLAUDE_CONFIG_DIR authenticated as <name>,\n\
leaving the globally-active ~/.claude untouched.\n\
\n\
Like `sudo`/`env`, exec runs whatever command you give after `--`; it does not\n\
launch claude implicitly. tku seeds the isolated dir from the stashed\n\
credentials (and, by default, symlinks your shared\n\
skills/plugins/agents/commands/CLAUDE.md into it), sets CLAUDE_CONFIG_DIR, runs\n\
your command, and syncs any refreshed credentials back to the stash while it\n\
runs and on exit.\n\
\n\
On macOS the isolated session's credentials live in a per-session Keychain\n\
item, which tku removes when the command exits, unless its login is saved\n\
nowhere else.\n\
\n\
Refuses to run if <name> is already live (as the active ~/.claude login or\n\
another running `exec`) because Claude's refresh tokens are single-use: two live\n\
sessions sharing one login brick each other.\n\
\n\
Examples:\n\
\n\
    tku account exec business -- claude\n\
    tku account exec business -- claude -p \"hi\"\n\
    tku account exec business -- bash -i   # shell with CLAUDE_CONFIG_DIR set\n\
\n\
Session transcripts are kept out of the throwaway dir: `projects/` is a symlink\n\
to ~/.local/share/tku/transcripts/claude/<account_id>/projects, so exec'd usage\n\
survives logout and shows up in every tku report. --ephemeral discards the\n\
credentials and config, not the transcripts. It keeps the dir and prints its path\n\
when the login in it is saved nowhere else.\n\
\n\
SIGTERM and SIGHUP are passed on to the command; tku syncs the credentials after\n\
it ends. SIGKILLing the exec skips that, so a token rotated right before the kill\n\
lives only in the isolated session until the next `exec` or `use` of <name>.\n\
\n\
Exit codes: that of the command, 128+n if signal n ended it, 127 if it was not\n\
found, 126 if it could not be run, 1 for an error in tku itself."
    )]
    Exec {
        name: String,
        /// Use a unique throwaway config dir, deleted on exit unless it holds an unsaved login
        /// (transcripts persist)
        #[arg(long)]
        ephemeral: bool,
        /// Bare instance: skip the shared skills/plugins/agents/commands/CLAUDE.md
        #[arg(long)]
        clean: bool,
        /// Copy the shared dirs/files instead of symlinking them
        #[arg(long)]
        copy: bool,
        /// Command to run (after `--`): program then its arguments
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[derive(ValueEnum, Debug, Clone, PartialEq)]
pub enum BarPeriod {
    Today,
    Week,
    Month,
}

#[derive(ValueEnum, Debug, Clone, PartialEq)]
#[value(rename_all = "verbatim")]
pub enum GraphPeriod {
    /// Last 24 hours (30-min buckets)
    #[value(name = "1d")]
    Day,
    /// Last 7 days (6-hour buckets)
    #[value(name = "1w")]
    Week,
    /// Last 30 days (1-day buckets)
    #[value(name = "1m")]
    Month,
}

#[derive(ValueEnum, Debug, Clone, PartialEq)]
pub enum OutputFormat {
    Table,
    Json,
}

impl Cli {
    pub fn effective_command(&self) -> Command {
        self.command.clone().unwrap_or(Command::Daily)
    }
}
