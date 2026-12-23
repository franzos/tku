## [0.2.1] - 2026-12-23

Upgrade recommended: v0.2.0 trusts a root certificate whose intermediate keys are public, so someone on your network could read the Claude login token. End running `account exec` sessions first; old and new versions don't see each other's lock. Rotate OpenAI and private keys that an earlier `scrub --apply` redacted, parts of them may still be on disk.

### Added
- `account exec` warns when Anthropic credentials are set in the environment
- `account list` and `account current` honour `--offline`
- `failed_files` in the `scrub` JSON output

### Changed
- Totals drop where a message was counted under two accounts
- "Today" is the local day in `bar`, `watch` and `plot`
- `bar` uses about 30% less CPU time
- `watch` refreshes every 10 seconds by default
- `sub` counts only the active account and keeps its full history
- Cached tokens cost the input rate where no cache price exists
- Codex cached tokens are charged once; `touch` old session files to correct them
- `account exec` exits with 126, 127 or 128+n, like `env`
- `scrub --apply` exits with 1 when a file could not be redacted
- `scrub` reports secrets in `~/.claude.json` but never rewrites it
- `scrub --export` never overwrites a file
- Provenance is a `.sigstore.json` bundle from `actions/attest`
- Building needs Rust 1.89

### Fixed
- Root certificate with public intermediate keys (CVE-2026-111943)
- Unreadable or truncated transcripts erased archived records
- `--prune` deleted records whose source still exists elsewhere
- A broken config rolled up and compacted history
- `account use` could overwrite an unsaved login
- `account exec` lost a rotated token when the terminal closed
- `scrub` left parts of long or truncated private keys
- `scrub` missed current OpenAI keys and quoted JSON keys
- `plot` left out the current hour or day
- Empty JSON output was not valid JSON
- A failed price fetch stopped the report despite a cached copy
- OpenCode reasoning and Gemini thinking tokens were not counted

## [0.2.0] - 2026-11-04

Reported output tokens and cost go up after this upgrade: earlier versions undercounted subagent replies.

### Added
- `rollup_after_days` config, default 180

### Changed
- Startup stays fast as history grows
- Old sessions are kept as daily totals per project and model
- Smaller store format; first run upgrades it, keeping `.legacy` backup
- No store rewrite while only live sessions changed
- `bar` and `watch` skip a held upgrade lock instead of waiting
- sqlite version 4 databases are upgraded in place

### Fixed
- Subagent output tokens undercounted, often by over 40%
- Rolled-up messages replayed under a second account counted again

## [0.1.29] - 2026-11-01

### Added
- `tku cache ingest` for a Claude Code `SessionEnd` hook

### Changed
- Usage archive and snapshots moved from the cache dir to the data dir
- Over the size ceiling, the store compacts and never drops records
- Concurrent runs merge the store instead of overwriting each other

### Fixed
- Records of providers with no transcripts left were missing from reports
- Scrub missed secrets written with JSON escapes

## [0.1.28] - 2026-10-19

### Changed
- Data migrations show progress, lock waits and a result line
- Session scan progress only draws on a terminal

### Fixed
- Account id migration could stall silently for up to 30 s

## [0.1.27] - 2026-10-19

### Changed
- Accounts are keyed by account and organization UUID, not organization alone
- Existing registries migrate once at startup; usage, snapshots and exec transcripts follow
- `account use` no longer takes `--force`

### Fixed
- `account add` refused a second login in the same organization
- `account exec` identified the live login by organization only

## [0.1.26] - 2026-10-18

### Changed
- First-run account registration resolves the identity in `tku sub`, never in `tku bar`
- Status-bar and report commands no longer verify a rotated token via the profile API
- HTTP requests time out instead of hanging on a stalled network

### Fixed
- `sub` failed to parse usage when extra usage is disabled
- Overage with no limit showed `$0.00` instead of unknown
- Snapshot history taken before registration carries over to the registered account

## [0.1.25] - 2026-10-03

### Added
- macOS: `account` and `sub` use the Claude Code login in the Keychain
- macOS: `account exec` runs on a per-session Keychain item, removed on exit

### Changed
- `account use` keeps `mcpOAuth` and other sibling keys when swapping
- A locked Keychain is an error, not "no login"

### Fixed
- `account add` blamed a missing file when the login lived elsewhere

## [0.1.24] - 2026-09-21

### Added
- `cache import-sqlite`: move records from a sqlite cache into the bitcode cache
- `cache_max_bytes` config option, with a warning past 85%

### Changed
- Cached records outlive their source file; only `--prune` deletes them
- Over the size ceiling, old sessions are collapsed to daily totals rather than dropped

### Fixed
- An unreadable cache was silently replaced; it is now kept aside
- A sqlite cache with an older schema was discarded without a copy

## [0.1.23] - 2026-09-13

### Added
- Fast-mode pricing for Opus 5 and Opus 4.8
- Team, Team Premium and Enterprise plans

### Changed
- `account exec --ephemeral` keeps session transcripts; only credentials and config are discarded

### Fixed
- Cache writes were priced at the 5-minute rate whatever their TTL, undercounting cost by ~6%
- `account exec` usage was missing from every report, and deleted at logout
- Team seats were reported as Claude Max, at the wrong price
- `account list` and `sub` disagreed about the same account's plan
- Overage credits billed in a non-USD currency were converted twice

## [0.1.22] - 2026-08-03

### Added
- `scrub`: find and redact secrets in local session files
- `scrub --preview`: show every edit before applying it
- `scrub --export`: plaintext secret inventory and undo map
- Custom detectors via `scrub.toml`

### Fixed
- README stated MIT; the project is GPL-3.0-only

## [0.1.21] - 2026-07-13

### Fixed
- Subscription view: restore per-model weekly limit rows (Fable, Opus, Sonnet)

## [0.1.20] - 2026-07-08

### Fixed
- OpenRouter pricing source used an unreachable host

## [0.1.19] - 2026-07-08

### Added
- `--version` flag

## [0.1.18] - 2026-07-07

### Added
- `account exec`: run a command as a stashed account in an isolated config dir

## [0.1.17] - 2026-07-01

### Added
- SLSA build provenance attached to release artifacts

## [0.1.16] - 2026-07-01

### Added
- Security policy and OpenSSF Scorecard badge

### Changed
- Updated ratatui, notify, and crossterm to current releases

### Fixed
- Resolved known advisories in bundled dependencies

## [0.1.15] - 2026-06-02

### Added
- `tku model-burn` — per-model burn rate: tokens/min, $/active-hour, sustained $/calendar-day
- `--idle-gap` tunes how long a pause still counts as active (default 5 min)

## [0.1.14] - 2026-06-01

### Changed
- Account swap no longer warns about stale sessions hitting a 401 — switching is seamless

## [0.1.13] - 2026-05-12

### Fixed
- Live creds mirrored back into the active account's vault on every run — no more stale tokens after refresh or `claude /login`
- `tku account list` / `current` show live `subscriptionType` and `rateLimitTier` instead of values frozen at `account add`
- Previous vault contents kept at `<name>.previous.credentials.json` for one-step rollback
- `~/.claude.json` written `0o600` instead of `0o644`

## [0.1.12] - 2026-04-29

### Added
- `tku sub --all` — one-row overview across every registered Claude account, with a totals row
- `tku account use --force` / `remove --force` — safeguards against overwriting an unsaved live login or removing the active account by accident

### Changed
- Plain-language help for `tku account`, with a walkthrough for the two-account workflow

### Fixed
- Per-account attribution stays correct after cache rebuilds and credential swaps made outside tku
- `tku sub --account <name>` now actually scopes to that account (was silently ignored)
- `--all` and `--account` together are rejected instead of silently picking one
- Dedup no longer collapses identical message IDs seen under different accounts
- Atomic registry writes — concurrent `tku` runs can't truncate each other's switch log

## [0.1.11] - 2026-04-24

### Changed
- Smaller, faster release binary (`lto = "thin"`, `strip = true`, single codegen unit)
- Provider is now a typed enum; unknown `--tool` names drop to zero matches instead of matching everything
- Progress output throttled — no more TTY flush storms on warm runs
- Centralised path resolution with `TKU_HOME` override for isolated runs

### Fixed
- Atomic cache and credential writes (tmp + fsync + rename)
- Bounded JSONL reads (500 MB file / 16 MB line cap)
- Bitcode cache size guard falls back to re-parsing on corruption
- Credential stash dir created `0o700` on Unix
- Sqlite open failure falls back to bitcode cache instead of panicking
- Shared HTTPS-only `ureq` agent with bounded redirects
- Home-dir prefix redacted in user-visible paths

## [0.1.10] - 2026-04-21

### Added
- `tku account` — stash multiple Claude credentials and swap between them (add/use/list/current/rename/remove)
- `--account <name>` filter on all reports to scope records to a specific account
- Per-account subscription snapshot history (separate cycle data per `organizationUuid`)

## [0.1.9] - 2026-04-21

### Added
- `tku sub --plan` — recommends whether to upgrade, downgrade, or stay on your Claude plan based on recent weekly cycles

## [0.1.8] - 2026-03-08

### Added
- Pace projection bar for subscription usage (estimated % at reset)

## [0.1.7] - 2026-03-06

### Added
- `tku subscription` (`tku sub`) — subscription usage overview with weekly breakdown

## [0.1.6] - 2026-03-01

### Fixed
- Safer error handling, bounded HTTP reads, and dedup collision resistance
- Watch mode loads exchange rate once instead of every refresh

## [0.1.5] - 2026-02-23

### Changed
- Cache now retains usage records after source files are deleted (e.g. agent cleanup)
- New `--prune` flag to manually remove stale cache entries when needed

## [0.1.4] - 2026-02-22

### Added
- `tku plot` — inline bar chart of token usage over time (1d/1w/1m periods)
- `tku watch` — live-updating cost monitor with file watcher (inotify/FSEvents/kqueue)
- Gemini CLI provider (`~/.gemini/tmp/*/chats/`)
- Droid (Factory) provider (`~/.factory/sessions/`)
- OpenClaw provider (`~/.openclaw/agents/`, + legacy paths)
- Kimi CLI provider (`~/.kimi/sessions/`)
- OpenCode SQLite support (`opencode.db`, behind `--features sqlite`)

## [0.1.3] - 2026-02-21

### Added
- CI Workflow: Output .deb (Debian,Ubuntu) & .rpm (Fedora,Centos,...) packages

## [0.1.2] - 2026-02-20

### Added
- Config file support (`~/.config/tku/config.toml`)
- OpenRouter and LLM Prices as alternative pricing sources (`--pricing-source`)
- Currency conversion via Frankfurter API (`--currency EUR`, etc.)
- Currency field in JSON and bar output

## [0.1.1] - 2025-07-08

- Initial release
