# TKU - Usage, Cost & Accounts for AI Coding Agents

A local-first CLI for Claude Code, Codex and other AI coding agents: token usage, real dollar cost (live pricing), subscription and plan insights, multi-account switching, and a live spend monitor.

<p align="center">
  <img src="assets/logo.svg" alt="tku" width="480">
</p>
<p align="center">
  Scans local session files, fetches live pricing, and shows aggregated reports.
</p>
<p align="center">
  <a href="https://scorecard.dev/viewer/?uri=github.com/franzos/tku"><img src="https://api.scorecard.dev/projects/github.com/franzos/tku/badge" alt="OpenSSF Scorecard"></a>
</p>

## Install

| Method | Command |
|--------|---------|
| Homebrew | `brew tap franzos/tap && brew install tku` |
| Debian/Ubuntu | Download [`.deb`](https://github.com/franzos/tku/releases) - `sudo dpkg -i tku_*_amd64.deb` |
| Fedora/RHEL | Download [`.rpm`](https://github.com/franzos/tku/releases) - `sudo rpm -i tku-*.x86_64.rpm` |
| Guix | `guix install -L <panther> tku` ([Panther channel](https://github.com/franzos/panther)) |
| Cargo | `cargo build --release` |

Pre-built binaries for Linux (x86_64), macOS (Apple Silicon, Intel) on [GitHub Releases](https://github.com/franzos/tku/releases).

## Quick start

```bash
tku                      # daily usage (default)
tku monthly              # also: session, model, model-burn
tku sub                  # Claude Max/Pro subscription overview
tku plot                 # bar chart of token usage
tku watch                # live-updating cost monitor
tku scrub                # find secrets in local session files

# Filters apply to any report
tku monthly --from 2026-02-01 --to 2026-02-19
tku --project my-project --tool claude --breakdown

# Multiple Claude logins
tku account list
tku account use work
tku monthly --account work
```

## Commands

| Command | Description |
|---------|-------------|
| `daily` | Aggregate by day (default) |
| `monthly` | Aggregate by month |
| `session` | Aggregate by session, grouped by project |
| `model` | Aggregate by model |
| `model-burn` | Per-model burn rate (active-time and calendar rates) |
| `watch` | Live-updating cost monitor (default: compact single line, today only) |
| `plot` | Inline bar chart of token usage over time |
| `subscription` (`sub`) | Claude Max/Pro subscription usage overview |
| `account` | Manage stashed Claude accounts (add/use/list/current/rename/remove/exec) |
| `bar` | JSON output for status bars (waybar, i3bar, polybar) |
| `scrub` | Find and redact secrets in local session files |
| `cache` | Maintain the parsed-session cache (ingest/import-sqlite) |

## Options

| Flag | Description |
|------|-------------|
| `--from <YYYY-MM-DD>` | Start date filter (UTC days) |
| `--to <YYYY-MM-DD>` | End date filter (UTC days) |
| `--project <name>` | Filter by project name (substring match) |
| `--tool <name>` | Filter by tool (claude, codex, pi, amp, opencode, gemini, droid, openclaw, kimi) |
| `--account <name>` | Filter records to a stashed Claude account (see [Accounts](#accounts)) |
| `--format table\|json` | Output format (default: table) |
| `--columns <cols>` | Columns to display (see below) |
| `--breakdown` | Per-model breakdown within each period |
| `--pricing-source <source>` | Pricing source: `litellm` (default), `openrouter`, `llmprices` |
| `--currency <CODE>` | Currency for cost display (ISO 4217, e.g. `EUR`, `GBP`) |
| `--offline` | Use cached pricing only; skips the profile API lookup on first-run account registration and in `account list` / `account current` |
| `--cli` | Suppress progress output (for scripting) |

### Columns

Available columns: `period`, `input`, `output`, `cache_write`, `cache_read`, `cost`, `models`, `tools`, `projects`

Default: `period,input,output,cache_write,cache_read,cost,models,tools`

Use `+`/`-` prefixes to modify defaults:

```bash
# Add projects column
tku --columns +projects

# Remove cache columns
tku --columns -cache_write,-cache_read

# Explicit list (replaces defaults)
tku --columns period,cost,models
```

## Watch mode

`tku watch` monitors provider session files and displays a running cost counter. Refreshes on file changes (via inotify/FSEvents/kqueue), debounced to avoid rapid redraws.

```bash
# Compact single-line output (default)
tku watch

# Full table, redrawn on each update
tku watch --full

# Custom refresh interval (seconds)
tku watch --interval 5

# Combine with filters
tku watch --tool claude --currency EUR
tku watch --full --breakdown --from 2026-02-01
```

| Flag | Description |
|------|-------------|
| `--full` | Show full table instead of compact summary line |
| `--interval <seconds>` | Minimum time between refreshes (default: 10) |

## Model burn

`tku model-burn` answers a different question than `tku model`: not "what did each model cost," but "how hard does each model work, and what does it cost to keep it running." It shows two kinds of rate side by side.

The active-time rates (`tok/min`, `$/act-hr`) measure consumption *while you're actually working*. Active time is the sum of gaps between consecutive messages, with long idle pauses clamped - by default any gap over 5 minutes counts as 5 minutes, so going for coffee doesn't dilute the rate. Tune that with `--idle-gap` (in minutes); pass something large like `--idle-gap 9999` to recover raw session-span behaviour.

The calendar rate (`$/cal-day`) is sustained spend: total cost divided by the number of distinct local days the model ran. Good for "am I on track for my monthly budget."

```bash
# Default 5-minute idle cap
tku model-burn

# Treat pauses up to 30 minutes as active
tku model-burn --idle-gap 30

# Combine with the usual filters
tku model-burn --tool claude --from 2026-05-01
```

A couple of honest caveats. Per-model active time groups by `(session, model)`, while the `ALL` row groups by session only - so when you mix models in one session, the per-model active times intentionally won't add up to the `ALL` total. And if any record of a model lacks pricing, its cost column shows `N/A` rather than an undercount; a `–` in a rate column just means there wasn't enough data to compute it.

## Plot

`tku plot` renders an inline bar chart of total token usage over time, then exits. No interactive TUI - it prints the chart and returns to your prompt.

```
┌Token usage — last 30 days (daily buckets)──────────────────────────────────────┐
│                                                                ███             │
│                                                                ███             │
│▅▅▅                                                             ███             │
│███                             ▁▁▁                             ███             │
│███                         ▆▆▆ ███                             ███             │
│███                         ███ ███                             ███     ▅▅▅  ···│
│███                     ███ ███ ███ ▁▁▁                     ▇▇▇ ███     ███  ···│
│███                 ▆▆▆ ███ ███ ███ ███ ▅▅▅             ▇▇▇ ███ ███     ███  ···│
│███                 ███ ███ ███ ███ ███ ███             ███ ███ ███ ▆▆▆ ███  ···│
│███     ▅▅▅         ███ ███ ███ ███ ███ ███ ███         ███ ███ ███ ███ ███  ···│
│███     ███         ███ ███ ███ ███ ███ ███ ███ ▂▂▂     ███ ███ ███ ███ ███  ···│
│███ ▁▁▁ ███ ▁▁▁ ▆▆▆ ███ ███ ███ ███ ███ ███ ███ ███ ▃▃▃ ███ ███ ███ ███ ███  ···│
│███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███  ···│
│███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███ ███  ···│
│Feb  6   7   8   9  10  11  12  13  14  15  16  17  18  19  20  21  22  23   ···│
└────────────────────────────────────────────────────────────────────────────────┘
```

```bash
# Last 30 days, daily buckets (default)
tku plot

# Last 24 hours, 30-minute buckets
tku plot 1d

# Last 7 days, 6-hour buckets
tku plot 1w

# Relative window (no clock alignment)
tku plot 1d --relative

# Combine with filters
tku plot --project my-project
tku plot 1w --tool claude
```

| Period | Range | Buckets | Labels |
|--------|-------|---------|--------|
| `1m` (default) | 30 days | 30 daily | Day number, month on 1st |
| `1w` | 7 days | up to 28 x 6h | Day name at midnight |
| `1d` | 24 hours | up to 48 x 30min | Hour on the hour |

By default, buckets align to the local clock, and the last one is the current one: `1d` at 08:20 starts at 09:00 yesterday, `1w` at midnight six days ago. Use `--relative` to ignore clock alignment and take the exact last N hours/days. If the terminal is too narrow for all bars, you get the newest ones, and the chart says how many. `plot` needs a terminal; it won't draw into a pipe.

## Subscription

`tku sub` shows a 4-week overview of your Claude Max/Pro subscription usage. It fetches live utilization % from the Anthropic OAuth API and combines it with locally computed costs. Requires a Claude Code login - other providers are not currently supported.

```bash
# Show subscription overview
tku sub

# With currency conversion
tku sub --currency EUR

# Offline (cached snapshots only, no API call)
tku sub --offline
```

```
Claude Pro — 45% used, resets Mar 13, 3:00pm
█████████████▒▒▒▒▒▒▒▒▒░░░░░░░░ ▸ ~74% at reset, 3d 12h left

┌─────────────────┬───────┬─────────┬────────┬─────────┐
│ Period          ┆ Usage ┆ Cost    ┆ $/1%   ┆ Overage │
╞═════════════════╪═══════╪═════════╪════════╪═════════╡
│ Feb 13 → Feb 20 ┆ —     ┆ $79.71  ┆ —      ┆ —       │
│ Feb 20 → Feb 27 ┆ —     ┆ $66.45  ┆ —      ┆ —       │
│ Feb 27 → Mar 6  ┆ —     ┆ $98.22  ┆ —      ┆ —       │
│ Mar 6 → Mar 13  ┆ 45%   ┆ $55.28  ┆ $1.23  ┆ —       │
└─────────────────┴───────┴─────────┴────────┴─────────┘
```

Usage % for the current week comes from the API when it's due, and is estimated from your costs in between (shown with a `~`); `--live` forces a fetch. Previous weeks show the last captured snapshot (saved to `subscription-claude.json` in tku's data dir on every fetch). Cost is always computed from local session records. Requires a Claude Code OAuth login (see [Accounts](#accounts) for where it lives).

### Multi-account overview

If you have more than one Claude account stashed (see [Accounts](#accounts)), `tku sub --all` shows a single-row-per-account summary. Live usage % is fetched for every account whose saved token hasn't expired; the others fall back to the last captured snapshot.

```
┌─────────────────────────────────────────┬──────────────────┬───────┬─────┬─────────────────┬────────┐
│ Account                                 ┆ Plan             ┆ 7-day ┆ 5h  ┆ Resets          ┆ Cost   │
╞═════════════════════════════════════════╪══════════════════╪═══════╪═════╪═════════════════╪════════╡
│ * work                                  ┆ Claude Max (20x) ┆ 32%   ┆ 8%  ┆ Mar 13, 3:00pm  ┆ $55.28 │
│   personal                              ┆ Claude Max (5x)  ┆ ~41%  ┆ —   ┆ Mar 11, 9:00am  ┆ $12.04 │
│   (token expired — `tku account use`    ┆                  ┆       ┆     ┆                 ┆        │
│    to refresh)                          ┆                  ┆       ┆     ┆                 ┆        │
│ TOTAL                                   ┆                  ┆       ┆     ┆                 ┆ $67.32 │
└─────────────────────────────────────────┴──────────────────┴───────┴─────┴─────────────────┴────────┘
* = currently active. Run `tku sub --account <name>` for full details.
```

`~` prefixes a usage value reconstructed from a snapshot rather than fetched live. `--all` and `--account` are mutually exclusive.

### Plan recommendation

`tku sub --plan` compares your recent utilization against the equivalent load on adjacent plans and recommends stay / upgrade / downgrade. It uses completed weekly cycles only (at least 2 needed; 4 for stable output) and projects your historical usage onto Pro / Max (5x) / Max (20x) by scaling through Anthropic's Pro-unit capacities.

```bash
tku sub --plan
```

```
Claude Max (20x) — $200.00/month

▸ Recommend: stay on Claude Max (20x)

  4-cycle average was 32% (peak 58%).
  Downgrading to Claude Max (5x) would push peak to ~232% — too tight.

┌─────────────────┬──────────────────┬────────────────────┬────────────────┐
│ Period          ┆ Claude Max (20x) ┆ on Claude Max (5x) ┆ on Claude Pro  │
╞═════════════════╪══════════════════╪════════════════════╪════════════════╡
│ Mar 20 → Mar 27 ┆ 22%              ┆ ~88%               ┆ >100% (~440%)  │
│ Mar 27 → Apr 3  ┆ 58%              ┆ >100% (~232%)      ┆ >100% (~1160%) │
│ Apr 3 → Apr 10  ┆ 31%              ┆ >100% (~124%)      ┆ >100% (~620%)  │
│ Apr 10 → Apr 17 ┆ 17%              ┆ ~68%               ┆ >100% (~340%)  │
└─────────────────┴──────────────────┴────────────────────┴────────────────┘
```

Rules: recommend **upgrade** when ≥2 recent cycles hit ≥95% or 4-cycle average is ≥85%; **downgrade** when the peak cycle projected onto the lower plan stays ≤85%; otherwise **stay**. Plan prices are hardcoded USD ($20 / $100 / $200) but display respects `--currency`. Takes these recommendations with a grain of salt - seasonal patterns or upcoming projects will shift your actual needs.

## Accounts

If you use Claude Code with more than one account (personal + work, say), `tku account` keeps a labeled copy of each login and swaps them on demand. The live Claude Code login is swapped, plus a targeted `oauthAccount` patch to `~/.claude.json` so Claude Code's `/status` reflects the swapped identity. Skills, `CLAUDE.md`, hooks, and other settings stay shared.

On Linux the live login is `~/.claude/.credentials.json`. On macOS it's the Keychain item `Claude Code-credentials`, which tku reads and writes through the system `security` tool, the same way Claude Code does; the first run may show a Keychain access prompt.

`tku` doesn't drive the OAuth login itself; Claude Code does. So adding a second account means logging in with the other one through Claude Code first:

```bash
# already logged into account A via Claude Code
tku account add work

# log into account B through Claude Code, then save it too
claude /logout
claude /login
tku account add personal

# from now on:
tku account use work
tku account use personal
tku account list                  # show saved accounts
tku account current               # show what's active
tku account rename work main
tku account remove work
```

If the live login isn't saved under any account, `use` first copies it to `<active>.previous.credentials.json` next to the stashes and prints how to get it back; if it can't write that copy, it doesn't switch. `remove` refuses to delete the currently-active account (pass `--force` to override), and it deletes the `.previous` copies along with the stash. `use`, `rename` and `remove` refuse to touch an account that's running in `tku account exec`.

```
Accounts (claude):
  * work                 org: 653801d5  Claude Max (20x)
    personal             org: 7b2cd8a9  Claude Max (5x)

* = currently active
```

**Per-account reports.** Every swap is logged with a timestamp. `--account <name>` on any report filters records to times that account was active:

```bash
tku monthly --account work
tku sub --plan --account personal
```

Stashed credentials live at `~/.config/tku/accounts/claude/<name>.credentials.json` (mode 0600, atomic write). The registry + switch log are at `~/.config/tku/accounts/claude/registry.json`.

**Notes**:
- On first run with existing Claude Code credentials, tku auto-registers your current account as `default` and backfills attribution to the earliest record timestamp. Modern credentials don't carry `organizationUuid`, so this happens on the first `tku sub` (which resolves it via the profile API); other commands never touch the network for it.
- `tku account add` needs a live access token - it resolves the login's account and organization UUID via the Anthropic profile API (modern Claude Code credentials don't carry either). Accounts are keyed by `<account_uuid>@<org_uuid>`, since one person keeps the same account UUID in every organization: two seats in one organization and one person in two organizations are separate accounts. `tku account list` shows the start of each half as `id` and `org`. Sign in to Claude Code first if your stash is stale.
- With modern credentials, a token Claude Code rotated is copied into the active account's stash by `tku sub` and the `tku account` commands (they confirm the owner via the profile API); `tku bar` and the report commands never make that call. `tku account use` always snapshots before swapping.
- After `tku account use`, both running and new Claude Code sessions pick up the swapped login on their next token refresh - no re-launch or re-login unless the refresh token itself has expired.
- Long-running `claude` sessions cache their identity in memory and periodically rewrite `~/.claude.json`. If you swap accounts while one is open, that session can race-restore the previous `oauthAccount` blob - quit existing `claude` processes before swapping if you need `/status` to reflect the change immediately.
- Swapping credentials outside tku (manual `cp`, `claude /login`, etc.) isn't reliably detected on modern creds, since the credentials file carries no account identity tku could compare against. Attribution in such windows is best-effort; prefer `tku account use` for clean handoffs.
- Only Claude accounts are supported for now. Codex and others may follow.

### Isolated one-shot sessions

Sometimes you want to run a single session as a *different* account without switching your global login. `tku account exec` runs a command with a private `CLAUDE_CONFIG_DIR` seeded from a stashed account, leaving the active `~/.claude` untouched. Your current session (and any other `claude` you have open) keeps running unchanged.

Like `sudo` or `env`, it runs whatever command you give after `--`; it doesn't launch `claude` for you:

```bash
# Interactive session as `personal`, isolated from your active login
tku account exec personal -- claude

# One-shot prompt
tku account exec personal -- claude -p "summarise this repo"

# A shell with CLAUDE_CONFIG_DIR set (run your own launcher or alias from there)
tku account exec personal -- bash -i
```

It seeds the private dir from the account's stashed credentials, symlinks your shared `skills/`, `plugins/`, `agents/`, `commands/`, and `CLAUDE.md` so the session behaves like your normal setup, copies and patches `.claude.json`/`settings.json`, and syncs any refreshed credentials back to the stash on exit. The dir lives under `$XDG_RUNTIME_DIR` (tmpfs, cleared on logout) when that is set, otherwise under tku's data dir (`~/.local/share/tku/spawn/` on Linux, `~/Library/Application Support/tku/spawn/` on macOS), never under your Claude Code config.

Session transcripts are the exception: `projects/` inside the private dir is a symlink to `~/.local/share/tku/transcripts/claude/<account_uuid>@<org_uuid>/projects`, so what an `exec` session costs is counted like any other usage and survives logout. Only credentials and config are throwaway.

| Flag | Description |
|------|-------------|
| `--ephemeral` | Unique throwaway dir, deleted on exit (default reuses one dir per account). Transcripts persist regardless; only credentials and config are discarded. If the login in it isn't saved anywhere else, the dir stays and tku prints its path |
| `--clean` | Bare instance: skip the shared skills/plugins/agents/commands/CLAUDE.md |
| `--copy` | Copy the shared dirs and files instead of symlinking them |

**One live session per account.** `exec` refuses to run if the account is already live, whether as the active `~/.claude` login or another running `exec`. Claude's OAuth refresh tokens are single-use, so two live sessions sharing one login invalidate each other's token and brick both.

`SIGTERM` and `SIGHUP` are passed on to the command, and tku syncs the credentials once it's done - closing the terminal is fine. The exit code is that of the command, as with `env`: 128+n if signal n ended it, 127 if it wasn't found, 126 if it couldn't be run. If `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN` or `CLAUDE_CODE_OAUTH_TOKEN` is set, tku warns, because Claude Code prefers those over the account's login.

A few honest caveats:
- `SIGKILL`ing an `exec` skips the final credential sync-back, so a token rotated right before the kill lives only in the isolated session until the next `exec` or `use` of that account.
- On macOS the isolated session's credentials live in a per-session Keychain item rather than a file in the private dir. tku polls that item for token rotation, syncs rotated tokens back to the stash, and removes the item when the command exits. If the final sync fails, the item stays in place and tku prints a warning.

## Status bar integration

The `bar` subcommand outputs JSON for waybar, i3bar, or polybar:

```bash
tku bar
# {"text":"$34.58","tooltip":"Today: $34.58\n  opus-4-6: $29.95\n  sonnet-4-5: $3.49","class":"normal","currency":"USD"}
```

| Flag | Description |
|------|-------------|
| `--period today\|week\|month` | Timeframe (default: today) |
| `--template "{cost}"` | Format string. Placeholders: `{cost}`, `{input}`, `{output}`, `{models}`, `{projects}` |
| `--warn <amount>` | Cost threshold for `"warning"` class (in display currency) |
| `--critical <amount>` | Cost threshold for `"critical"` class (in display currency) |

**Waybar config:**

```json
"custom/llm": {
    "exec": "tku bar --period today --warn 50 --critical 100",
    "interval": 60,
    "return-type": "json",
    "escape": true
}
```

## Scrub

Session transcripts accumulate secrets. They mostly arrive through tool output - the agent reads a `.env`, runs `env`, or pastes a `curl -H "Authorization: ..."` - and then sit there in plain text forever. `tku scrub` finds them, and can redact them.

```bash
tku scrub                          # report; changes nothing
tku scrub --preview                # show the exact edits, still changing nothing
tku scrub --apply                  # redact in place
tku scrub --list-detectors         # what runs, and what's on by default
tku scrub --only secrets           # or --only jwt, --skip env-assign
tku scrub --allow <fingerprint>    # ignore a false positive from now on
tku scrub --export secrets.json    # plaintext inventory + undo map (0600)
```

Everything short of `--apply` is a dry run. `--preview` shows where each match lives and what would change:

```
atlassian-token 8b33c98f  27 site(s) in 5 file(s)
  ~/.claude/projects/-home-franz-git-.../6da25da3.jsonl:979  (transcripts)
    - bitbucket:ATATT3************************
    + bitbucket:ATATT3[REDACTED:8b33c98f]
```

Neither side of that diff carries a secret. It sweeps the surrounding context too, because secrets cluster - an `AWS_ACCESS_KEY_ID` line usually has an `AWS_SECRET_ACCESS_KEY` right after it.

67 detectors run by default. Most recognize a specific vendor or format (Anthropic, OpenAI, GitHub, AWS, Google, Stripe, Twilio, Vault, JWTs, PEM keys, and so on); the rest are generic - a token assigned to a secret-shaped key name, a password in a URL, a value in an auth header. It walks decoded JSON leaves rather than raw lines, across transcripts, prompt history, file-history snapshots, the paste cache (in `~/.claude` and in the `account exec` dirs) and the other providers' roots.

`~/.claude.json` is scanned and reported, but never rewritten, since Claude Code may be using it. Not scanned at all: `.credentials.json` and OpenClaw's `auth-profiles.json` (redacting those would log you out), OpenCode's `opencode.db` and other binary files, symlinks, and anything over 500 MB.

Detection finds a *value*, not a site; redaction then sweeps every byte-exact occurrence of it, since one edit stores the same secret four to six times. A private key is redacted from its BEGIN to its END line, and its lines also go where they show up on their own, as in patches. Redactions keep the vendor prefix and add a salted fingerprint - `sk-or-v1-[REDACTED:a3f91c04]` - so one key reads the same everywhere, and two keys stay apart. The salt and the allowlist live in `~/.config/tku/scrub.toml`; it stores hashes, never values, which is why `--allow` takes a fingerprint instead of a secret you'd rather not put in your shell history.

Two guards keep `--apply` honest. It skips files touched in the last few minutes, so it never rewrites a live session out from under itself. And it doesn't trust its own rewrite: it re-parses the result, compares it to the original as a tree, and refuses to write unless a redaction explains every single difference - otherwise it leaves the file exactly as it was, says so, and exits with 1 (`--format json` lists those files under `failed_files`). Matches spread across more than `--max-spread` files get reported but not swept; anything that common is boilerplate like `postgres://postgres:postgres@`. Pass `--include-wide` to override.

**Scrubbing is not rotation.** A key found here already went to a model API, and it still lives in your snapshots, your backups, and the disk blocks the rewrite merely unlinked. Rotate it - the report prints where. PII and IP detectors ship registered, but off; they're not calibrated yet.

### Your own key formats

No shipped list covers your organization's internal formats. Add your own in `scrub.toml`:

```toml
[[custom]]
id = "acme-internal-key"
pattern = '\blsk_[A-Za-z0-9]{40,}'
literals = ["lsk_"]      # prefilter; the fixed part of the format
mask_prefix = 4          # keep "lsk_" in the redaction; omit to mask the lot
```

These behave like the built-ins: they honour `--only`/`--skip`, show up in `--list-detectors` marked `scrub.toml`, and get swept by value. Two optional extras: `capture = 1` redacts a capture group rather than the whole match, and `shape = true` applies the opaque-credential gate the contextual detectors use. Fill in `literals` - without it the pattern runs against every string tku scans, and it'll tell you so.

### Undo and inventory

`--export FILE` writes every detected secret to JSON at mode 0600, pairing each value with the exact replacement for your transcripts. With `--apply` it's written before anything is redacted, and it never overwrites an existing file:

```json
{"detector": "openrouter-key", "fingerprint": "a3f91c04",
 "value": "sk-or-v1-cdb75f9a…", "replacement": "sk-or-v1-[REDACTED:a3f91c04]",
 "occurrences": 72, "swept": true, "rotate": "revoke at openrouter.ai/keys"}
```

So it doubles as an undo map - find the `replacement`, put the `value` back - and as a rotation worklist. It's also a distilled plaintext list of every credential in your history, which is a far better target than the haystack it came from. Treat it like a password export: an encrypted volume or `/dev/shm`, rotate what's in it, then delete it. tku refuses to write it inside a directory it scans. Without `--export`, it writes no plaintext secret anywhere.

There's no whole-file backup, on purpose - a copy of exactly the files known to hold secrets is a concentrated plaintext store in a new place. If you want one, `cp -a --reflink=auto ~/.claude ~/.claude.pre-scrub` costs nothing on a copy-on-write filesystem.

## Storage backends

tku caches parsed session data so repeated runs skip unchanged files. Two backends are available, selected at compile time.

The cache is also the only long-term record of your usage. Coding tools delete their own transcripts — Claude Code drops sessions older than `cleanupPeriodDays` (30 by default) — so cached records routinely outlive the file they came from. Nothing removes them on its own: a source file disappearing leaves its records in place, and an unreadable or unrecognized cache file is renamed to `*.quarantine-<timestamp>` rather than overwritten.

Only `--prune` deletes records, explicitly and permanently. Session files untouched for `rollup_after_days` (180 by default) are collapsed into one record per session, day, project, model and account, which keeps startup time roughly flat as history grows. Day-level totals and costs are unaffected; intra-day detail is not, so `model-burn` active-time figures for that older history are approximate. A message copied into several files (resumed or forked sessions, subagent copies) is counted once, also when the copies belong to different accounts; the copy from an `account exec` transcript decides the account then. `cache_max_bytes` is the backstop: past it, tku rolls up files older than 180, 90, and finally 30 days, and a cache still over the ceiling after that is written as is, with a warning. Every run warns once the cache passes 85% of the ceiling.

Claude Code writes one line per content block of a reply, and only the last carries the final output count. tku keeps the most complete copy of each message.

A store written by an older tku is upgraded on the first run, with progress and a result line. The old file is kept beside it as `claude.bin.legacy` (`records.db.legacy` for sqlite); delete it once you're happy with the numbers. An older binary that meets an upgraded store sets it aside rather than overwriting it, and the next run of a current one folds it back in.

During an active session, runs that only see live transcripts (modified in the last five minutes) don't rewrite the store; those files are re-read next time anyway.

### Ingesting on session end

The cache only learns about a transcript when tku runs while the file still exists. `tku cache ingest` scans every provider into the cache and exits: no pricing fetch, no report, no account reconciliation, nothing on stdout. Errors go to stderr with a non-zero exit. It doesn't accept `--prune`.

To run it whenever a Claude Code session ends, add a `SessionEnd` hook to `~/.claude/settings.json` (tku doesn't edit that file):

```json
{
  "hooks": {
    "SessionEnd": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "tku cache ingest >/dev/null 2>&1 &"
          }
        ]
      }
    ]
  }
}
```

Claude Code cancels `SessionEnd` hooks after 1.5 seconds by default, and its `async` option doesn't help here because `claude -p` kills async hooks at teardown. The trailing `&` detaches the ingest instead, and the redirect lets the hook return immediately (which also means errors from that run aren't shown).

### Bitcode (default)

Binary serialization using [bitcode](https://crates.io/crates/bitcode). One file per provider in tku's data dir (`~/.local/share/tku/` on Linux, `~/Library/Application Support/tku/` on macOS). Stores found in the cache dir (`~/.cache/tku/`) are moved there on startup and merged into any already present; a second `records.db` stays where it is, and every run warns with the `tku cache import-sqlite --db` command for it until it's imported and removed.

```bash
cargo build --release
```

### SQLite

SQLite with WAL mode. Single database file at `records.db` in the data dir.

```bash
cargo build --release --features sqlite
```

### Moving between backends

The two backends never share a file, so a build that switches from one to the other stops seeing the older store's records. Nothing is deleted — the data is in a file the running binary doesn't open. Copy it across with a one-off sqlite build:

```bash
cargo build --release --features sqlite
./target/release/tku cache import-sqlite            # add --dry-run to see what it would do
```

It reads `records.db` in the data dir (`--db <file>` reads another one) read-only, writes into the bitcode store in the same dir whichever backend the build defaults to, and leaves alone any path the bitcode store already knows. Afterwards the normal build picks the records up.

A sqlite build upgrades a version 4 database in place. One older than that is recreated: it copies the old one to `records.db.quarantine-<timestamp>` first and prints the import command for it.

### Comparison

Benchmarked on ~3,900 session files, ~80K usage records:

| | Bitcode | SQLite |
|---|---------|--------|
| Cold start (first run, no cache) | ~21s | ~30s |
| Warm start (cached) | ~0.6s | ~0.6s |
| Cache size | 40 MB | 112 MB |

Both backends perform equally well for repeated runs. Bitcode is the default because it has a faster cold start and smaller cache footprint. SQLite may be useful if you want to query the cache directly.

## Configuration

Optional config file at `~/.config/tku/config.toml`:

```toml
pricing_source = "litellm"  # litellm | openrouter | llmprices
currency = "EUR"             # any ISO 4217 code
cache_max_bytes = 536870912  # ceiling per provider cache file (default 512 MiB)
rollup_after_days = 180      # collapse session files older than this into daily totals

[spawn]
ephemeral = false            # default dir mode for `account exec` (see Accounts)
```

All keys are optional. CLI flags (`--pricing-source`, `--currency`) override config file values. `rollup_after_days` takes 1 to 36500. If the file is there but can't be read or parsed, tku warns and doesn't roll up or compact anything in that run.

## Pricing

Three pricing sources are available:

| Source | Description |
|--------|-------------|
| `litellm` | [LiteLLM](https://github.com/BerriAI/litellm) model prices (default) |
| `openrouter` | [OpenRouter](https://openrouter.ai) API pricing |
| `llmprices` | [LLM Prices](https://llm-prices.com) aggregated pricing |

Pricing data is cached for 24 hours at `~/.cache/tku/pricing-<source>.json`. If the fetch fails, tku warns and uses the cached file, however old. Use `--offline` to skip the fetch and rely on the cached file. Where a source has no price for cached tokens, they're charged at the input rate.

## Currency

Costs default to USD. Set a different currency via `--currency` or the config file. Exchange rates are fetched from the [Frankfurter API](https://frankfurter.dev) (ECB data, no auth required) and cached for 7 days. On failure, stale cache is used if available, otherwise falls back to USD.

## Providers

Claude Code is the first-class citizen here - it's what I use daily and what gets the most testing. The others are implemented from public info and session-file inspection, but I don't run them regularly, so coverage is best-effort. PRs welcome if something's off.

Currently supported:

- **Claude Code** - scans `~/.claude/projects/**/*.jsonl` and `~/.config/claude/projects/**/*.jsonl`
- **OpenAI Codex CLI** - scans `~/.codex/sessions/**/*.jsonl` and `~/.config/codex/sessions/**/*.jsonl` (override with `CODEX_HOME`)
- **Pi-agent** - scans `~/.pi/agent/sessions/**/*.jsonl` (override with `PI_AGENT_DIR`)
- **Amp** - scans `~/.local/share/amp/threads/**/*.json` (override with `AMP_DATA_DIR`)
- **OpenCode** - scans `~/.local/share/opencode/storage/message/**/*.json` (override with `OPENCODE_DATA_DIR`); SQLite (`opencode.db`) with `--features sqlite`
- **Gemini CLI** - scans `~/.gemini/tmp/*/chats/session-*.json` (override with `GEMINI_HOME`); the `.jsonl` sessions current versions write aren't read
- **Droid (Factory)** - scans `~/.factory/sessions/*.settings.json` (override with `FACTORY_HOME`)
- **OpenClaw** - scans `~/.openclaw/agents/**/*.jsonl` (+ legacy: clawdbot, moltbot, moldbot)
- **Kimi CLI** - scans `~/.kimi/sessions/**/wire.jsonl` (override with `KIMI_HOME`)

The provider architecture is designed so adding a new provider is a single file in `src/providers/`.

## Building

Needs Rust 1.89 or later.

```bash
# Default (bitcode backend)
cargo build --release

# With SQLite backend
cargo build --release --features sqlite

# Run tests
cargo test
```

## Alternatives

- **[ccusage](https://github.com/ryoppippi/ccusage)** - TypeScript, the original inspiration for tku
- **[better-ccusage](https://github.com/cobra91/better-ccusage)** - TypeScript, adds Chinese provider support
- **[toktrack](https://github.com/mag123c/toktrack)** - Rust, interactive TUI
- **[tokscale](https://github.com/junhoyeo/tokscale)** - Rust + TS, widest provider coverage
- **[caut](https://github.com/Dicklesworthstone/coding_agent_usage_tracker)** - Rust, 16+ providers including Cursor and Copilot
- **[claude-monitor](https://github.com/Maciek-roboblog/Claude-Code-Usage-Monitor)** - Python, real-time TUI for Claude Code

## Acknowledgements

Inspired by [ccusage](https://github.com/ryoppippi/ccusage).

## License

GPL-3.0-only
