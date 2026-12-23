//! Runs the built binary on a scratch home, always with `--offline`.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime};

const TIMEOUT: Duration = Duration::from_secs(60);

struct Home(PathBuf);

impl Home {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tku-cli-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, path: &str, body: &str) {
        let path = self.0.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_to(args, Stdio::piped())
    }

    /// Output has to fit a pipe buffer: nothing reads it before the exit.
    fn run_to(&self, args: &[&str], stdout: Stdio) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tku"))
            .arg("--offline")
            .args(args)
            .env_clear()
            .env("HOME", &self.0)
            .env("TKU_HOME", self.0.join("tku"))
            .env("XDG_RUNTIME_DIR", self.0.join("run"))
            .current_dir(&self.0)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + TIMEOUT;
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("tku {args:?} did not exit");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        child.wait_with_output().unwrap()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

fn json(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| panic!("{e}: {output:?}"))
}

const TRANSCRIPT: &str = ".claude/projects/-p/s.jsonl";

fn set_age(home: &Home, path: &str, age: Duration) {
    let file = std::fs::File::options()
        .write(true)
        .open(home.0.join(path))
        .unwrap();
    file.set_modified(SystemTime::now() - age).unwrap();
}

const HOUR: Duration = Duration::from_secs(3600);

/// One transcript, old enough for the store to write its records on the first run.
fn add_usage(home: &Home) {
    home.write(
        TRANSCRIPT,
        concat!(
            r#"{"type":"assistant","timestamp":"2026-10-01T10:00:00Z","requestId":"r","#,
            r#""message":{"id":"m","model":"m","usage":{"input_tokens":1,"output_tokens":2}}}"#,
            "\n"
        ),
    );
    set_age(home, TRANSCRIPT, HOUR);
    home.write(
        "tku/cache/pricing-litellm.json",
        r#"{"m":{"input_cost_per_token":0.5,"output_cost_per_token":1.0}}"#,
    );
}

#[test]
fn empty_json_output_is_valid_json() {
    let home = Home::new("empty-json");
    for command in ["daily", "monthly", "session", "model", "model-burn"] {
        let output = home.run(&[command, "--format", "json"]);
        let empty = if command == "model-burn" {
            serde_json::json!([])
        } else {
            serde_json::json!({})
        };
        assert_eq!(json(&output), empty, "{command}");
        assert_eq!(text(&output.stderr), "No usage records found.\n");

        let output = home.run(&[command]);
        assert!(output.status.success());
        assert_eq!(text(&output.stdout), "", "{command}");
    }
}

#[test]
fn an_empty_bar_uses_the_template_without_prices() {
    let home = Home::new("empty-bar");
    let output = home.run(&["bar", "--template", "[{cost}|{input}|{output}|{models}]"]);
    assert_eq!(
        json(&output),
        serde_json::json!({
            "text": "[$0.00|0|0|]",
            "tooltip": "No usage",
            "class": "normal",
            "currency": "USD",
        })
    );
}

#[cfg(unix)]
#[test]
fn a_closed_pipe_ends_quietly_after_the_store_is_written() {
    use std::os::unix::process::ExitStatusExt;

    let home = Home::new("closed-pipe");
    add_usage(&home);
    let args = ["daily", "--format", "json"];

    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let output = home.run_to(&args, writer.into());
    assert_eq!(output.status.signal(), Some(libc::SIGPIPE), "{output:?}");
    assert_eq!(text(&output.stderr), "Found 1 usage records.\n");

    std::fs::remove_file(home.0.join(TRANSCRIPT)).unwrap();
    assert_eq!(json(&home.run(&args))["2026-10-01"]["input_tokens"], 1);
}

#[test]
fn an_unknown_tool_or_account_warns_once() {
    let home = Home::new("unknown-names");
    add_usage(&home);
    home.write(
        "tku/config/accounts/claude/registry.json",
        r#"{"version":2,"accounts":[],"switch_log":[
            {"at":"2026-01-01T00:00:00Z","id":"a@o","name":"gone","source":"explicit"}]}"#,
    );
    let warnings = |args: &[&str]| {
        let output = home.run(args);
        json(&output);
        let stderr = text(&output.stderr);
        let warnings = stderr.lines().filter(|l| l.starts_with("warning:"));
        warnings.map(String::from).collect::<Vec<_>>()
    };
    for command in [&["daily", "--format", "json"][..], &["bar"]] {
        let with = |filter: &[&str]| warnings(&[command, filter].concat());
        assert_eq!(
            with(&["--tool", "nope"]),
            ["warning: unknown tool 'nope', no records match"]
        );
        assert_eq!(
            with(&["--account", "nope"]),
            ["warning: unknown account 'nope', no records match"]
        );
        assert!(with(&["--tool", "Claude", "--account", "gone"]).is_empty());
    }
}

#[test]
fn plot_needs_a_terminal() {
    let output = Home::new("plot-pipe").run(&["plot"]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(text(&output.stdout), "");
    assert_eq!(
        text(&output.stderr),
        "Error: `tku plot` draws on a terminal, and stdout is not one\n"
    );
}

const AWS_ID: &str = concat!("AKIAQN", "PYDW3K2LMNOPQR");

#[test]
fn a_file_left_unredacted_fails_the_run() {
    let home = Home::new("scrub-failed");
    // A secret in an object key is never rewritten.
    let stuck = ".claude/projects/-p/notebook";
    home.write(TRANSCRIPT, &format!("{{\"a\":\"{AWS_ID}\"}}\n"));
    home.write(stuck, &format!("{{\"{AWS_ID}\":1}}"));
    home.write(".claude.json", &format!("{{\"a\":\"{AWS_ID}\"}}"));
    let read = |path: &str| std::fs::read_to_string(home.0.join(path)).unwrap();
    set_age(&home, TRANSCRIPT, HOUR);
    set_age(&home, stuck, HOUR);

    let report = json(&home.run(&["scrub", "--format", "json"]));
    assert_eq!(report["failed"], 0);
    assert_eq!(report["failed_files"], serde_json::json!([]));

    let output = home.run(&["scrub", "--apply", "--format", "json"]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["failed"], 1);
    let path = home.0.join(stuck);
    assert_eq!(report["failed_files"], serde_json::json!([path]));
    assert_eq!(report["files_rewritten"], 1);
    assert_eq!(
        text(&output.stderr),
        "~/.claude.json holds 1 finding(s) and is not rewritten: Claude Code may be using it\n\
         Error: 1 file(s) with secrets were not redacted\n"
    );
    assert!(!read(TRANSCRIPT).contains(AWS_ID));
    assert!(read(stuck).contains(AWS_ID) && read(".claude.json").contains(AWS_ID));

    let output = home.run(&["scrub", "--apply"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(!text(&output.stderr).contains(AWS_ID), "{output:?}");

    std::fs::remove_file(path).unwrap();
    let output = home.run(&["scrub", "--apply"]);
    assert!(output.status.success(), "{output:?}");
}

#[cfg(unix)]
#[test]
fn control_characters_are_not_printed() {
    let home = Home::new("control-characters");
    add_usage(&home);
    let escape = "\\u001b[31m\\u009b\\u202e";
    let line = |model: &str| {
        format!(
            r#"{{"type":"assistant","timestamp":"2026-10-01T10:00:00Z","requestId":"{model}","cwd":"/x/p{escape}","message":{{"id":"{model}","model":"{model}{escape}","usage":{{"input_tokens":1,"output_tokens":2}},"content":"{escape}\u007f {AWS_ID}"}}}}"#
        )
    };
    let transcript = ".claude/projects/-p/s\x1b[31m\u{202e}\n.jsonl";
    home.write(transcript, &format!("{}\n{}\n", line("m"), line("free")));
    set_age(&home, transcript, HOUR);
    home.write(
        "tku/cache/pricing-litellm.json",
        &format!(r#"{{"m{escape}":{{"input_cost_per_token":0.5,"output_cost_per_token":1.0}}}}"#),
    );

    let check = |output: &Output, shows: &str| {
        let printed = [text(&output.stdout), text(&output.stderr)].concat();
        assert!(printed.contains(shows), "{shows:?} not in {printed:?}");
        // `watch` clears its line with this.
        let printed = printed.replace("\x1b[2K\r", "").replace('\n', "");
        let raw = |c: char| c.is_control() || c == '\u{202e}';
        assert!(!printed.contains(raw), "{printed:?}");
    };
    let shown = r"\u{1b}[31m\u{9b}\u{202e}";
    let unpriced = format!("No pricing data for: free{shown}");
    for command in ["daily", "session", "model"] {
        let columns = "--columns=period,models,projects";
        check(&home.run(&[command, "--breakdown", columns]), &unpriced);
    }
    check(&home.run(&["model-burn"]), &unpriced);

    let name = r"s\u{1b}[31m\u{202e}\n.jsonl";
    check(&home.run(&["scrub", "--preview"]), name);
    check(
        &home.run(&["scrub", "--preview"]),
        &format!(r"{shown}\u{{7f}}"),
    );

    // Without a directory to watch, it ends after the first render.
    std::fs::remove_dir_all(home.0.join(".claude")).unwrap();
    let output = home.run(&["watch", "--from", "2026-10-01"]);
    assert_eq!(output.status.code(), Some(1));
    check(&output, &format!("m{shown}: $"));
}

// On macOS the live login is the real Keychain item.
#[cfg(not(target_os = "macos"))]
#[test]
fn offline_reaches_account_list_and_current() {
    let home = Home::new("offline-accounts");
    let login = |token: &str| {
        format!(
            r#"{{"claudeAiOauth":{{"accessToken":"{token}","refreshToken":"r","expiresAt":9}}}}"#
        )
    };
    home.write(".claude/.credentials.json", &login("rotated"));
    let accounts = "tku/config/accounts/claude";
    home.write(&format!("{accounts}/work.credentials.json"), &login("old"));
    home.write(
        &format!("{accounts}/registry.json"),
        r#"{"version":2,"accounts":[{"name":"work","id":"a@o","org_uuid":"o","added_at":"2026-01-01T00:00:00Z","last_used_at":"2026-01-01T00:00:00Z"}],"switch_log":[{"at":"2026-01-01T00:00:00Z","id":"a@o","name":"work","source":"explicit"}]}"#,
    );
    for command in ["list", "current"] {
        let output = home.run(&["account", command]);
        assert!(output.status.success(), "{output:?}");
        assert!(text(&output.stdout).contains("work"), "{output:?}");
        // An attempted lookup leaves a warning.
        assert_eq!(text(&output.stderr), "");
    }

    let live = home.0.join(".claude/.credentials.json");
    std::fs::remove_file(&live).unwrap();
    std::fs::create_dir(&live).unwrap();
    let output = home.run(&["account", "current"]);
    let warnings = text(&output.stderr);
    assert!(
        warnings.contains("warning: live login unknown"),
        "{output:?}"
    );
}
