//! Runs `tku account exec` on a scratch home with fake logins. The commands it
//! runs are `sh` scripts that use builtins and `cat`.
#![cfg(target_os = "linux")]

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(60);
const ACCOUNTS: &str = "tku/config/accounts/claude";
const STASH: &str = "tku/config/accounts/claude/work.credentials.json";
const SPAWN: &str = "run/tku/spawn/claude";

/// Blocks through a few signals and ends with stdin, so a command never outlives its test.
const IDLE: &str = "n=0; while [ $n -lt 9 ]; do read -r _ || n=$((n+1)); done; exit 99";

fn login(token: &str) -> String {
    format!(
        r#"{{"claudeAiOauth":{{"accessToken":"{token}","refreshToken":"r-{token}","expiresAt":9999999999999}}}}"#
    )
}

fn identity(account: &str) -> String {
    format!(r#"{{"oauthAccount":{{"accountUuid":"{account}","organizationUuid":"o"}}}}"#)
}

fn set_login(token: &str) -> String {
    let login = login(token);
    format!("printf '%s' '{login}' > \"$CLAUDE_CONFIG_DIR/.credentials.json\"\n")
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + TIMEOUT;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

struct Home(PathBuf);

impl Home {
    /// Holds the account "work" with the login "seed".
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("tku-exec-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(ACCOUNTS)).unwrap();
        let home = Self(dir);
        std::fs::write(home.0.join(STASH), login("seed")).unwrap();
        let registry = r#"{"version":2,"accounts":[{"name":"work","id":"a@o","org_uuid":"o","added_at":"2026-01-01T00:00:00Z","last_used_at":"2026-01-01T00:00:00Z","oauth_account":{"accountUuid":"a","organizationUuid":"o"}}],"switch_log":[]}"#;
        std::fs::write(home.0.join(ACCOUNTS).join("registry.json"), registry).unwrap();
        home
    }

    fn tku(&self, options: &[&str], command: &[&str]) -> Command {
        let mut tku = Command::new(env!("CARGO_BIN_EXE_tku"));
        tku.args(["account", "exec", "work", "--clean"])
            .args(options)
            .arg("--")
            .args(command)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.0)
            .env("TKU_HOME", self.0.join("tku"))
            .env("XDG_RUNTIME_DIR", self.0.join("run"))
            .env("T", &self.0)
            .current_dir(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        // SAFETY: signal is async-signal-safe. The test run may have been started with any of these ignored.
        unsafe {
            tku.pre_exec(|| {
                for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM] {
                    libc::signal(signal, libc::SIG_DFL);
                }
                Ok(())
            });
        }
        tku
    }

    fn start(&self, script: &str) -> Session {
        Session::new(self.tku(&[], &["sh", "-c", script]))
    }

    fn has(&self, file: &str) -> bool {
        self.0.join(file).exists()
    }

    fn wait_for_file(&self, file: &str) {
        wait_for(file, || self.has(file));
    }

    fn stash(&self) -> String {
        std::fs::read_to_string(self.0.join(STASH)).unwrap()
    }

    fn exec_dirs(&self) -> Vec<PathBuf> {
        let dirs = std::fs::read_dir(self.0.join(SPAWN)).unwrap();
        dirs.map(|e| e.unwrap().path()).collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Session(Child);

impl Session {
    fn new(mut tku: Command) -> Self {
        Self(tku.spawn().unwrap())
    }

    fn pid(&self) -> i32 {
        self.0.id() as i32
    }

    fn signal(&self, signal: i32) {
        // SAFETY: kill touches no memory, and `wait` has not reaped the pid yet.
        assert_eq!(unsafe { libc::kill(self.pid(), signal) }, 0);
    }

    fn send_line(&mut self) {
        self.0.stdin.as_mut().unwrap().write_all(b"\n").unwrap();
    }

    /// Exit code, `None` when a signal ended tku itself, and what is left of its stderr.
    fn wait(mut self) -> (Option<i32>, String) {
        let mut status = None;
        wait_for("tku to exit", || {
            status = self.0.try_wait().unwrap();
            status.is_some()
        });
        let mut stderr = String::new();
        if let Some(mut pipe) = self.0.stderr.take() {
            pipe.read_to_string(&mut stderr).unwrap();
        }
        (status.unwrap().code(), stderr)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn sigterm_reaches_the_child() {
    let home = Home::new("sigterm");
    let session = home.start(&format!(
        "trap ': > \"$T/hup\"; [ -e \"$T/term\" ] && exit 7' HUP
         trap ': > \"$T/term\"; [ -e \"$T/hup\" ] && exit 7' TERM
         : > \"$T/ready\"; {IDLE}"
    ));
    home.wait_for_file("ready");
    // Both arrive before the first one is forwarded.
    session.signal(libc::SIGTERM);
    session.signal(libc::SIGHUP);
    let (code, stderr) = session.wait();
    assert_eq!(code, Some(7), "{stderr}");

    // A command without a handler ends by the signal, and tku reports that.
    let session = home.start(&format!(": > \"$T/again\"; {IDLE}"));
    home.wait_for_file("again");
    session.signal(libc::SIGTERM);
    assert_eq!(session.wait().0, Some(128 + libc::SIGTERM));
}

#[test]
fn sighup_still_syncs_a_rotated_token() {
    let home = Home::new("sighup");
    let script = format!(
        "rotate() {{ {} }}\ntrap 'rotate; exit 5' HUP\n: > \"$T/ready\"; {IDLE}",
        set_login("rotated")
    );
    let mut tku = home.tku(&[], &["sh", "-c", &script]);
    tku.process_group(0);
    let session = Session::new(tku);
    home.wait_for_file("ready");
    // The whole group gets it, as when a terminal closes.
    // SAFETY: kill touches no memory, and the group is the one of this session.
    assert_eq!(unsafe { libc::kill(-session.pid(), libc::SIGHUP) }, 0);
    let (code, stderr) = session.wait();
    assert_eq!(code, Some(5), "{stderr}");
    assert_eq!(home.stash(), login("rotated"));
}

#[test]
fn a_dead_stderr_does_not_stop_the_sync() {
    let home = Home::new("dead-stderr");
    let mut session = home.start(&format!(
        ": > \"$T/ready\"; read -r _\n{}read -r _\n{}exit 0",
        set_login("first"),
        set_login("second")
    ));
    home.wait_for_file("ready");
    drop(session.0.stderr.take());
    session.send_line();
    wait_for("the first sync", || home.stash() == login("first"));
    session.send_line();
    assert_eq!(session.wait().0, Some(0));
    assert_eq!(home.stash(), login("second"));
}

/// The ignored ones among the signals tku and std touch.
fn ignored(status: PathBuf) -> Vec<i32> {
    let status = std::fs::read_to_string(status).unwrap();
    let mask = status.lines().find_map(|l| l.strip_prefix("SigIgn:"));
    let mask = u64::from_str_radix(mask.unwrap().trim(), 16).unwrap();
    [
        libc::SIGHUP,
        libc::SIGINT,
        libc::SIGQUIT,
        libc::SIGPIPE,
        libc::SIGTERM,
        libc::SIGCHLD,
    ]
    .into_iter()
    .filter(|s| mask & (1 << (s - 1)) != 0)
    .collect()
}

#[test]
fn an_ignored_sighup_stays_ignored() {
    let home = Home::new("nohup");
    // Not from the shell itself: bash ignores SIGQUIT and gives its children what it inherited.
    let script = "cat /proc/self/status > \"$T/status\"; : > \"$T/ready\"; read -r _; exit 5";
    let mut tku = home.tku(&[], &["sh", "-c", script]);
    // SAFETY: signal is async-signal-safe.
    unsafe {
        tku.pre_exec(|| {
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut session = Session::new(tku);
    home.wait_for_file("ready");
    assert_eq!(ignored(home.0.join("status")), [libc::SIGHUP]);
    assert_eq!(
        ignored(format!("/proc/{}/status", session.pid()).into()),
        [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGPIPE]
    );
    session.signal(libc::SIGHUP);
    session.send_line();
    assert_eq!(session.wait().0, Some(5));
}

#[test]
fn an_ignored_sigchld_does_not_lose_the_exit_code() {
    let home = Home::new("sigchld");
    let run = |command: &[&str], stdout: Stdio| {
        let mut tku = home.tku(&[], command);
        tku.stdout(stdout);
        // SAFETY: signal is async-signal-safe.
        unsafe {
            tku.pre_exec(|| {
                libc::signal(libc::SIGCHLD, libc::SIG_IGN);
                Ok(())
            });
        }
        Session::new(tku).wait()
    };
    let (code, stderr) = run(&["sh", "-c", "exit 3"], Stdio::null());
    assert_eq!(code, Some(3), "{stderr}");
    assert_eq!(run(&["tku-no-such-command"], Stdio::null()).0, Some(127));

    let status = home.0.join("status");
    let file = std::fs::File::create(&status).unwrap();
    assert_eq!(run(&["cat", "/proc/self/status"], file.into()).0, Some(0));
    assert_eq!(ignored(status), [libc::SIGCHLD]);
}

#[test]
fn exit_codes_match_env() {
    let home = Home::new("exit-codes");
    let file = home.0.join("not-executable");
    std::fs::write(&file, "").unwrap();
    let (file, dir) = (file.to_str().unwrap(), home.0.to_str().unwrap());
    let below_a_file = format!("{file}/x");
    for (command, expected) in [
        (&["sh", "-c", "exit 0"][..], 0),
        (&["sh", "-c", "exit 3"], 3),
        (&["sh", "-c", "kill -TERM $$"], 143),
        (&["sh", "-c", "kill -KILL $$"], 137),
        (&["tku-no-such-command"], 127),
        (&["/no/such/command"], 127),
        (&[file], 126),
        (&[dir], 126),
        (&[&below_a_file], 126),
    ] {
        for options in [&[][..], &["--ephemeral"]] {
            let (code, stderr) = Session::new(home.tku(options, command)).wait();
            assert_eq!(code, Some(expected), "{command:?} {stderr}");
        }
    }
    let left = home.exec_dirs();
    assert_eq!(left, [home.0.join(SPAWN).join("work")]);

    std::fs::remove_file(home.0.join(STASH)).unwrap();
    std::fs::remove_dir_all(&left[0]).unwrap();
    let (code, stderr) = home.start("exit 0").wait();
    assert_eq!(code, Some(1), "{stderr}");
}

#[test]
fn an_ephemeral_dir_with_an_unsaved_login_is_kept() {
    let home = Home::new("ephemeral");
    let run = |script: &str| {
        let session = Session::new(home.tku(&["--ephemeral"], &["sh", "-c", script]));
        let (code, stderr) = session.wait();
        assert_eq!(code, Some(0), "{stderr}");
        stderr
    };

    run(&set_login("rotated"));
    assert_eq!(home.stash(), login("rotated"));
    assert!(home.exec_dirs().is_empty());

    let logged_out = r#"{"claudeAiOauth":{"accessToken":"","refreshToken":"","expiresAt":0}}"#;
    run(&set_login("x").replace(&login("x"), logged_out));
    assert_eq!(home.stash(), login("rotated"));
    assert!(home.exec_dirs().is_empty());

    let other = format!(
        "printf '%s' '{}' > \"$CLAUDE_CONFIG_DIR/.claude.json\"\n{}",
        identity("b"),
        set_login("other")
    );
    let stderr = run(&other);
    assert_eq!(home.stash(), login("rotated"));
    let [kept] = &home.exec_dirs()[..] else {
        panic!("{stderr}");
    };
    let shown = kept.strip_prefix(&home.0).unwrap().display().to_string();
    assert!(stderr.contains(&format!("kept ~/{shown}")), "{stderr}");
    let saved = std::fs::read_to_string(kept.join(".credentials.json")).unwrap();
    assert_eq!(saved, login("other"));

    // The next session saves it, so another dir with that login is not kept.
    run(&other);
    assert_eq!(home.exec_dirs().len(), 1);
    assert!(!kept.join(".credentials.json").exists());
    let previous = home
        .0
        .join(ACCOUNTS)
        .join("@unknown.previous.credentials.json");
    assert_eq!(std::fs::read_to_string(previous).unwrap(), login("other"));
}

#[test]
fn an_ephemeral_dir_is_kept_when_the_sync_fails() {
    use std::os::unix::fs::PermissionsExt;

    let home = Home::new("ephemeral-sync");
    let accounts = home.0.join(ACCOUNTS);
    let mode = |mode| {
        std::fs::set_permissions(&accounts, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let script = format!(": > \"$T/ready\"; read -r _\n{}", set_login("rotated"));
    let mut session = Session::new(home.tku(&["--ephemeral"], &["sh", "-c", &script]));
    home.wait_for_file("ready");
    mode(0o500);
    session.send_line();
    let (code, stderr) = session.wait();
    mode(0o700);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(home.stash(), login("seed"));
    assert_eq!(home.exec_dirs().len(), 1, "{stderr}");
}

#[test]
fn credentials_in_the_environment_are_named_once_without_their_value() {
    let home = Home::new("env");
    let mut tku = home.tku(&[], &["sh", "-c", ": > \"$T/ready\"; read -r _"]);
    tku.env("ANTHROPIC_API_KEY", "value-1")
        .env("ANTHROPIC_AUTH_TOKEN", "")
        .env("CLAUDE_CODE_OAUTH_TOKEN", "value-2");
    let mut session = Session::new(tku);
    let mut lines = BufReader::new(session.0.stderr.take().unwrap()).lines();
    let mut before = Vec::new();
    // This line is the last one before the command starts.
    while before
        .last()
        .is_none_or(|l: &String| !l.contains("running as account"))
    {
        before.push(lines.next().unwrap().unwrap());
    }
    session.send_line();
    before.extend(lines.map(Result::unwrap));
    let stderr = before.join("\n");
    assert_eq!(session.wait().0, Some(0));
    let named = "ANTHROPIC_API_KEY, CLAUDE_CODE_OAUTH_TOKEN";
    assert_eq!(stderr.matches(named).count(), 1, "{stderr}");
    assert!(
        !stderr.contains("value-") && !stderr.contains("AUTH_TOKEN,"),
        "{stderr}"
    );
}
