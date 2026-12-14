//! Phase 8.1 binary-level tests for `hydra telegram
//! setup|test|status` (PRD §4.14, T27 setup half).
//!
//! Drives the real binary against a fake Bot API (raw TCP HTTP/1.1
//! on loopback, pointed to by `HYDRA_TELEGRAM_API_BASE`):
//! - `setup --chat-id --token-env` writes `<data_dir>/telegram.json`
//!   mode `0600`, prints only bot username + chat id (token never in
//!   stdout/stderr), test message sent BEFORE writing.
//! - Existing file refuses overwrite without `--force` (exit 2,
//!   untouched); `--force` replaces.
//! - Bad token (`getMe` 401) exits 2 and writes nothing.
//! - Unreachable chat (test `sendMessage` fails) exits 2, nothing
//!   written.
//! - `status`/`test` on an unconfigured dir exit 2.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

fn hydra() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_hydra"))
}

const BOT_TOKEN: &str = "setup-bot-token-secret";
const OWNER: i64 = 424242;

fn scratch_dir(tag: &str) -> PathBuf {
    let unique = format!(
        "hydra-cli-telegram-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(unique);
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

struct CliOut {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_hydra(dir: &Path, args: &[&str], envs: &[(&str, &str)], stdin: Option<&str>) -> CliOut {
    let mut cmd = Command::new(hydra());
    cmd.args(args).current_dir(dir).envs(envs.iter().copied());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hydra binary");
    if let Some(input) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            let _ = pipe.write_all(input.as_bytes());
        }
    }
    let out = child.wait_with_output().expect("wait hydra binary");
    CliOut {
        code: out.status.code().expect("process killed by signal"),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Fake Bot API on loopback. `fail_send` makes `sendMessage` return
/// 400 (simulating an unanswering chat id).
struct FakeBot {
    base: String,
    sent: Arc<Mutex<Vec<(i64, String)>>>,
    stop: Arc<Mutex<bool>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl FakeBot {
    fn sent(&self) -> Vec<(i64, String)> {
        self.sent.lock().expect("sent lock").clone()
    }
}

impl Drop for FakeBot {
    fn drop(&mut self) {
        *self.stop.lock().expect("stop lock") = true;
        let _ = std::net::TcpStream::connect(self.base.trim_start_matches("http://"));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn start_fake_bot(fail_send: bool) -> FakeBot {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake bot");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let addr = listener.local_addr().expect("fake bot addr");
    let sent = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(Mutex::new(false));
    let sent2 = sent.clone();
    let stop2 = stop.clone();
    let handle = std::thread::spawn(move || loop {
        if *stop2.lock().expect("stop lock") {
            return;
        }
        let stream = match listener.accept() {
            Ok((s, _)) => s,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(10));
                continue;
            }
            Err(_) => return,
        };
        let sent3 = sent2.clone();
        std::thread::spawn(move || {
            let mut stream = stream;
            let mut buf = vec![0u8; 16384];
            let n = match stream.read(&mut buf) {
                Ok(n) => n,
                Err(_) => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let (status, body) = fake_respond(&req, &sent3, fail_send);
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });
    });
    FakeBot {
        base: format!("http://{addr}"),
        sent,
        stop,
        handle: Some(handle),
    }
}

fn fake_respond(req: &str, sent: &Mutex<Vec<(i64, String)>>, fail_send: bool) -> (String, String) {
    let line = req.lines().next().unwrap_or_default();
    let path = line.split_whitespace().nth(1).unwrap_or_default();
    let (path_part, query) = match path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (path, ""),
    };
    let token_ok = path_part.contains(&format!("/bot{BOT_TOKEN}/"));
    if path_part.ends_with("/getMe") {
        if !token_ok {
            return (
                "401 Unauthorized".into(),
                r#"{"ok":false,"error_code":401}"#.into(),
            );
        }
        return (
            "200 OK".into(),
            r#"{"ok":true,"result":{"id":777,"is_bot":true,"username":"hydra_test_bot"}}"#.into(),
        );
    }
    if path_part.ends_with("/sendMessage") {
        if fail_send {
            return (
                "400 Bad Request".into(),
                r#"{"ok":false,"error_code":400}"#.into(),
            );
        }
        let chat_id: i64 = query_param(query, "chat_id")
            .and_then(|v| v.parse().ok())
            .unwrap_or(-1);
        let text = query_param(query, "text").unwrap_or_default();
        sent.lock().expect("sent lock").push((chat_id, text));
        return (
            "200 OK".into(),
            r#"{"ok":true,"result":{"message_id":1}}"#.into(),
        );
    }
    if path_part.ends_with("/getUpdates") {
        return ("200 OK".into(), r#"{"ok":true,"result":[]}"#.into());
    }
    (
        "404 Not Found".into(),
        r#"{"ok":false,"error_code":404}"#.into(),
    )
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(b) = u8::from_str_radix(hex, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `hydra init` a scratch workspace, then point the telegram
/// commands at the fake Bot API via env. Returns env pairs to pass
/// to every `telegram` invocation.
fn init_dir(dir: &Path, bot: &FakeBot) -> Vec<(String, String)> {
    let out = run_hydra(dir, &["init", "--dir", "."], &[], None);
    assert_eq!(out.code, 0, "init failed: {} {}", out.stdout, out.stderr);
    vec![
        ("HYDRA_TELEGRAM_API_BASE".to_owned(), bot.base.clone()),
        ("HYDRA_TELEGRAM_BOT_TOKEN".to_owned(), BOT_TOKEN.to_owned()),
    ]
}

fn env_refs(pairs: &[(String, String)]) -> Vec<(&str, &str)> {
    pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

#[test]
fn setup_writes_0600_secrets_never_prints_token_and_status_test_work() {
    let dir = scratch_dir("setup-ok");
    let bot = start_fake_bot(false);
    let envs_owned = init_dir(&dir, &bot);
    let envs = env_refs(&envs_owned);

    let out = run_hydra(
        &dir,
        &["telegram", "setup", "--chat-id", &OWNER.to_string()],
        &envs,
        None,
    );
    assert_eq!(out.code, 0, "setup failed: {} {}", out.stdout, out.stderr);
    assert!(
        out.stdout.contains("@hydra_test_bot"),
        "stdout: {}",
        out.stdout
    );
    assert!(
        out.stdout.contains(&OWNER.to_string()),
        "stdout: {}",
        out.stdout
    );
    for leak_surface in [&out.stdout, &out.stderr] {
        assert!(
            !leak_surface.contains(BOT_TOKEN),
            "token leaked into CLI output: {leak_surface}"
        );
    }
    // Test message arrived at the owner chat.
    let sent = bot.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0, OWNER);
    assert!(
        sent[0].1.contains("Hydra connected"),
        "test msg: {}",
        sent[0].1
    );

    // telegram.json: 0600, round-trips token + chat id.
    let path = dir.join(".hydra/telegram.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path)
            .expect("telegram.json metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "telegram.json must be 0600");
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("read secrets")).expect("json");
    assert_eq!(parsed["bot_token"], BOT_TOKEN);
    assert_eq!(parsed["owner_chat_id"], OWNER);

    // status: configured, token never shown.
    let out = run_hydra(&dir, &["telegram", "status"], &envs, None);
    assert_eq!(out.code, 0, "status failed: {}", out.stderr);
    assert!(
        out.stdout.contains("@hydra_test_bot"),
        "stdout: {}",
        out.stdout
    );
    assert!(out.stdout.contains(&OWNER.to_string()));
    assert!(!out.stdout.contains(BOT_TOKEN) && !out.stderr.contains(BOT_TOKEN));

    // test: second message delivered.
    let out = run_hydra(&dir, &["telegram", "test"], &envs, None);
    assert_eq!(out.code, 0, "test failed: {}", out.stderr);
    assert_eq!(bot.sent().len(), 2);
}

#[test]
fn setup_refuses_overwrite_without_force_and_force_replaces() {
    let dir = scratch_dir("setup-force");
    let bot = start_fake_bot(false);
    let envs_owned = init_dir(&dir, &bot);
    let envs = env_refs(&envs_owned);
    let path = dir.join(".hydra/telegram.json");

    let out = run_hydra(
        &dir,
        &["telegram", "setup", "--chat-id", &OWNER.to_string()],
        &envs,
        None,
    );
    assert_eq!(out.code, 0, "first setup: {}", out.stderr);
    let before = std::fs::read_to_string(&path).expect("read secrets");

    // Second setup without --force: exit 2, file untouched.
    let out = run_hydra(
        &dir,
        &["telegram", "setup", "--chat-id", "111"],
        &envs,
        None,
    );
    assert_eq!(out.code, 2, "must refuse overwrite: {}", out.stdout);
    assert!(out.stderr.contains("--force"), "stderr: {}", out.stderr);
    assert_eq!(
        std::fs::read_to_string(&path).expect("read secrets"),
        before
    );

    // With --force: replaced with the new chat id.
    let out = run_hydra(
        &dir,
        &["telegram", "setup", "--chat-id", "111", "--force"],
        &envs,
        None,
    );
    assert_eq!(out.code, 0, "forced setup: {} {}", out.stdout, out.stderr);
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("read secrets")).expect("json");
    assert_eq!(parsed["owner_chat_id"], 111);
}

#[test]
fn setup_bad_token_exits_2_and_writes_nothing() {
    let dir = scratch_dir("setup-bad-token");
    let bot = start_fake_bot(false);
    let envs_owned = init_dir(&dir, &bot);
    // Override the token with a wrong one (fake returns 401).
    let envs_owned: Vec<(String, String)> = envs_owned
        .into_iter()
        .map(|(k, v)| {
            if k == "HYDRA_TELEGRAM_BOT_TOKEN" {
                (k, "wrong-token-value".to_owned())
            } else {
                (k, v)
            }
        })
        .collect();
    let envs = env_refs(&envs_owned);
    let out = run_hydra(
        &dir,
        &["telegram", "setup", "--chat-id", &OWNER.to_string()],
        &envs,
        None,
    );
    assert_eq!(out.code, 2, "bad token must fail closed: {}", out.stdout);
    assert!(
        !dir.join(".hydra/telegram.json").exists(),
        "nothing written"
    );
    assert!(!out.stdout.contains("wrong-token-value") && !out.stderr.contains("wrong-token-value"));
}

#[test]
fn setup_unreachable_chat_exits_2_and_writes_nothing() {
    let dir = scratch_dir("setup-dead-chat");
    let bot = start_fake_bot(true); // sendMessage -> 400
    let envs_owned = init_dir(&dir, &bot);
    let envs = env_refs(&envs_owned);
    let out = run_hydra(
        &dir,
        &["telegram", "setup", "--chat-id", &OWNER.to_string()],
        &envs,
        None,
    );
    assert_eq!(out.code, 2, "dead chat must fail closed: {}", out.stdout);
    assert!(
        !dir.join(".hydra/telegram.json").exists(),
        "test-before-write: nothing persisted"
    );
}

#[test]
fn status_and_test_exit_2_when_unconfigured() {
    let dir = scratch_dir("unconfigured");
    let bot = start_fake_bot(false);
    let envs_owned = init_dir(&dir, &bot);
    let envs = env_refs(&envs_owned);
    for sub in ["status", "test"] {
        let out = run_hydra(&dir, &["telegram", sub], &envs, None);
        assert_eq!(
            out.code, 2,
            "{sub} unconfigured must exit 2: {}",
            out.stdout
        );
        assert!(
            out.stderr.contains("not configured"),
            "stderr: {}",
            out.stderr
        );
    }
    assert!(bot.sent().is_empty(), "nothing sent when unconfigured");
}

#[test]
fn setup_token_from_stdin_prompt_writes_same_secrets() {
    // No HYDRA_TELEGRAM_BOT_TOKEN env -> the no-echo prompt reads the
    // token from stdin (piped in tests; echo-disable is a no-op on a
    // pipe). Proves the interactive path end-to-end.
    let dir = scratch_dir("setup-prompt");
    let bot = start_fake_bot(false);
    let init_out = run_hydra(&dir, &["init", "--dir", "."], &[], None);
    assert_eq!(init_out.code, 0, "init: {}", init_out.stderr);
    let envs = [("HYDRA_TELEGRAM_API_BASE", bot.base.as_str())];
    let out = run_hydra(
        &dir,
        &["telegram", "setup", "--chat-id", &OWNER.to_string()],
        &envs,
        Some(&format!("{BOT_TOKEN}\n")),
    );
    assert_eq!(
        out.code, 0,
        "prompt setup failed: {} {}",
        out.stdout, out.stderr
    );
    let parsed: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join(".hydra/telegram.json")).expect("read secrets"),
    )
    .expect("json");
    assert_eq!(parsed["bot_token"], BOT_TOKEN);
    assert_eq!(parsed["owner_chat_id"], OWNER);
}
