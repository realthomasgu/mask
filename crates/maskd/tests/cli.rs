//! The package ships as `maskd` and installs a binary named `mask`.
//! Each value in this file is synthetic.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The binary with a clean routing environment.
fn mask() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mask"));
    for name in [
        "ANTHROPIC_BASE_URL",
        "OPENAI_BASE_URL",
        "OPENAI_API_BASE",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        command.env_remove(name);
    }
    // key and cache stay out of the real home
    let home =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("home-{}", std::process::id()));
    command.env("XDG_CONFIG_HOME", home.join("config"));
    command.env("XDG_CACHE_HOME", home.join("cache"));
    command.stdin(Stdio::null());
    command
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf-8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf-8 stderr")
}

/// Waits for exit and kills the child if it outlives `limit`.
fn wait(mut child: Child, limit: Duration) -> Output {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(_) => return child.wait_with_output().expect("output"),
            None if Instant::now() > deadline => {
                let _ = child.kill();
                panic!("the process did not exit within {limit:?}");
            }
            None => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

fn send_signal(pid: u32, signal: &str) {
    let status = Command::new("kill")
        .args([signal, &pid.to_string()])
        .status()
        .expect("run kill");
    assert!(status.success());
}

/// An upstream that answers one request with `ok` and reports the request head.
fn one_shot_upstream() -> (u16, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept");
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if socket.read(&mut byte).expect("read") == 0 {
                break;
            }
            head.push(byte[0]);
        }
        socket
            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
            .expect("write");
        let _ = sender.send(String::from_utf8_lossy(&head).into_owned());
    });
    (port, receiver)
}

fn tmp_file(name: &str) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("{name}-{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

#[test]
fn version_flag_prints_binary_name_and_version() {
    let out = mask().arg("--version").output().expect("run mask");
    assert!(out.status.success());
    assert_eq!(
        stdout(&out),
        format!("mask {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn bare_invocation_exits_nonzero_and_keeps_stdout_empty() {
    let out = mask().output().expect("run mask");
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(stderr(&out).contains("Usage: mask <COMMAND>"));
}

#[test]
fn run_points_the_child_at_the_proxy_and_returns_its_exit_code() {
    let out = mask()
        .args(["run", "--", "sh", "-c"])
        .arg(r#"echo "$ANTHROPIC_BASE_URL $OPENAI_BASE_URL $OPENAI_API_BASE"; exit 7"#)
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(7));
    let line = stdout(&out);
    let urls: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(urls.len(), 3, "{line}");
    let base = urls[0].strip_suffix("/anthropic").expect("anthropic url");
    assert!(base.starts_with("http://127.0.0.1:"), "{base}");
    let port: u16 = base["http://127.0.0.1:".len()..].parse().expect("port");
    assert_ne!(port, 0);
    assert_eq!(urls[1], format!("{base}/openai/v1"));
    assert_eq!(urls[2], format!("{base}/openai/v1"));
}

#[test]
fn run_keeps_the_childs_stdout_free_of_mask_output() {
    let out = mask()
        .args(["run", "printf", "ok"])
        .output()
        .expect("run mask");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "ok");
}

#[test]
fn run_hands_hyphen_arguments_to_the_child() {
    let out = mask()
        .args([
            "run",
            "sh",
            "-c",
            r#"printf '%s|%s' "$1" "$2""#,
            "sh",
            "-p",
            "--tap",
        ])
        .output()
        .expect("run mask");
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(stdout(&out), "-p|--tap");
}

#[test]
fn run_reports_a_missing_command_with_127() {
    let out = mask()
        .args(["run", "--", "mask-test-no-such-command"])
        .output()
        .expect("run mask");
    assert_eq!(out.status.code(), Some(127));
    assert!(out.stdout.is_empty());
    assert!(stderr(&out).contains("cannot run mask-test-no-such-command"));
}

#[test]
fn run_needs_a_command() {
    let out = mask().arg("run").output().expect("run mask");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn run_chains_to_an_existing_anthropic_base_url_and_taps_the_exchange() {
    let (port, head) = one_shot_upstream();
    let tap = tmp_file("run-tap");

    let out = mask()
        .env("ANTHROPIC_BASE_URL", format!("http://127.0.0.1:{port}/gateway"))
        .arg("run")
        .arg("--tap")
        .arg(&tap)
        .args(["--", "sh", "-c"])
        .arg(r#"curl -sS -H 'authorization: Bearer synthetic-token' "$ANTHROPIC_BASE_URL/v1/ping?beta=true""#)
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(stdout(&out), "ok");
    let head = head
        .recv_timeout(Duration::from_secs(5))
        .expect("upstream saw a request");
    assert!(
        head.starts_with("GET /gateway/v1/ping?beta=true HTTP/1.1\r\n"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("authorization: bearer synthetic-token"),
        "{head}"
    );

    let text = std::fs::read_to_string(&tap).expect("tap file");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains(r#""kind":"request""#));
    assert!(lines[1].contains(r#""kind":"response""#));
    assert!(lines[1].contains(r#""body_text":"ok""#));
    assert!(!text.contains("synthetic-token"));
    let _ = std::fs::remove_file(&tap);
}

#[test]
fn run_refuses_an_unusable_anthropic_base_url() {
    let out = mask()
        .env("ANTHROPIC_BASE_URL", "ftp://gateway.example")
        .args(["run", "--", "sh", "-c", "echo child-ran"])
        .output()
        .expect("run mask");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty(), "the child must not start");
    assert!(stderr(&out).contains("ANTHROPIC_BASE_URL"));
}

#[test]
fn run_forwards_sigterm_to_the_child() {
    let mut child = mask()
        .args(["run", "--", "sh", "-c"])
        .arg(r#"trap 'exit 42' TERM; echo ready; while :; do sleep 0.05; done"#)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mask");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("read");
    assert_eq!(line, "ready\n");

    send_signal(child.id(), "-TERM");

    let out = wait(child, Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(42));
}

#[test]
fn run_forwards_sigint_when_no_terminal_is_attached() {
    let mut child = mask()
        .args(["run", "--", "sh", "-c"])
        .arg(r#"trap 'exit 43' INT; echo ready; while :; do sleep 0.05; done"#)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn mask");
    let mut reader = BufReader::new(child.stdout.take().expect("stdout"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("read");
    assert_eq!(line, "ready\n");

    send_signal(child.id(), "-INT");

    let out = wait(child, Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(43));
}

/// Reads stderr up to the line that names the listening address.
fn listening_base(stderr: &mut impl BufRead) -> Option<String> {
    loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if let Some(base) = line.trim_end().strip_prefix("mask: listening on ") {
            return Some(base.to_owned());
        }
    }
}

/// Starts `mask serve --port 0` and returns the child with its base URL. The
/// caller keeps the stderr reader alive so the child can go on writing to it.
fn serve() -> (Child, BufReader<std::process::ChildStderr>, String) {
    let mut child = mask()
        .args(["serve", "--port", "0"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mask");
    let mut reader = BufReader::new(child.stderr.take().expect("stderr"));
    let base = listening_base(&mut reader);
    if base.is_none() {
        let _ = child.kill();
    }
    let Some(base) = base else {
        let _ = child.wait();
        panic!("serve exited before it listened");
    };
    (child, reader, base)
}

#[test]
fn serve_answers_on_loopback_and_stops_on_sigterm() {
    let (child, _stderr, base) = serve();
    let addr = base.strip_prefix("http://").expect("http base");
    assert!(addr.starts_with("127.0.0.1:"), "{addr}");

    let mut socket = TcpStream::connect(addr).expect("connect");
    socket
        .write_all(
            format!("GET /nope HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n").as_bytes(),
        )
        .expect("write");
    let mut reply = String::new();
    socket.read_to_string(&mut reply).expect("read");
    assert!(reply.starts_with("HTTP/1.1 404"), "{reply}");
    assert!(reply.contains("mask_no_route"), "{reply}");

    send_signal(child.id(), "-TERM");
    let out = wait(child, Duration::from_secs(10));
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
}

#[test]
fn serve_reports_a_port_in_use() {
    let taken = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = taken.local_addr().expect("addr").port();

    let out = mask()
        .args(["serve", "--port", &port.to_string()])
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains(&format!("cannot listen on 127.0.0.1:{port}")),
        "{}",
        stderr(&out)
    );
}

// redact and check. Keys below are filler built at run time.

fn scratch(name: &str) -> PathBuf {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

/// mask with its config under `dir`, so the real key stays out of it
fn mask_in(dir: &std::path::Path) -> Command {
    let mut command = mask();
    command.env("XDG_CONFIG_HOME", dir.join("config"));
    command.env_remove("NO_COLOR");
    command
}

fn fill(n: usize, set: &str) -> String {
    let set: Vec<char> = set.chars().collect();
    (0..n).map(|i| set[(i * 7 + 3) % set.len()]).collect()
}

const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

fn sample_env() -> (String, Vec<String>) {
    let a = |n| fill(n, ALNUM);
    let planted = vec![
        format!("sk-ant-api03-{}", a(80)),
        format!("ghp_{}", a(36)),
        format!("sk_live_{}", a(24)),
        format!("AKIA{}", fill(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")),
        a(40),
        format!("Pw-{}", a(12)),
        format!("eyJ{}.eyJ{}.{}", a(17), a(40), a(43)),
        "hunter2-hunter2".to_owned(),
        fill(32, "0123456789abcdef"),
    ];
    let p = &planted;
    let text = format!(
        "# made up values\nAPP_ENV=production\nPORT=8080\n\
         ANTHROPIC_API_KEY={}\nGITHUB_TOKEN={}\nSTRIPE_KEY={}\n\
         AWS_ACCESS_KEY_ID={}\nAWS_SECRET_ACCESS_KEY={}\n\
         DATABASE_URL=postgres://app:{}@db.internal:5432/main\n\
         SERVICE_JWT={}\nADMIN_PASSWORD='{}'\nSESSION_SECRET=\"{}\"\nLOG_LEVEL=info\n",
        p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8]
    );
    (text, planted)
}

fn sample_email() -> (String, Vec<String>) {
    let planted: Vec<String> = [
        "priya.raman@northwind-traders.com",
        "4539 5787 6362 1486",
        "+1 (415) 555-0142",
        "(628) 555-0177",
        "GB29 NWBK 6016 1331 9268 19",
        "536-90-4399",
        "81.2.69.160",
        "2a02:6b8:a::a",
    ]
    .map(str::to_owned)
    .to_vec();
    let p = &planted;
    let text = format!(
        "From: <{}>\nSubject: Refund for order 48213\n\n\
         I was charged twice. The card on file is {}\nand the billing phone is {}. \
         You can also reach me at\n{} after five.\n\n\
         My IBAN is {} and the SSN on the tax form was {}.\n\
         The login came from {} and from {} last week.\n\
         The export sits in /Users/priya/Downloads/orders.csv.\n",
        p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]
    );
    (text, planted)
}

// what the table shows for a value
fn shown(value: &str) -> &str {
    &value[..value.len().min(38)]
}

#[test]
fn check_finds_each_planted_value_in_an_env_file() {
    let dir = scratch("check-env");
    let (text, planted) = sample_env();
    let file = dir.join("sample.env");
    std::fs::write(&file, text).expect("write");

    let out = mask_in(&dir)
        .args(["check", "--no-env"])
        .arg(&file)
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let table = stdout(&out);
    for value in &planted {
        assert!(
            table.contains(shown(value)),
            "{value} missing from\n{table}"
        );
    }
    assert!(table.contains("9 found in 1 file\n"), "{table}");
    assert!(!table.contains('\x1b'), "no color into a pipe");
    for kept in ["production", "8080", "info"] {
        assert!(!table.contains(kept), "{kept} is not a secret\n{table}");
    }
}

#[test]
fn check_finds_each_planted_value_in_a_customer_email() {
    let dir = scratch("check-mail");
    let (text, planted) = sample_email();
    let file = dir.join("mail.txt");
    std::fs::write(&file, text).expect("write");

    let out = mask_in(&dir)
        .args(["check", "--no-env"])
        .arg(&file)
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    let table = stdout(&out);
    for value in &planted {
        assert!(
            table.contains(shown(value)),
            "{value} missing from\n{table}"
        );
    }
    assert!(table.contains("home-dir"), "{table}");
    assert!(table.contains("9 found in 1 file\n"), "{table}");
}

#[test]
fn check_passes_a_clean_file() {
    let dir = scratch("check-clean");
    let file = dir.join("notes.txt");
    std::fs::write(&file, "Ship the parser fix on Tuesday.\n").expect("write");

    let out = mask_in(&dir)
        .args(["check", "--no-env"])
        .arg(&file)
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).ends_with("  clean\n0 found in 1 file\n"));
}

#[test]
fn check_needs_a_file() {
    let out = mask().arg("check").output().expect("run mask");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn redact_hides_each_value_and_keeps_the_rest() {
    let dir = scratch("redact");
    let (text, planted) = sample_email();
    let file = dir.join("mail.txt");
    std::fs::write(&file, &text).expect("write");

    let out = mask_in(&dir)
        .args(["redact", "--no-env"])
        .arg(&file)
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let masked = stdout(&out);
    for value in &planted {
        assert!(!masked.contains(value.as_str()), "{value} leaked");
    }
    assert!(!masked.contains("/Users/priya/"));
    assert!(masked.contains("Subject: Refund for order 48213\n"));
    assert_eq!(masked.lines().count(), text.lines().count());
}

#[test]
fn redact_gives_the_same_output_in_a_second_process() {
    let dir = scratch("redact-twice");
    let (text, _) = sample_env();
    let file = dir.join("sample.env");
    std::fs::write(&file, &text).expect("write");
    let run = |dir: &std::path::Path| {
        let out = mask_in(dir)
            .args(["redact", "--no-env"])
            .arg(&file)
            .output()
            .expect("run mask");
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        stdout(&out)
    };

    let first = run(&dir);
    assert_eq!(run(&dir), first);
    assert_ne!(first, text);
    // another key, other fakes
    assert_ne!(run(&scratch("redact-other-key")), first);
}

#[test]
fn redact_reads_stdin() {
    let dir = scratch("redact-stdin");
    let mut child = mask_in(&dir)
        .args(["redact", "--no-env"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn mask");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"mail priya.raman@northwind-traders.com now")
        .expect("write");
    let out = wait(child, Duration::from_secs(10));

    assert_eq!(out.status.code(), Some(0));
    let masked = stdout(&out);
    assert!(
        masked.starts_with("mail ") && masked.ends_with(" now"),
        "{masked}"
    );
    assert!(!masked.contains("priya.raman@northwind-traders.com"));
}

#[test]
fn redact_refuses_binary_input() {
    let dir = scratch("redact-binary");
    let file = dir.join("blob.bin");
    std::fs::write(&file, [0xff, 0xfe, 0x00, 0x41]).expect("write");

    let out = mask_in(&dir)
        .args(["redact", "--no-env"])
        .arg(&file)
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(stderr(&out).contains("is not utf-8 text"));
}

#[test]
fn first_use_writes_a_private_key_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("key-new");

    let out = mask_in(&dir)
        .args(["redact", "--no-env"])
        .output()
        .expect("run mask");
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    let conf = dir.join("config").join("mask");
    let key = std::fs::metadata(conf.join("key")).expect("key file");
    assert_eq!(key.len(), 32);
    assert_eq!(key.permissions().mode() & 0o777, 0o600);
    let mode = std::fs::metadata(&conf).expect("dir").permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
fn a_key_file_open_to_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("key-loose");
    let conf = dir.join("config").join("mask");
    std::fs::create_dir_all(&conf).expect("mkdir");
    std::fs::write(conf.join("key"), [7u8; 32]).expect("write");
    std::fs::set_permissions(conf.join("key"), std::fs::Permissions::from_mode(0o644))
        .expect("chmod");

    let out = mask_in(&dir)
        .args(["redact", "--no-env"])
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("chmod 600"), "{}", stderr(&out));
}

#[test]
fn a_key_file_of_the_wrong_size_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = scratch("key-short");
    let conf = dir.join("config").join("mask");
    std::fs::create_dir_all(&conf).expect("mkdir");
    std::fs::write(conf.join("key"), [7u8; 16]).expect("write");
    std::fs::set_permissions(conf.join("key"), std::fs::Permissions::from_mode(0o600))
        .expect("chmod");

    let out = mask_in(&dir)
        .args(["redact", "--no-env"])
        .output()
        .expect("run mask");

    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("not a 32 byte key"),
        "{}",
        stderr(&out)
    );
}
