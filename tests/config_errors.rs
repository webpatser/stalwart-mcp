//! Config errors name the file, the position and the key, and never show a
//! value; nor does the warning about a bearer token of another user. Needs no
//! server: the library is called directly and the binary only with configs or
//! commands that fail before anything is sent, or against a loopback stub.

use stalwart_mcp::config::{AppConfig, AuthMethod};
use stalwart_mcp::config_edit::{AccountUpdate, ConfigDocument};
use stalwart_mcp::error::AppError;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Fake secrets; neither may appear in any output.
const SECRET: &str = "hunter2-S3cretValue";
const NUMBER: &str = "7312894650123";

/// Four lines.
const ACCOUNT: &str = "[[accounts]]\nname = \"a\"\nurl = \"https://mail.example.com\"\nusername = \"user@example.com\"\n";

fn write_config(content: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("config.toml");
    std::fs::write(&path, content).expect("write config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for (p, mode) in [(path.as_path(), 0o600), (dir.path(), 0o700)] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
    }
    (dir, path)
}

#[track_caller]
fn assert_no_secret(what: &str, text: &str) {
    for secret in [SECRET, NUMBER] {
        assert!(!text.contains(secret), "{what}: a secret is shown:\n{text}");
    }
}

/// `Display`, alternate and `Debug`, alone and inside an `anyhow` chain. Checks
/// them all and returns the plain `Display`.
#[track_caller]
fn checked(what: &str, err: AppError) -> String {
    let shown = err.to_string();
    let mut all = format!("{err}\n{err:#}\n{err:?}\n{err:#?}");
    let chained = anyhow::Error::from(err).context("outer");
    all.push_str(&format!(
        "\n{chained}\n{chained:#}\n{chained:?}\n{chained:#?}"
    ));
    assert_no_secret(what, &all);
    shown
}

/// The binary with the default log level and no `STALWART_*` variables.
fn command(path: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_stalwart-mcp"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("STALWART_") {
            command.env_remove(key);
        }
    }
    command
        .arg("--config")
        .arg(path)
        .args(args)
        .env_remove("RUST_LOG")
        .env("NO_COLOR", "1")
        .env("RUST_BACKTRACE", "0")
        .stdin(std::process::Stdio::null());
    command
}

/// Run the binary with the most verbose logging; returns success and
/// stdout plus stderr, checked for secrets.
#[track_caller]
fn run(path: &Path, args: &[&str], env: &[(&str, &str)]) -> (bool, String) {
    let out = command(path, args)
        .env("RUST_LOG", "trace")
        .envs(env.iter().copied())
        .output()
        .expect("run the binary");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_no_secret(&format!("{args:?} {env:?}"), &text);
    (out.status.success(), text)
}

const EDIT: &[&str] = &[
    "account",
    "edit",
    "a",
    "--username",
    "new@example.com",
    "--no-verify",
    "--yes",
];

#[test]
fn syntax_errors_name_the_position_and_quote_nothing() {
    let cases: [(&str, String, Option<usize>); 11] = [
        (
            "unterminated string",
            format!("[auth]\nsecret = \"{SECRET}\n"),
            Some(2),
        ),
        (
            "missing quotes",
            format!("[auth]\nsecret = {SECRET}\n"),
            Some(2),
        ),
        (
            "text after the value",
            format!("[auth]\nsecret = \"x\" {SECRET}\n"),
            Some(2),
        ),
        (
            "secret on the line before",
            format!("[auth]\nsecret = \"{SECRET}\"\nbroken = = 1\n"),
            Some(3),
        ),
        (
            "secret on the line after",
            format!("broken = = 1\n[auth]\nsecret = \"{SECRET}\"\n"),
            Some(1),
        ),
        (
            "bad escape in a multi-line string",
            format!("[auth]\nsecret = \"\"\"\n{SECRET}\n{SECRET} \\q {SECRET}\n\"\"\"\n"),
            Some(4),
        ),
        (
            "unterminated multi-line string",
            format!("[auth]\nsecret = \"\"\"\n{SECRET}\n{SECRET}"),
            None,
        ),
        (
            "duplicate key",
            format!("[auth]\nsecret = \"{SECRET}\"\nsecret = \"{SECRET}\"\n"),
            Some(3),
        ),
        (
            "secret as a duplicate key",
            format!("\"{SECRET}\" = 1\n\"{SECRET}\" = 2\n"),
            Some(2),
        ),
        (
            "missing comma in password_command",
            format!("{ACCOUNT}password_command = [\"/bin/pw\" \"{SECRET}\"]\n"),
            Some(5),
        ),
        (
            "number out of range",
            format!("[auth]\nsecret = {NUMBER}{NUMBER}\n"),
            Some(2),
        ),
    ];
    for (what, content, line) in &cases {
        let (_dir, path) = write_config(content);
        let position = match line {
            Some(line) => format!("line {line}, column "),
            None => "line ".to_string(),
        };
        let file = path.display().to_string();
        let names_place = |text: &str| {
            assert!(
                text.contains(&file) && text.contains(&position),
                "{what}: file or position missing:\n{text}"
            );
        };

        let err = AppConfig::load_allow_empty(Some(&path)).expect_err(what);
        names_place(&checked(what, err));
        let err = ConfigDocument::load_or_new(&path).expect_err(what);
        names_place(&checked(what, err));
        for args in [
            &["serve"][..],
            &["token", "create"],
            &["account", "list"],
            &["account", "test"],
            &["account", "remove", "a", "--yes"],
            EDIT,
        ] {
            let (ok, text) = run(&path, args, &[]);
            assert!(!ok, "{what}: {args:?} succeeded:\n{text}");
            names_place(&text);
        }
    }
}

#[test]
fn type_errors_name_key_position_and_types_without_the_value() {
    struct Case {
        content: String,
        line: usize,
        key: &'static str,
        message: &'static str,
    }
    let case = |content: String, line, key, message| Case {
        content,
        line,
        key,
        message,
    };
    let secret_key = r#"for key "auth" > "secret""#;
    let command_key = r#"for key "accounts" > "0" > "password_command""#;
    let cases = [
        case(
            format!("{ACCOUNT}[auth]\nsecret = {NUMBER}\n"),
            6,
            secret_key,
            "found an integer, expected a string",
        ),
        case(
            format!("{ACCOUNT}[auth]\nsecret = [\"{SECRET}\"]\n"),
            6,
            secret_key,
            "found an array, expected a string",
        ),
        case(
            format!("auth = \"{SECRET}\"\n{ACCOUNT}"),
            1,
            r#"for key "auth""#,
            "found a string, expected struct AuthConfig",
        ),
        case(
            format!("{ACCOUNT}password_command = \"{SECRET}\"\n"),
            5,
            command_key,
            "found a string, expected a sequence",
        ),
        case(
            format!("{ACCOUNT}password_command = [\"/bin/pw\", {NUMBER}]\n"),
            5,
            r#""password_command" > "1""#,
            "found an integer, expected a string",
        ),
        case(
            format!("{ACCOUNT}password_env = {NUMBER}\n"),
            5,
            r#""password_env""#,
            "found an integer, expected a string",
        ),
        case(
            format!("{ACCOUNT}auth_method = \"{SECRET}\"\n"),
            5,
            r#"for key "accounts" > "0" > "auth_method""#,
            "invalid value",
        ),
        case(
            format!("{ACCOUNT}auth_method = {NUMBER}\n"),
            5,
            r#"for key "accounts" > "0" > "auth_method""#,
            "invalid ",
        ),
        case(
            format!("{ACCOUNT}[capabilities]\nsend = \"{SECRET}\"\n"),
            6,
            r#"for key "capabilities" > "send""#,
            "found a string, expected a boolean",
        ),
        case(
            format!("{ACCOUNT}[notifications]\nping_interval = \"{SECRET}\"\n"),
            6,
            r#""ping_interval""#,
            "found a string, expected u32",
        ),
        case(
            format!("{ACCOUNT}[notifications]\nping_interval = {NUMBER}\n"),
            6,
            r#""ping_interval""#,
            "found an integer, expected u32",
        ),
        case(
            format!("[[accounts]]\nname = \"a\"\nusername = \"u\"\nnote = \"{SECRET}\"\n"),
            1,
            r#"for key "accounts" > "0""#,
            "missing field `url`",
        ),
    ];
    for c in &cases {
        let (_dir, path) = write_config(&c.content);
        let position = format!("{}, line {}, column ", path.display(), c.line);
        let names_all = |text: &str| {
            for part in [position.as_str(), c.key, c.message] {
                assert!(text.contains(part), "'{part}' missing:\n{text}");
            }
        };
        let err = AppConfig::load_allow_empty(Some(&path)).expect_err(c.message);
        names_all(&checked(c.message, err));
        for args in [&["serve"][..], &["token", "create"], &["account", "test"]] {
            let (ok, text) = run(&path, args, &[]);
            assert!(!ok, "{args:?} succeeded:\n{text}");
            names_all(&text);
        }
        // Editing refuses it too, either on reading or before the write.
        let (ok, text) = run(&path, EDIT, &[]);
        assert!(!ok, "edit succeeded:\n{text}");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            c.content,
            "the config was changed"
        );
    }
}

#[test]
fn unknown_keys_and_failed_checks_show_no_value() {
    let extra = format!("{ACCOUNT}note = \"{SECRET}\"\n[extra]\n\"{SECRET}\" = {NUMBER}\n");
    let (_dir, path) = write_config(&extra);
    let config = AppConfig::load(Some(&path)).expect("unknown keys are ignored");
    assert_no_secret("unknown keys", &format!("{config:?}"));
    let (_, text) = run(&path, &["account", "list"], &[]);
    assert!(text.contains("mail.example.com"), "{text}");

    let (_dir, path) = write_config(&format!("default_account = \"b\"\n{extra}"));
    let err = AppConfig::load(Some(&path)).expect_err("unknown default");
    let shown = checked("default_account", err);
    assert!(shown.contains("default_account 'b'"), "{shown}");

    let (_dir, path) = write_config(&format!("{ACCOUNT}from = \"{SECRET}\"\n"));
    let err = AppConfig::load(Some(&path)).expect_err("bad from");
    let shown = checked("from", err);
    assert!(
        shown.contains("'a'") && shown.contains("invalid from address"),
        "{shown}"
    );
}

#[test]
fn environment_values_are_not_shown() {
    let array = format!("[\"{SECRET}\"]");
    let table = format!("{{secret={NUMBER}}}");
    let (_dir, path) = write_config(&format!("{ACCOUNT}[auth]\nsecret = \"{SECRET}\"\n"));
    for (var, value, key) in [
        (
            "STALWART_MCP_AUTH_SECRET",
            NUMBER,
            r#"for key "auth" > "secret""#,
        ),
        (
            "STALWART_MCP_AUTH_SECRET",
            array.as_str(),
            r#"for key "auth" > "secret""#,
        ),
        ("STALWART_MCP_AUTH", SECRET, r#"for key "auth""#),
        (
            "STALWART_MCP_AUTH",
            table.as_str(),
            r#"for key "auth" > "secret""#,
        ),
        (
            "STALWART_MCP_SERVER_BIND",
            NUMBER,
            r#"for key "server" > "bind""#,
        ),
        (
            "STALWART_MCP_CAPABILITIES_SEND",
            SECRET,
            r#"for key "capabilities" > "send""#,
        ),
        (
            "STALWART_MCP_NOTIFICATIONS_ENABLED",
            SECRET,
            r#"for key "notifications" > "enabled""#,
        ),
    ] {
        for args in [&["serve"][..], &["token", "create"], &["account", "test"]] {
            let (ok, text) = run(&path, args, &[(var, value)]);
            assert!(!ok, "{var}: {args:?} succeeded:\n{text}");
            let origin = format!("from environment variable {var}\n");
            for part in [key, "expected ", origin.as_str()] {
                assert!(text.contains(part), "{var}: '{part}' missing:\n{text}");
            }
        }
    }
}

#[test]
fn debug_output_shows_no_value() {
    let content = format!(
        "{}auth_method = \"bearer\"\n\
         password_command = [\"/bin/pw --token={SECRET}\", \"--key\", \"{SECRET}\"]\n\
         [auth]\nsecret = \"{SECRET}\"\n",
        ACCOUNT.replace("https://", &format!("https://user:{SECRET}@"))
    );
    let (_dir, path) = write_config(&content);
    let config = AppConfig::load(Some(&path)).expect("load");
    let source = config.accounts[0].password_source().expect("source");
    let doc = ConfigDocument::load_or_new(&path).expect("load");
    let accounts = doc.accounts().expect("accounts");
    for text in [
        format!("{config:?}\n{config:#?}"),
        format!("{source:?}"),
        format!("{doc:?}\n{doc:#?}"),
        format!("{accounts:?}"),
    ] {
        assert_no_secret("Debug", &text);
    }
    let text = format!("{config:?}");
    for part in ["mail.example.com", "/bin/pw", "arguments not shown: 2"] {
        assert!(text.contains(part), "'{part}' missing: {text}");
    }

    let update = AccountUpdate {
        url: Some(format!("https://user:{SECRET}@mail.example.com")),
        auth_method: Some(AuthMethod::Bearer),
        ..AccountUpdate::default()
    };
    let update = format!("{update:?}");
    assert_no_secret("AccountUpdate", &update);
    assert!(update.contains("auth_method: Some(Bearer)"), "{update}");
    for text in [text, format!("{accounts:?}")] {
        assert!(text.contains("auth_method: Bearer"), "{text}");
    }
}

/// A loopback JMAP stub that answers every request with a session of
/// `username`. Returns its URL; the thread ends with the test process.
fn session_stub(username: &'static str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let session = serde_json::json!({
        "capabilities": {},
        "accounts": {"id1": {
            "name": "Stub", "isPersonal": true, "isReadOnly": false, "accountCapabilities": {}
        }},
        "primaryAccounts": {"urn:ietf:params:jmap:core": "id1"},
        "username": username,
        "apiUrl": format!("{url}/api"),
        "downloadUrl": format!("{url}/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
        "uploadUrl": format!("{url}/upload/{{accountId}}/"),
        "eventSourceUrl": format!(
            "{url}/events?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"
        ),
        "state": "s"
    })
    .to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.expect("accept");
            for line in BufReader::new(&stream).lines() {
                if line.expect("request").is_empty() {
                    break;
                }
            }
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{session}",
                session.len()
            )
            .expect("respond");
        }
    });
    url
}

#[test]
fn a_bearer_token_of_another_user_warns_once_on_stderr() {
    let url = session_stub("Owner@Example.com");
    // Returns stdout and the number of warnings, at the default log level.
    let run = |path: &Path, args: &[&str]| {
        let out = command(path, args)
            .env("STALWART_PASSWORD", SECRET)
            .output()
            .expect("run the binary");
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_no_secret(&format!("{args:?}"), &format!("{stdout}{stderr}"));
        assert!(out.status.success(), "{args:?}:\n{stdout}{stderr}");
        assert!(!stdout.contains("bearer token belongs to"), "{stdout}");
        (stdout, stderr)
    };
    let warnings = |stderr: &str| stderr.matches("bearer token belongs to").count();
    let config = |username: &str, auth_method: &str| {
        write_config(&format!(
            "[[accounts]]\nname = \"a\"\nurl = \"{url}\"\nusername = \"{username}\"\n\
             auth_method = \"{auth_method}\"\n"
        ))
    };

    for (username, auth_method, expected) in [
        ("other@example.com", "bearer", 1),
        ("owner@example.com", "bearer", 0),
        ("Owner@Example.com", "bearer", 0),
        ("other@example.com", "basic", 0),
    ] {
        let (_dir, path) = config(username, auth_method);
        let (stdout, stderr) = run(&path, &["account", "test"]);
        assert_eq!(stdout, "a: ok\n", "{username} {auth_method}");
        assert_eq!(
            warnings(&stderr),
            expected,
            "{username} {auth_method}:\n{stderr}"
        );
        if expected == 1 {
            for part in ["WARN", "'a'", "Owner@Example.com", "other@example.com"] {
                assert!(stderr.contains(part), "'{part}' missing:\n{stderr}");
            }
        }
    }

    let (_dir, path) = config("owner@example.com", "bearer");
    let edit = ["account", "edit", "a", "--username", "new@b.org", "--yes"];
    let (_, stderr) = run(&path, &edit);
    assert_eq!(warnings(&stderr), 1, "edit:\n{stderr}");
    assert!(stderr.contains("new@b.org"), "{stderr}");

    let add = [
        "account",
        "add",
        "--name",
        "b",
        "--url",
        &url,
        "--username",
        "added@b.org",
        "--auth-method",
        "bearer",
        "--password-env",
        "STALWART_PASSWORD",
        "--yes",
    ];
    let (_, stderr) = run(&path, &add);
    assert_eq!(warnings(&stderr), 1, "add:\n{stderr}");
    assert!(
        stderr.contains("'b'") && stderr.contains("added@b.org"),
        "{stderr}"
    );
}

#[test]
fn password_sources_that_fail_show_no_value() {
    // A password pasted into password_env.
    let (_dir, path) = write_config(&format!("{ACCOUNT}password_env = \"{SECRET}\"\n"));
    let (ok, text) = run(&path, &["account", "test"], &[]);
    assert!(!ok && text.contains("a: "), "{text}");

    // A whole command line written as one program name.
    let (_dir, path) = write_config(&format!(
        "{ACCOUNT}password_command = [\"/nonexistent/pw --token {SECRET}\"]\n"
    ));
    let (ok, text) = run(&path, &["account", "test"], &[]);
    assert!(!ok && text.contains("/nonexistent/pw"), "{text}");

    let program = format!("/nonexistent/pw --token {SECRET}");
    let (ok, text) = run(
        &path,
        &[
            "account",
            "edit",
            "a",
            "--password-command",
            &program,
            "--yes",
        ],
        &[],
    );
    assert!(!ok && text.contains("/nonexistent/pw"), "{text}");

    // Credentials inside the URL.
    let url = format!("http://user:{SECRET}@127.0.0.1:1");
    let (_dir, path) = write_config(&ACCOUNT.replace("https://mail.example.com", &url));
    let env = [("STALWART_PASSWORD", "x")];
    let (ok, text) = run(&path, &["account", "test"], &env);
    assert!(!ok && text.contains("a: "), "{text}");
    let (ok, text) = run(
        &path,
        &["account", "edit", "a", "--username", "n", "--yes"],
        &env,
    );
    assert!(!ok && text.contains("127.0.0.1"), "{text}");
    run(&path, &["account", "list"], &[]);
    run(&path, &["account", "list", "--json"], &[]);
}

#[cfg(unix)]
#[test]
fn command_arguments_are_masked_in_its_stderr() {
    let (_dir, path) = write_config(&format!(
        "{ACCOUNT}password_command = [\"/bin/sh\", \"-c\", \
         \"echo \\\"denied: $1 $2 ${{2#--token=}}\\\" >&2; exit 3\", \"sh\", \"{SECRET}\", \"--token={NUMBER}\"]\n"
    ));
    let (ok, text) = run(&path, &["account", "test"], &[]);
    assert!(
        !ok && text.contains("denied") && text.contains("exit status: 3"),
        "{text}"
    );
}
