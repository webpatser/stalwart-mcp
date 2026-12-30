//! What config errors, log lines and `Debug` output may show.
//!
//! Any value in the config file or a `STALWART_MCP_*` variable may be a secret,
//! also under a harmless key (a password pasted on the wrong line). The errors
//! of `toml_edit` and `figment` quote source lines and values, so their text is
//! never passed on. The messages here are built from parts that hold no value:
//! file path, position, key path, type names and the TOML parser's fixed
//! descriptions.

use crate::error::AppError;
use crate::secret_store::is_executable_file;
use figment::error::{Actual, Kind};
use std::fmt;
use std::path::Path;
use toml_edit::Document;

/// Shorter arguments are not masked in stderr: they are options such as `-w`,
/// and masking them would make the line unreadable.
const MIN_MASKED_CHARS: usize = 4;

/// Parse TOML. The error gives `source` (the file), the position and the
/// parser's description, without the source line.
pub(crate) fn parse_toml(
    content: &str,
    source: impl fmt::Display,
) -> Result<Document<&str>, AppError> {
    Document::parse(content).map_err(|e| {
        let position = e
            .span()
            .map(|span| format!(", {}", position(content, span.start)))
            .unwrap_or_default();
        AppError::Config(format!(
            "invalid TOML: {}\n  from {source}{position}",
            e.message()
        ))
    })
}

/// Describe a figment error by key path, types and origin. `document` is the
/// parsed file, used to find the position of the key.
pub(crate) fn extract_error(
    error: figment::Error,
    document: &Document<&str>,
    source: impl fmt::Display,
) -> String {
    let describe = |error: figment::Error| {
        let mut text = describe_kind(&error.kind);
        for (i, key) in error.path.iter().enumerate() {
            text.push_str(if i == 0 { " for key " } else { " > " });
            text.push_str(&format!("{key:?}"));
        }
        let from_env =
            |origin: &figment::error::Origin| origin.metadata.name.contains("environment variable");
        let origins = error.origins();
        if origins.is_empty() || !origins.iter().all(from_env) {
            let position = key_offset(document, &error.path)
                .map(|offset| format!(", {}", position(document.raw(), offset)))
                .unwrap_or_default();
            text.push_str(&format!("\n  from {source}{position}"));
        }
        if origins.iter().any(from_env) {
            text.push_str(&format!("\n  from {}", env_origin(&error.path)));
        }
        text
    };
    error
        .into_iter()
        .map(describe)
        .collect::<Vec<_>>()
        .join("\n")
}

/// An allowlist: a kind that can carry config text gets a general description.
fn describe_kind(kind: &Kind) -> String {
    match kind {
        Kind::InvalidType(found, expected) => {
            format!(
                "invalid type: found {}, expected {expected}",
                type_name(found)
            )
        }
        Kind::InvalidValue(found, expected) => {
            format!(
                "invalid value: found {}, expected {expected}",
                type_name(found)
            )
        }
        Kind::InvalidLength(_, expected) => format!("invalid length, expected {expected}"),
        Kind::MissingField(field) => format!("missing field `{field}`"),
        Kind::DuplicateField(field) => format!("duplicate field `{field}`"),
        _ => "invalid value".into(),
    }
}

fn type_name(actual: &Actual) -> &'static str {
    match actual {
        Actual::Bool(_) => "a boolean",
        Actual::Unsigned(_) | Actual::Signed(_) => "an integer",
        Actual::Float(_) => "a float",
        Actual::Char(_) | Actual::Str(_) => "a string",
        Actual::Seq => "an array",
        Actual::Map => "a table",
        _ => "another type",
    }
}

/// Byte offset of the value at `path`, or of the closest parent that has one.
fn key_offset(document: &Document<&str>, path: &[String]) -> Option<usize> {
    let mut item = document.as_item();
    let mut offset = None;
    for key in path {
        let next = key
            .parse::<usize>()
            .ok()
            .and_then(|index| item.get(index))
            .or_else(|| item.get(key.as_str()));
        let Some(next) = next else { break };
        item = next;
        offset = item.span().map(|span| span.start).or(offset);
    }
    offset
}

/// 1-based line and column (in characters) of a byte offset.
fn position(content: &str, offset: usize) -> String {
    let bytes = content.as_bytes();
    let before = &bytes[..offset.min(bytes.len())];
    let line_start = before
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |n| n + 1);
    let line = before.iter().filter(|b| **b == b'\n').count() + 1;
    let column = String::from_utf8_lossy(&before[line_start..])
        .chars()
        .count()
        + 1;
    format!("line {line}, column {column}")
}

/// The variable that set the key at `path`: the one for the key itself, or for
/// a parent (`STALWART_MCP_AUTH={secret=...}`).
fn env_origin(path: &[String]) -> String {
    let set: Vec<String> = std::env::vars_os()
        .map(|(name, _)| name.to_string_lossy().trim().to_ascii_uppercase())
        .collect();
    (1..=path.len())
        .rev()
        .map(|n| format!("STALWART_MCP_{}", path[..n].join("_").to_ascii_uppercase()))
        .find(|name| set.contains(name))
        .map_or_else(
            || "a STALWART_MCP_* environment variable".into(),
            |name| format!("environment variable {name}"),
        )
}

/// `url` without the user name and password it may contain.
pub(crate) fn shown_url(url: &str) -> String {
    match url.rsplit_once('@') {
        None => url.to_string(),
        Some((before, host)) => {
            let scheme = before.split_once("://").map_or("", |(scheme, _)| scheme);
            format!("{scheme}://<credentials not shown>@{host}")
        }
    }
}

/// The value of a `password_env` key when it looks like a variable name
/// (upper case); anything else may be a password put in the wrong key.
pub(crate) fn shown_env_var(name: &str) -> &str {
    let looks_like_a_name = name
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if looks_like_a_name {
        name
    } else {
        "<name not shown>"
    }
}

/// The program of a `password_command`. A whole command line written as the
/// program (`"pw --token x"`, `"TOKEN=x pw"`) is cut after its first word.
pub(crate) fn shown_program(program: &str) -> String {
    match program.find(|c: char| c.is_whitespace() || c == '=') {
        Some(end) if !is_executable_file(Path::new(program)) => {
            format!("{} (rest not shown)", &program[..end])
        }
        _ => program.to_string(),
    }
}

/// `Debug` of a `password_command`: the program and the number of arguments.
pub(crate) struct ShownCommand<'a>(pub(crate) &'a [String]);

impl fmt::Debug for ShownCommand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0.split_first() {
            None => f.write_str("[]"),
            Some((program, args)) => write!(
                f,
                "[{:?}, <arguments not shown: {}>]",
                shown_program(program),
                args.len()
            ),
        }
    }
}

/// Replace every argument (and the part after its first `=`) found in `line`,
/// a stderr line of the command that got these arguments.
pub(crate) fn mask_arguments(line: &str, args: &[String]) -> String {
    let mut parts: Vec<String> = args
        .iter()
        .flat_map(|arg| arg.lines())
        .flat_map(|arg| [Some(arg), arg.split_once('=').map(|(_, value)| value)])
        .flatten()
        .map(|part| part.chars().filter(|c| !c.is_control()).collect::<String>())
        .map(|part| part.trim().to_string())
        .filter(|part| part.chars().count() >= MIN_MASKED_CHARS)
        .collect();
    // Longest first, so an argument inside another one leaves no remainder.
    parts.sort_by_key(|part| std::cmp::Reverse(part.len()));
    parts.iter().fold(line.to_string(), |line, part| {
        line.replace(part.as_str(), "<argument>")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "hunter2-S3cretValue";

    #[test]
    fn positions_count_lines_and_characters() {
        let content = "a = 1\né = \"ü\" x\n";
        let offset = content.find('x').expect("x");
        assert_eq!(position(content, 0), "line 1, column 1");
        assert_eq!(position(content, offset), "line 2, column 9");
        assert_eq!(position(content, 999), "line 3, column 1");
        assert_eq!(position("", 0), "line 1, column 1");
    }

    #[test]
    fn kinds_that_carry_config_text_are_described_in_general() {
        for kind in [
            Kind::Message(SECRET.into()),
            Kind::UnknownVariant(SECRET.into(), &["a"]),
            Kind::UnknownField(SECRET.into(), &["a"]),
            Kind::Unsupported(Actual::Str(SECRET.into())),
            Kind::InvalidType(Actual::Other(SECRET.into()), "u8".into()),
            Kind::InvalidValue(Actual::Bytes(SECRET.into()), "u8".into()),
        ] {
            let text = describe_kind(&kind);
            assert!(text.contains("invalid") && !text.contains(SECRET), "{text}");
        }
    }

    #[test]
    fn urls_lose_their_credentials() {
        assert_eq!(
            shown_url("https://mail.example.com/x"),
            "https://mail.example.com/x"
        );
        for url in [
            format!("https://u:{SECRET}@mail.example.com"),
            format!("https://u:{SECRET}/x@y@mail.example.com"),
            format!("{SECRET}@mail.example.com"),
        ] {
            let shown = shown_url(&url);
            assert!(!shown.contains(SECRET), "{shown}");
            assert!(shown.ends_with("@mail.example.com"), "{shown}");
        }
    }

    #[test]
    fn variable_names_are_shown_and_other_text_is_not() {
        assert_eq!(shown_env_var("MY_PASSWORD_2"), "MY_PASSWORD_2");
        assert!(!shown_env_var(SECRET).contains(SECRET));
    }

    #[test]
    fn programs_are_cut_after_the_first_word() {
        assert_eq!(shown_program("/usr/bin/security"), "/usr/bin/security");
        for (program, start) in [
            (format!("/bin/pw --token {SECRET}"), "/bin/pw ("),
            (format!("TOKEN={SECRET} pw"), "TOKEN ("),
        ] {
            let shown = shown_program(&program);
            assert!(
                shown.starts_with(start) && !shown.contains(SECRET),
                "{shown}"
            );
        }
        // An existing program may have a space in its path.
        let dir = tempfile::tempdir().expect("tempdir");
        let program = dir.path().join("my pw");
        std::fs::write(&program, "").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700))
                .expect("chmod");
        }
        let program = program.to_string_lossy();
        assert_eq!(shown_program(&program), program);
    }

    #[test]
    fn arguments_are_masked_in_stderr() {
        let args = [
            "-w".to_string(),
            SECRET.to_string(),
            format!("{SECRET}-longer"),
            "--key=abcd1234".to_string(),
        ];
        assert_eq!(
            mask_arguments(
                &format!("-w failed: {SECRET}-longer, {SECRET}, abcd1234"),
                &args
            ),
            "-w failed: <argument>, <argument>, <argument>"
        );
        assert_eq!(mask_arguments("not found", &args), "not found");
    }
}
