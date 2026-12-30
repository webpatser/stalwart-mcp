//! Secrets: the redacted [`Secret`] type, the `password_command` runner and the
//! permission check for config files that contain a command.

use crate::error::AppError;
use crate::redact::{mask_arguments, shown_program};
use crate::secret_store::is_executable_file;
use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

/// How long a `password_command` may run before it is killed.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// Largest password output accepted from a `password_command`, in bytes.
pub const MAX_PASSWORD_OUTPUT: usize = 4096;

/// Bytes of stderr read from a failing command; only the first line is used.
const MAX_STDERR_READ: u64 = 4096;

/// Characters of the first stderr line kept in an error message.
const MAX_STDERR_CHARS: usize = 200;

/// A password held in memory. `Debug` never prints it, there is no `Display`,
/// and the buffer is overwritten (best effort) when it is dropped.
pub struct Secret(String);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// The secret value. Pass it straight to the consumer; never log or format it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(std::mem::take(&mut self.0).into_bytes());
    }
}

/// Overwrite a buffer, including its spare capacity, before freeing it.
fn wipe(mut bytes: Vec<u8>) {
    let capacity = bytes.capacity();
    bytes.clear();
    bytes.resize(capacity, 0);
    std::hint::black_box(&bytes);
}

/// Why a `password_command` produced no password. The messages never contain
/// stdout bytes; a failing command contributes its exit status and at most the
/// first stderr line (control characters removed, the command's own arguments
/// masked, capped at 200 characters).
#[derive(Debug, Error)]
pub enum PasswordCommandError {
    #[error("password_command is empty")]
    EmptyArgv,
    /// The program was refused or not found (Windows only, see
    /// [`run_password_command`]).
    #[error("{0}")]
    Program(String),
    #[error("could not start the command: {0}")]
    Spawn(io::Error),
    #[error("could not read the command's output: {0}")]
    Read(io::Error),
    #[error("the command did not finish within {0:?} and was killed")]
    Timeout(Duration),
    #[error("the command printed more than {} bytes", MAX_PASSWORD_OUTPUT)]
    TooLarge,
    #[error("the command printed nothing")]
    EmptyOutput,
    #[error("the command's output is not valid UTF-8")]
    NotUtf8,
    #[error(
        "the command failed with {status}{}",
        .stderr.as_deref().map(|s| format!(": {s}")).unwrap_or_default()
    )]
    Failed {
        status: String,
        stderr: Option<String>,
    },
}

/// A program name after the platform's naming rules were applied.
#[derive(Debug, PartialEq, Eq)]
enum ProgramName {
    /// A path, absolute or relative to the current directory.
    Path(String),
    /// A bare name, to be looked up on `PATH`.
    Bare(String),
}

/// Split `program` into a path or a bare name. Pure string logic, so the
/// `windows` rules can be tested on every platform.
///
/// Elsewhere only `/` makes a path. On Windows both separators do, and only
/// `.exe` files are accepted, with `.exe` added to a name without an
/// extension: `.bat` and `.cmd` files run through `cmd.exe`, which has no safe
/// argument quoting, and for any other name the program that starts could
/// differ from the file that was checked. `C:pw.exe` is refused because it
/// depends on the current directory of drive C.
fn program_name(program: &str, windows: bool) -> Result<ProgramName, String> {
    if !windows {
        return Ok(if program.contains('/') {
            ProgramName::Path(program.to_string())
        } else {
            ProgramName::Bare(program.to_string())
        });
    }
    let shown = shown_program(program);
    let is_separator = |c: char| c == '/' || c == '\\';
    let mut chars = program.chars();
    if chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.next() == Some(':')
        && !chars.next().is_some_and(is_separator)
    {
        return Err(format!(
            "password command program '{shown}' is relative to the current directory of its \
             drive; give its absolute path"
        ));
    }
    let file_name = program.rsplit(is_separator).next().unwrap_or_default();
    if file_name.contains(':') {
        return Err(format!(
            "password command program '{shown}' has a ':' in its file name, which names an \
             alternate data stream; give the path of an .exe file"
        ));
    }
    let name = match file_name.rsplit_once('.') {
        Some((_, extension)) if extension.eq_ignore_ascii_case("exe") => program.to_string(),
        None if !file_name.is_empty() => format!("{program}.exe"),
        _ => {
            return Err(format!(
                "password command program '{shown}' is not an .exe file; batch files and other \
                 scripts are not run, so name the .exe of their interpreter and pass the script \
                 as an argument"
            ));
        }
    };
    Ok(if program.contains(is_separator) {
        ProgramName::Path(name)
    } else {
        ProgramName::Bare(name)
    })
}

/// Resolve `program` to an absolute path: a path is taken as is (relative to
/// `cwd`), a bare name is looked up in the absolute entries of `path_var`, and
/// never in `cwd`. The result must be an executable regular file. What counts
/// as a path, and the `.exe` rules on Windows, are in [`program_name`].
pub fn resolve_program(
    program: &str,
    path_var: Option<&OsStr>,
    cwd: &Path,
) -> Result<String, String> {
    if program.is_empty() {
        return Err("--password-command has an empty program".into());
    }
    let found = match program_name(program, cfg!(windows))? {
        ProgramName::Path(path) => {
            // `join` keeps an absolute path as is.
            let candidate = cwd.join(path);
            if !is_executable_file(&candidate) {
                return Err(format!(
                    "password command program '{}' is not an executable file",
                    shown_program(program)
                ));
            }
            candidate
        }
        ProgramName::Bare(name) => path_var
            .into_iter()
            .flat_map(std::env::split_paths)
            .filter(|dir| dir.is_absolute())
            .map(|dir| dir.join(&name))
            .find(|candidate| is_executable_file(candidate))
            .ok_or_else(|| {
                format!(
                    "password command program '{}' was not found on PATH; give its absolute path",
                    shown_program(program)
                )
            })?,
    };
    found
        .into_os_string()
        .into_string()
        .map_err(|_| "the password command path is not valid UTF-8".into())
}

/// Run `argv` without a shell and return its stdout as the password.
///
/// On Windows a program from a hand-written config goes through
/// [`resolve_program`] first, because the system's own search also covers the
/// directory of this binary and relative `PATH` entries.
///
/// stdin is null; stdout is capped at [`MAX_PASSWORD_OUTPUT`] bytes and one
/// trailing `\n` or `\r\n` is stripped. The child, and on Unix its whole
/// process group, is killed when `timeout` passes (and whenever the returned
/// future is dropped).
pub async fn run_password_command(
    argv: &[String],
    timeout: Duration,
) -> Result<Secret, PasswordCommandError> {
    let (program, args) = argv.split_first().ok_or(PasswordCommandError::EmptyArgv)?;
    if program.is_empty() {
        return Err(PasswordCommandError::EmptyArgv);
    }

    let program = if cfg!(windows) {
        let cwd = std::env::current_dir().map_err(PasswordCommandError::Spawn)?;
        resolve_program(program, std::env::var_os("PATH").as_deref(), &cwd)
            .map_err(PasswordCommandError::Program)?
    } else {
        program.clone()
    };

    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = GroupChild::spawn(&mut command).map_err(PasswordCommandError::Spawn)?;

    let stdout = child
        .child
        .stdout
        .take()
        .ok_or_else(|| PasswordCommandError::Read(io::Error::other("no stdout pipe")))?;
    let stderr = child
        .child
        .stderr
        .take()
        .ok_or_else(|| PasswordCommandError::Read(io::Error::other("no stderr pipe")))?;

    // `child` moves into the future, so a timeout drops it, which kills the
    // child and everything it started (its process group).
    let run = async move {
        let (out, err) = tokio::join!(
            read_capped(stdout, MAX_PASSWORD_OUTPUT as u64 + 1),
            read_capped(stderr, MAX_STDERR_READ)
        );
        let out = out.map_err(PasswordCommandError::Read)?;
        if out.len() > MAX_PASSWORD_OUTPUT {
            wipe(out);
            return Err(PasswordCommandError::TooLarge);
        }
        let status = child.wait().await.map_err(PasswordCommandError::Read)?;
        if !status.success() {
            wipe(out);
            return Err(PasswordCommandError::Failed {
                status: status.to_string(),
                stderr: first_stderr_line(&err.unwrap_or_default(), args),
            });
        }
        to_secret(out)
    };

    tokio::time::timeout(timeout, run)
        .await
        .map_err(|_| PasswordCommandError::Timeout(timeout))?
}

async fn read_capped(reader: impl AsyncRead + Unpin, limit: u64) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader.take(limit).read_to_end(&mut buf).await?;
    Ok(buf)
}

/// A child started in its own process group (Unix). Dropped before
/// [`Self::wait`] returned, it kills the whole group, so a grandchild that
/// holds a pipe open (`sleep 30 &`) dies with it; elsewhere only the direct
/// child is killed (`kill_on_drop`).
#[derive(Debug)]
pub(crate) struct GroupChild {
    pub(crate) child: tokio::process::Child,
    /// Set once the child was reaped; its pid may then belong to another
    /// process, so the group is no longer signalled.
    reaped: bool,
}

impl GroupChild {
    pub(crate) fn spawn(command: &mut Command) -> io::Result<Self> {
        #[cfg(unix)]
        command.process_group(0);
        let child = command.kill_on_drop(true).spawn()?;
        Ok(Self {
            child,
            reaped: false,
        })
    }

    pub(crate) async fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        let status = self.child.wait().await?;
        self.reaped = true;
        Ok(status)
    }
}

impl Drop for GroupChild {
    fn drop(&mut self) {
        #[cfg(unix)]
        if !self.reaped
            && let Some(pid) = self.child.id()
            && let Ok(pgid) = libc::pid_t::try_from(pid)
        {
            // SAFETY: killpg has no memory preconditions. The child is not
            // reaped yet, so its pid (the group id) cannot have been reused.
            unsafe { libc::killpg(pgid, libc::SIGKILL) };
        }
    }
}

fn to_secret(mut out: Vec<u8>) -> Result<Secret, PasswordCommandError> {
    if out.ends_with(b"\r\n") {
        out.truncate(out.len() - 2);
    } else if out.ends_with(b"\n") {
        out.truncate(out.len() - 1);
    }
    if out.is_empty() {
        return Err(PasswordCommandError::EmptyOutput);
    }
    String::from_utf8(out).map(Secret::new).map_err(|e| {
        wipe(e.into_bytes());
        PasswordCommandError::NotUtf8
    })
}

/// The first stderr line with control characters removed, `args` masked,
/// trimmed and capped at [`MAX_STDERR_CHARS`] characters; `None` when nothing
/// is left.
fn first_stderr_line(bytes: &[u8], args: &[String]) -> Option<String> {
    let text = String::from_utf8_lossy(bytes);
    let line = text.lines().next()?;
    let cleaned: String = line.chars().filter(|c| !c.is_control()).collect();
    // Before the cap, which could cut an argument in two.
    let cleaned = mask_arguments(&cleaned, args);
    let cleaned: String = cleaned.trim().chars().take(MAX_STDERR_CHARS).collect();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Refuse a config file containing a `password_command` that someone other
/// than the current user could change.
///
/// `file` is the handle the config was read from, so the file checked is the
/// file parsed. The file must be a regular file owned by the current user and
/// not writable by group or others; its directory (both the literal parent of
/// `path` and, for a symlinked config, the parent of the resolved file) must not
/// be writable by group or others and must be owned by the current user or root.
#[cfg(unix)]
pub fn check_config_permissions(file: &std::fs::File, path: &Path) -> Result<(), AppError> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let shown = path.display();

    let meta = file
        .metadata()
        .map_err(|e| AppError::Config(format!("Cannot check permissions of {shown}: {e}")))?;
    if !meta.is_file() {
        return Err(AppError::Config(format!("{shown} is not a regular file")));
    }
    if meta.uid() != uid {
        return Err(AppError::Config(format!(
            "{shown} contains a password_command but is not owned by the current user; \
             fix it with `chown $(id -u) {shown}` and `chmod 600 {shown}`"
        )));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(AppError::Config(format!(
            "{shown} contains a password_command but is writable by group or others; \
             fix it with `chmod 600 {shown}`"
        )));
    }

    for dir in parent_dirs(path)? {
        let shown = dir.display();
        let meta = std::fs::metadata(&dir)
            .map_err(|e| AppError::Config(format!("Cannot check permissions of {shown}: {e}")))?;
        if meta.uid() != uid && meta.uid() != 0 {
            return Err(AppError::Config(format!(
                "the config directory {shown} is not owned by the current user, so a \
                 password_command in it is refused; move the config into a directory you own \
                 (and `chmod 700` it)"
            )));
        }
        if meta.mode() & 0o022 != 0 {
            return Err(AppError::Config(format!(
                "the config directory {shown} is writable by group or others, so a \
                 password_command in it is refused; fix it with `chmod 700 {shown}` and \
                 `chmod 600` on the config file"
            )));
        }
    }
    Ok(())
}

/// Permission checks are not implemented on this platform.
#[cfg(not(unix))]
pub fn check_config_permissions(_file: &std::fs::File, _path: &Path) -> Result<(), AppError> {
    Ok(())
}

/// Warnings about the program of a `password_command` (`argv[0]`): the file
/// (after following symlinks) and its directory (the literal one and the
/// resolved one) should be owned by the current user or root and not be
/// writable by group or others, otherwise someone else could replace what
/// runs. Only warnings: Homebrew directories are often group-writable.
/// Empty on non-Unix systems and when everything is fine.
#[cfg(unix)]
pub fn program_permission_warnings(program: &str) -> Vec<String> {
    use std::os::unix::fs::MetadataExt;

    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    let path = Path::new(program);
    let mut checked: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(resolved) = std::fs::canonicalize(path) {
        checked.push(resolved.clone());
        if let Some(parent) = path.parent().and_then(|p| std::fs::canonicalize(p).ok()) {
            checked.push(parent);
        }
        if let Some(parent) = resolved.parent()
            && !checked.iter().any(|c| c == parent)
        {
            checked.push(parent.to_path_buf());
        }
    }
    let mut warnings = Vec::new();
    for (index, checked_path) in checked.iter().enumerate() {
        let Ok(meta) = std::fs::metadata(checked_path) else {
            continue;
        };
        let what = if index == 0 { "program" } else { "directory" };
        let shown = checked_path.display();
        if meta.uid() != uid && meta.uid() != 0 {
            warnings.push(format!(
                "warning: the password command {what} {shown} is owned by another user, who \
                 could change what runs"
            ));
        }
        if meta.mode() & 0o022 != 0 {
            warnings.push(format!(
                "warning: the password command {what} {shown} is writable by group or others, \
                 who could change what runs"
            ));
        }
    }
    warnings
}

/// Program permission checks are not implemented on this platform.
#[cfg(not(unix))]
pub fn program_permission_warnings(_program: &str) -> Vec<String> {
    Vec::new()
}

#[cfg(unix)]
fn parent_dirs(path: &Path) -> Result<Vec<std::path::PathBuf>, AppError> {
    let canon = |p: &Path| {
        std::fs::canonicalize(p)
            .map_err(|e| AppError::Config(format!("Cannot resolve {}: {e}", p.display())))
    };
    let literal = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let mut dirs = vec![canon(&literal)?];
    if let Some(resolved) = canon(path)?.parent()
        && !dirs.iter().any(|d| d == resolved)
    {
        dirs.push(resolved.to_path_buf());
    }
    Ok(dirs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env::consts::EXE_SUFFIX;
    use std::path::PathBuf;
    use std::time::Instant;

    const FAKE: &str = "not-a-real-password";

    #[test]
    fn resolve_program_uses_absolute_path_entries_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cwd = dir.path();
        let bin = cwd.join("bin");
        std::fs::create_dir(&bin).expect("mkdir");
        let tool = bin.join(format!("tool{EXE_SUFFIX}"));
        std::fs::write(&tool, "").expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        }
        let path_var =
            std::env::join_paths([Path::new("relative/bin"), &cwd.join("missing"), &bin])
                .expect("path");
        let resolve = |program: &str, path_var: Option<&OsStr>| {
            resolve_program(program, path_var, cwd).map(PathBuf::from)
        };
        assert_eq!(resolve("tool", Some(&path_var)).expect("on PATH"), tool);
        let absolute = format!("{}/bin/tool", cwd.display());
        assert_eq!(resolve(&absolute, None).expect("absolute"), tool);
        assert_eq!(resolve("bin/tool", None).expect("relative to cwd"), tool);
        let err = resolve("stalwart-mcp-no-such-program", Some(&path_var)).expect_err("missing");
        assert!(err.contains("not found on PATH"), "{err}");
        assert!(resolve("tool", None).is_err());
        // A bare name is never taken from the current directory.
        assert!(resolve_program("tool", None, &bin).is_err());
        assert!(resolve("", Some(&path_var)).is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let plain = dir.path().join("plain");
            std::fs::write(&plain, "").expect("write");
            std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o644))
                .expect("chmod");
            let err = resolve_program(plain.to_str().expect("utf8"), None, cwd)
                .expect_err("not executable");
            assert!(err.contains("not an executable file"), "{err}");
            let only_dir = std::ffi::OsString::from(dir.path());
            assert!(resolve_program("plain", Some(&only_dir), cwd).is_err());
        }
    }

    #[test]
    fn program_name_windows_rules() {
        let path = |p: &str| Ok(ProgramName::Path(p.to_string()));
        let bare = |p: &str| Ok(ProgramName::Bare(p.to_string()));
        let windows = |p: &str| program_name(p, true);
        assert_eq!(windows("pass"), bare("pass.exe"));
        assert_eq!(windows("pw.EXE"), bare("pw.EXE"));
        for program in [
            r"C:\x\pw.exe",
            "C:/Windows/System32/cmd.exe",
            r"bin\pw.exe",
            "bin/pw.exe",
            r".\pw.exe",
            r"\\server\share\pw.exe",
            r"\\?\C:\x\pw.exe",
        ] {
            assert_eq!(windows(program), path(program), "{program}");
        }
        assert_eq!(windows(r"C:\my.dir\pw"), path(r"C:\my.dir\pw.exe"));

        for program in ["C:pw.exe", "c:pw", r"C:bin\pw.exe", "C:"] {
            let err = windows(program).expect_err(program);
            assert!(err.contains("current directory of its drive"), "{err}");
        }
        for program in [
            "pw.bat:x.exe",
            "pw:x",
            "pw.exe:x.exe",
            r"bin\pw.bat:x.exe",
            r"C:\x\pw:x",
            r"\\server\share\pw:x.exe",
            r"\\?\C:\x\pw.bat:x.exe",
        ] {
            let err = windows(program).expect_err(program);
            assert!(err.contains("alternate data stream"), "{err}");
        }
        // Windows ignores trailing dots and spaces, so these name batch files too.
        for program in [
            "pw.bat",
            r"C:\x\pw.CMD",
            "pw.cmd.",
            "pw.bat ",
            "pw.exe ",
            "pw.ps1",
            "pw.",
            "..",
            r"C:\x\",
        ] {
            let err = windows(program).expect_err(program);
            assert!(err.contains("is not an .exe file"), "{err}");
        }
    }

    #[test]
    fn program_name_elsewhere_only_splits_on_slash() {
        for program in ["pass", "pw.bat", r"bin\pw", "C:pw.exe"] {
            let expected = ProgramName::Bare(program.to_string());
            assert_eq!(program_name(program, false), Ok(expected));
        }
        let expected = ProgramName::Path("bin/pw".to_string());
        assert_eq!(program_name("bin/pw", false), Ok(expected));
    }

    #[cfg(windows)]
    #[test]
    fn resolve_program_finds_exe_files_only_on_windows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cwd = dir.path();
        let bin = cwd.join("bin");
        std::fs::create_dir(&bin).expect("mkdir");
        for name in ["pw", "pw.bat", "pw.cmd", "pw.exe", "only.cmd"] {
            std::fs::write(bin.join(name), "").expect("write");
        }
        let exe = bin.join("pw.exe");
        let path_var = bin.as_os_str();
        let resolve =
            |program: &str| resolve_program(program, Some(path_var), cwd).map(PathBuf::from);
        let absolute = exe.to_str().expect("utf8").to_string();
        let no_extension = absolute.trim_end_matches(".exe").to_string();
        for program in [
            "pw",
            "pw.exe",
            r"bin\pw.exe",
            r"bin\pw",
            "bin/pw",
            &absolute,
            &no_extension,
        ] {
            let found = resolve(program).expect(program);
            assert!(found.is_absolute(), "{}", found.display());
            assert_eq!(found, exe, "{program}");
        }
        for program in ["only", "pw.bat", "only.cmd", r"bin\only", r".\pw.exe"] {
            assert!(resolve(program).is_err(), "{program}");
        }
    }

    /// A bare name in the config is looked up on `PATH`, and a batch file is
    /// refused before anything starts.
    #[cfg(windows)]
    #[tokio::test]
    async fn run_password_command_resolves_the_program_on_windows() {
        let argv = ["cmd", "/C", "echo", FAKE].map(String::from);
        let secret = run_password_command(&argv, Duration::from_secs(10))
            .await
            .expect("password");
        assert_eq!(secret.expose(), FAKE);

        let dir = tempfile::tempdir().expect("tempdir");
        let batch = dir.path().join("pw.bat");
        std::fs::write(&batch, "@echo x\r\n").expect("write");
        let argv = [batch.to_str().expect("utf8").to_string()];
        let err = run_password_command(&argv, Duration::from_secs(10))
            .await
            .expect_err("batch file");
        assert!(matches!(err, PasswordCommandError::Program(_)), "{err}");
    }

    /// Runs `body` with `/bin/sh <script>`, so the script itself is never exec'd
    /// (avoids "text file busy" races on Linux). The scripts need a POSIX shell;
    /// on Windows the `config` and `cli::account` tests run commands instead.
    #[cfg(unix)]
    async fn run_script(body: &str, timeout: Duration) -> Result<Secret, PasswordCommandError> {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("cmd.sh");
        std::fs::write(&path, body).expect("write script");
        let argv = vec!["/bin/sh".to_string(), path.to_string_lossy().into_owned()];
        run_password_command(&argv, timeout).await
    }

    #[cfg(unix)]
    async fn run(body: &str) -> Result<Secret, PasswordCommandError> {
        run_script(body, Duration::from_secs(10)).await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prints_a_password() {
        let secret = run(&format!("printf '%s' '{FAKE}'\n")).await.expect("ok");
        assert_eq!(secret.expose(), FAKE);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn strips_one_trailing_newline() {
        let secret = run(&format!("printf '%s\\n' '{FAKE}'\n"))
            .await
            .expect("ok");
        assert_eq!(secret.expose(), FAKE);
        let secret = run(&format!("printf '%s\\r\\n' '{FAKE}'\n"))
            .await
            .expect("ok");
        assert_eq!(secret.expose(), FAKE);
        let secret = run(&format!("printf '%s\\n\\n' '{FAKE}'\n"))
            .await
            .expect("ok");
        assert_eq!(secret.expose(), format!("{FAKE}\n"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn non_zero_exit_reports_status_and_first_stderr_line_only() {
        let err = run(&format!(
            "printf '%s' '{FAKE}'\nprintf 'item not found\\nsecond line\\n' >&2\nexit 3\n"
        ))
        .await
        .expect_err("fails");
        let msg = err.to_string();
        assert!(matches!(err, PasswordCommandError::Failed { .. }), "{msg}");
        assert!(msg.contains('3'), "{msg}");
        assert!(msg.contains("item not found"), "{msg}");
        assert!(!msg.contains("second line"), "{msg}");
        assert!(!msg.contains(FAKE), "{msg}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stderr_is_cleaned_and_capped() {
        let err = run("printf '\\033[31mred\\tx\\n' >&2\nexit 1\n")
            .await
            .expect_err("fails");
        let PasswordCommandError::Failed { stderr, .. } = &err else {
            panic!("unexpected {err}");
        };
        let stderr = stderr.as_deref().expect("stderr");
        assert!(!stderr.chars().any(char::is_control), "{stderr:?}");
        assert!(stderr.contains("red"), "{stderr:?}");

        let err = run("head -c 500 /dev/zero | tr '\\000' x >&2\nexit 1\n")
            .await
            .expect_err("fails");
        let PasswordCommandError::Failed { stderr, .. } = &err else {
            panic!("unexpected {err}");
        };
        assert_eq!(stderr.as_deref().map(|s| s.chars().count()), Some(200));

        let err = run("exit 2\n").await.expect_err("fails");
        assert!(
            matches!(err, PasswordCommandError::Failed { stderr: None, .. }),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_huge_output() {
        let err = run("head -c 1048576 /dev/zero | tr '\\000' a\n")
            .await
            .expect_err("too large");
        assert!(matches!(err, PasswordCommandError::TooLarge), "{err}");
    }

    #[tokio::test]
    async fn kills_a_command_past_the_timeout() {
        let started = Instant::now();
        #[cfg(not(windows))]
        let argv = ["/bin/sh", "-c", "exec sleep 30"];
        #[cfg(windows)]
        let argv = ["C:/Windows/System32/ping.exe", "-n", "30", "127.0.0.1"];
        let err = run_password_command(&argv.map(String::from), Duration::from_millis(300))
            .await
            .expect_err("timeout");
        assert!(matches!(err, PasswordCommandError::Timeout(_)), "{err}");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// True while a process with `pid` exists (signal 0 only probes).
    #[cfg(unix)]
    fn alive(pid: libc::pid_t) -> bool {
        // SAFETY: kill with signal 0 sends nothing.
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// Waits up to 3 s for `pid` to disappear.
    #[cfg(unix)]
    async fn gone(pid: libc::pid_t) -> bool {
        for _ in 0..30 {
            if !alive(pid) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_background_grandchild_holding_stdout_is_killed_at_the_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("pid");
        let started = Instant::now();
        let err = run_script(
            &format!("sleep 30 &\necho $! > '{}'\nexit 0\n", pid_file.display()),
            Duration::from_millis(500),
        )
        .await
        .expect_err("timeout");
        assert!(matches!(err, PasswordCommandError::Timeout(_)), "{err}");
        assert!(started.elapsed() < Duration::from_secs(3));
        let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .expect("pid file")
            .trim()
            .parse()
            .expect("pid");
        assert!(gone(pid).await, "the background sleep survived");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn refuses_empty_output() {
        let err = run("exit 0\n").await.expect_err("empty");
        assert!(matches!(err, PasswordCommandError::EmptyOutput), "{err}");
        let err = run("printf '\\n'\n").await.expect_err("empty");
        assert!(matches!(err, PasswordCommandError::EmptyOutput), "{err}");
    }

    #[tokio::test]
    async fn refuses_empty_argv_and_missing_program() {
        let err = run_password_command(&[], DEFAULT_COMMAND_TIMEOUT)
            .await
            .expect_err("empty");
        assert!(matches!(err, PasswordCommandError::EmptyArgv));
        let err = run_password_command(&[String::new()], DEFAULT_COMMAND_TIMEOUT)
            .await
            .expect_err("empty");
        assert!(matches!(err, PasswordCommandError::EmptyArgv));
        let err = run_password_command(
            &["/nonexistent/stalwart-mcp-test-program".to_string()],
            DEFAULT_COMMAND_TIMEOUT,
        )
        .await
        .expect_err("missing");
        // On Windows the lookup refuses it before anything is spawned.
        #[cfg(windows)]
        assert!(matches!(err, PasswordCommandError::Program(_)), "{err}");
        #[cfg(not(windows))]
        assert!(matches!(err, PasswordCommandError::Spawn(_)), "{err}");
    }

    #[test]
    fn secret_debug_is_redacted() {
        let secret = Secret::new(FAKE.to_string());
        let debug = format!("{secret:?} {:?}", Some(&secret));
        assert!(!debug.contains(FAKE), "{debug}");
        assert!(debug.contains("redacted"), "{debug}");
    }

    #[test]
    fn first_stderr_line_handles_crlf_and_blank() {
        assert_eq!(
            first_stderr_line(b"oops\r\nmore", &[]),
            Some("oops".to_string())
        );
        assert_eq!(first_stderr_line(b"   \n", &[]), None);
        assert_eq!(first_stderr_line(b"", &[]), None);
    }

    #[cfg(unix)]
    mod permissions {
        use super::super::check_config_permissions;
        use std::fs::{File, Permissions};
        use std::os::unix::fs::PermissionsExt;

        fn setup(dir_mode: u32, file_mode: u32) -> (tempfile::TempDir, std::path::PathBuf) {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("config.toml");
            std::fs::write(&path, "").expect("write");
            std::fs::set_permissions(&path, Permissions::from_mode(file_mode)).expect("chmod");
            std::fs::set_permissions(dir.path(), Permissions::from_mode(dir_mode))
                .expect("chmod dir");
            (dir, path)
        }

        #[test]
        fn accepts_owner_only_file_in_owner_only_dir() {
            let (_dir, path) = setup(0o700, 0o600);
            let file = File::open(&path).expect("open");
            check_config_permissions(&file, &path).expect("accepted");
        }

        #[test]
        fn refuses_group_writable_file() {
            let (_dir, path) = setup(0o700, 0o620);
            let file = File::open(&path).expect("open");
            let err = check_config_permissions(&file, &path)
                .expect_err("refused")
                .to_string();
            assert!(err.contains("chmod 600"), "{err}");
        }

        #[test]
        fn program_warnings_name_writable_files_and_dirs() {
            use super::super::program_permission_warnings;
            let dir = tempfile::tempdir().expect("tempdir");
            let bin = dir.path().join("bin");
            std::fs::create_dir(&bin).expect("mkdir");
            let program = bin.join("pw");
            std::fs::write(&program, "#!/bin/sh\n").expect("write");
            let program_str = program.to_str().expect("utf8");
            let canonical = |p: &std::path::Path| {
                std::fs::canonicalize(p)
                    .expect("canonical")
                    .display()
                    .to_string()
            };

            std::fs::set_permissions(&program, Permissions::from_mode(0o700)).expect("chmod");
            std::fs::set_permissions(&bin, Permissions::from_mode(0o700)).expect("chmod");
            assert!(program_permission_warnings(program_str).is_empty());

            std::fs::set_permissions(&program, Permissions::from_mode(0o722)).expect("chmod");
            let warnings = program_permission_warnings(program_str);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains(&canonical(&program)), "{warnings:?}");
            assert!(warnings[0].contains("writable by group or others"));

            std::fs::set_permissions(&program, Permissions::from_mode(0o700)).expect("chmod");
            std::fs::set_permissions(&bin, Permissions::from_mode(0o770)).expect("chmod");
            let warnings = program_permission_warnings(program_str);
            std::fs::set_permissions(&bin, Permissions::from_mode(0o700)).expect("chmod");
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(warnings[0].contains("directory"), "{warnings:?}");
            assert!(warnings[0].contains(&canonical(&bin)), "{warnings:?}");

            // A missing program yields no warning (the add checks existence).
            assert!(program_permission_warnings("/nonexistent/stalwart-mcp-x").is_empty());
        }

        #[test]
        fn refuses_group_writable_dir() {
            let (dir, path) = setup(0o770, 0o600);
            let file = File::open(&path).expect("open");
            let err = check_config_permissions(&file, &path)
                .expect_err("refused")
                .to_string();
            std::fs::set_permissions(dir.path(), Permissions::from_mode(0o700)).expect("chmod");
            assert!(err.contains("chmod 700"), "{err}");
        }
    }
}
