# Changelog

## [Unreleased]

## [1.4.0-2] - 2026-12-30

Adds bearer authentication for JMAP, keeps secrets out of errors and logs, and refreshes dependencies. No tools were added or removed.

### Added
- An account can set `auth_method = "bearer"` to send its secret (for example a Stalwart API key) as an HTTP Bearer token on JMAP requests. The default stays `"basic"`. `account add` and `account edit` take `--auth-method`, and `account list` shows the method. All password sources work for tokens (#15, thanks @kabasm).
- With bearer authentication a warning is logged on stderr when the token belongs to another user than the configured `username` (compared without regard to case). It appears on `serve` and `account test`, and when `account add` or `account edit` checks the credentials. The connection is not refused, because an alias or login name can differ.

### Changed
- `STALWART_MCP_*` values are now always trimmed. Before, whitespace around a value stayed in some cases, for example when an unquoted value contained a comma, bracket or brace. If `STALWART_MCP_AUTH_SECRET` is such a value (say, with a trailing line break), tokens signed with the untrimmed secret stop working and must be created again. Whitespace inside double quotes is kept.
- Error messages for an invalid config name the key in a new format, for example `for key "auth" > "secret"`, and give the source on a separate line.
- The config file may use TOML 1.1 syntax, such as an inline table that spans several lines.

### Fixed
- Config errors no longer show values from the config file or from `STALWART_MCP_*` variables, which could include a password or `auth.secret`. A syntax error gives the file, line, column and cause without quoting the line. A type error gives the key, the type found and the type expected, with the file, line and column or the name of the variable.
- Log lines, error messages and `Debug` output leave out `auth.secret`, the arguments of a `password_command`, credentials inside an account `url`, an invalid `from` address, and a `password_env` value that is not an upper-case variable name. `account list` also leaves out credentials inside a `url`. When a `password_command` fails, its arguments of four or more characters are replaced by `<argument>` in the stderr line that is shown.
- The interactive password prompt refuses input that is not valid UTF-8, as `--password-stdin` already did. Before, invalid bytes were replaced by U+FFFD and the changed password could be stored.

### Dependencies
- `figment` 0.10 to 0.11. This removes 10 crates from the lockfile, including `pear` and second copies of `toml_edit` and `winnow`.
- `rpassword` 7 to 8. The password prompt behaves as before.
- Lockfile refresh, including `rmcp` 3.17.1, `tokio` 1.55.1, `thiserror` 2.0.27, `syn` 3.0.12, `data-encoding` 2.12.0, `bitflags` 2.13.3 and `proc-macro2` 1.0.113.

## [1.4.0-1] - 2026-12-28

Targets Stalwart 1.4.0. No tools were added or removed.

### Changed
- The CI job `integration` and `scripts/ci-stalwart.sh` use a pinned Stalwart 1.4.0 image.
- Drop support for macOS older than 26 (Tahoe) in the released binaries and the Homebrew cask: both now require macOS 26 or newer (before: macOS 11). The macOS binaries are built on macOS 26. Older macOS versions can build from source.

## [1.3.2-1] - 2026-12-27

Targets Stalwart 1.3.2 and refreshes dependencies. No tools were added or removed.

### Changed
- The CI job `integration` and `scripts/ci-stalwart.sh` use a pinned Stalwart 1.3.2 image.

### Dependencies
- `rmcp` 3.16 to 3.17.
- Lockfile refresh, including `tokio` 1.55.0, `thiserror` 2.0.24, `uuid` 1.30.0, `libc` 0.2.192, `rustix` 1.1.7, `cc` 1.16.0, `async-trait` 0.1.95 and `proc-macro2` 1.0.112.

## [1.3.1-3] - 2026-12-18

### Added
- The macOS binaries are signed with a developer certificate and notarized, so Gatekeeper no longer warns about them. Windows binaries stay unsigned.
- Homebrew cask for macOS (Apple silicon and Intel): `brew install --cask webpatser/tap/stalwart-mcp`, upgrade with `brew upgrade --cask stalwart-mcp`. The binary lands at `/opt/homebrew/bin/stalwart-mcp` on Apple silicon and `/usr/local/bin/stalwart-mcp` on Intel. Documentation: https://documentation.downsized.nl/stalwart-mcp

## [1.3.1-2] - 2026-12-18

### Added
- CI job `integration` runs the integration tests and `scripts/e2e.py --send` against a throwaway Stalwart 1.3.1 started in the job, on every pull request and push to `main`. `scripts/ci-stalwart.sh` starts and bootstraps that server and can be used locally with Docker. The vacation cleanup in `tests/integration_account.rs` and `scripts/e2e.py` now also accepts the server-managed `managed` script that Stalwart 1.2+ creates on the first vacation update.

### Changed
- Testing documentation moved out of the README into `docs/TESTING.md` (what runs where, how to run it, opt-in variables, gaps, coverage history). The README gains badges and a shorter Development section.
- Minimum supported Rust version raised from 1.89 to 1.100 (the current stable release). Building from source needs Rust 1.100 or newer; an older compiler stops with a clear error. The edition stays 2024, still the newest stable edition.
- Release builds use fat LTO, one codegen unit and stripped symbols. The macOS arm64 binary shrinks from 21.6 MiB to 12.2 MiB (about 44% smaller); panics still unwind, so a panic in one MCP session does not abort the server.
- `Cargo.toml` gains a `[lints.clippy]` section: unsafe blocks must carry a `// SAFETY:` comment, and `dbg!`, `todo!` and `unimplemented!` are flagged.

## [1.3.1-1] - 2026-12-18

Targets Stalwart 1.3.1. No API changes were needed for 1.3.1 and no tools were added or removed. This release adds an exact sending identity and an optional HTML body, refreshes every dependency to its latest version and bumps the GitHub Actions. The unit tests pass (284), and CI and the release build pass on macOS, Linux and Windows; the integration tests and `scripts/e2e.py` were not run; the only live check is read-only `mail_list_folders` against Stalwart 1.3.1.

### Added
- An account can set `from = "address"` in the config file to send and draft as that exact identity. Without it the identity matching `username` is used, falling back to the first identity as before. A configured address that matches none of the account's identities is refused, with no fallback (#5, thanks @danielmrdev).
- `mail_send` and `mail_draft` take an optional `html` body next to the plain text `body`, which stays required as the fallback. The HTML must be a well-formed fragment of at most 256 KiB without control characters (#6, thanks @danielmrdev).

### Changed
- Follow-ups to #5 and #6: a configured `from` that matches no identity now names the address in the error ("from address '...' matches none of the account's sending identities (see identity_list)") instead of the generic "No identity found for sending". The `mail_send` and `mail_draft` descriptions ask not to include remote images, tracking pixels, scripts, or links whose visible text differs from their target unless the user asked. The audit log lines of both tools record `html_bytes`, and the `html` size limit is checked at the tool layer with the same limit helper as the vacation tools.

### Fixed
- The JMAP test fixtures from #6 failed on macOS, where accepted connections inherit the listener's non-blocking mode; they are now set back to blocking.
- The `sieve_put` and `sieve_validate` descriptions now note that Stalwart 1.3.1+ refuses `:regex` patterns with look-around, back-references or atomic groups, so plain regexes should be used.

### Dependencies
- All direct dependencies are on their latest releases. Major bumps: `toml_edit` 0.22 to 0.25 (table positions are now `isize`; the comment- and format-preserving config editing behaves as before). Other updates: `rmcp` 3.11 to 3.16, `rand` 0.10.4 to 0.10.5.
- Lockfile refresh: `cc` 1.15.0, `hyper-rustls` 0.27.11, `jobserver` 0.1.36, `rustc-hash` 2.1.5.
- CI: `actions/checkout` v5 to v7. The release workflow's pinned actions were already on their latest releases.

## [1.3.0-2] - 2026-12-15

Security fixes and a dependency refresh on Stalwart 1.3.0. No tools were added or removed; `spam_samples_destroy`, `mail_move` and `mail_get` change behaviour as described below. The fixes are covered by unit tests and have not been run against a live server.

### Security
- `spam_samples_destroy` with `ids` no longer treats a sample without a reported owner as the account's own. Stalwart leaves out `accountId` for credentials without the `impersonate` permission, including tenant admins, who can still destroy other accounts' samples in their tenant. When the server accepts the `accountId` query filter (an admin credential), such an ID is destroyed only if the account's own query returns it; otherwise it is reported in `failed`. Plain users, for whom the server refuses the filter (`unsupportedFilter`) and enforces ownership itself, see no change. Any other query error destroys nothing.
- `mail_move` with an unknown folder no longer lists the account's folder names, which a token with only `mail:modify` could not read otherwise. `mail_list_recent` and `mail_search` still list them. The error log no longer contains folder names.
- `spam_headers_error` in `mail_get` passes on only a reason given by the mail server; any other failure reads "Upstream request failed", because the detail could contain the internal JMAP URL. The detail is still logged.
- Resource reads (`mail://{account}/folders`, `mail://{account}/messages/{id}`) no longer return the raw error text, which contained the internal JMAP URL when the mail server was unreachable. They now use the same error mapping as the tools: "Upstream request failed" for such failures, with the detail only in the log. An unknown account or message is now reported as resource not found instead of an internal error.
- The `mail_get` description no longer calls the topmost `spam_headers` the server's own: Stalwart adds them only in some cases and does not strip incoming ones, so all of them are described as untrusted. Header names are now capped at 128 bytes.

### Fixed
- The program of a password command is now looked up correctly on Windows, the first release with a Windows binary. Both `/` and `\` make a path, so `bin\pw.exe` is relative to the current directory instead of searched on `PATH`, and a name without an extension gets `.exe` (`pass` finds `pass.exe`, 1Password is found as `op.exe`). Only `.exe` files run: `.bat`, `.cmd` and other scripts are refused, because `cmd.exe` has no safe argument quoting, and so are drive-relative paths such as `C:pw.exe` and names of alternate data streams such as `pw.bat:x.exe`. Bare names are searched only in the absolute `PATH` entries, also for a `password_command` written by hand. macOS and Linux behave as before.
- `spam_samples_destroy` with `all: true` no longer counts a sample that vanished between query and destroy as failed, which could skip one of the account's samples while `complete` was true. `complete` is now true only when nothing failed.

### Dependencies
- Semver-compatible lockfile refresh. `serde`, `serde_core` and `serde_derive` 1.0.229 (a yanked release) are replaced by 1.0.230.
- Notable updates: `rmcp` 3.12.1 to 3.14.0, `rustls` 0.23.48 to 0.23.49, `aws-lc-rs` 1.19.0 to 1.20.0 (`aws-lc-sys` 0.47.0 to 0.48.0), `tokio` 1.54.1 to 1.54.2, `hyper-util` 0.1.21 to 0.1.22, `indexmap` 2.14.2 to 2.15.0, `chrono` 0.4.45 to 0.4.46.
- Since `rmcp` 3.13, a `tools/call` with an explicit `"arguments": null` is refused with `-32602` (invalid params). Omitting `arguments` still works.
- No longer in the lockfile: `combine`, `core-foundation` 0.9, `fs_extra`, `walkdir`, `same-file` and `winapi-util`.

## [1.3.0-1] - 2026-12-15

Targets Stalwart 1.3.0. Compatibility release: no tool, behaviour or dependency changes. The upstream code this package relies on was compared between Stalwart v1.2.4 and v1.3.0. The object-specific handlers for `x:SpamTrainingSample`, `x:SafeSender`, `x:BlockedSender` and `x:MaskedEmail`, sieve get and set, submission set and the spam header output are unchanged. The shared registry get/set code did change: creating an `x:MaskedEmail` now returns more properties, which this package ignores.

Verified live with the 1.2.4-2 binary against a Stalwart 1.3.0 server, read-only calls only: `mail_list_folders` (all configured accounts), `mail_list_recent`, `mail_search` (folder `Junk`, with snippets), `mail_get` (`spam_headers` present, on a message received before the upgrade), `spam_samples_list`, `spam_sender_list` (safe and blocked), `sieve_list` (`isManaged`), `identity_list`, `quota_get` (empty list) and `mail_vacation_get`. Write calls, the integration tests and `scripts/e2e.py` were not run against 1.3.0.

### Changed
- Version comments and docs now name Stalwart 1.3.0 as the tested version.
- `scripts/e2e.py` reports version `1.3.0-1`, and its expected tool list now includes the five spam tools (`spam_sender_list`, `spam_sender_add`, `spam_sender_remove`, `spam_samples_list`, `spam_samples_destroy`) that were missing from it.

## [1.2.4-2] - 2026-12-08

### Security
- Fixed RUSTSEC advisories in direct dependencies by raising the minimum versions: `serde_json` 1.0.157 (RUSTSEC-2026-0650, RUSTSEC-2026-0649, RUSTSEC-2026-0659) and `url` 2.5.9 (RUSTSEC-2026-0592).

### Dependencies
- Semver-compatible lockfile refresh, including `anyhow` 1.0.105, `clap` 4.6.10, `rmcp` 3.12.1, `jmap-client` 0.4.5 and `pin-project-lite` 0.2.19 (replacing a yanked release).

## [1.2.4-1] - 2026-12-08

Targets Stalwart 1.2.4. Object shapes were checked against the Stalwart v1.2.4 source; the new calls were verified live against Stalwart 1.2.4 (`mail_get` spam headers, `spam_samples_list`, `spam_sender_add` and `spam_sender_list`, the `sieve_list` managed flag, folder lookup by name and role).

### Added
- `mail_get` returns `spam_headers`: every `X-Spam-*` header of the message in message order (Stalwart 1.2 writes `X-Spam-Status`, `X-Spam-Result` with the rule tags and scores, `X-Spam-Score`, and `X-Spam-AI` when its AI classifier runs), with folded lines joined, at most 16 headers of at most 8 KiB each. They come from a second `Email/get` for the raw `headers` property, sent alongside the first. If that second request fails, `mail_get` still returns the message, with empty `spam_headers` and the reason in `spam_headers_error`.
- `spam_sender_list`, `spam_sender_add` and `spam_sender_remove` manage the account's safe and blocked sender lists (`x:SafeSender`, `x:BlockedSender`, Stalwart 1.2+). Entries are an address or a whole domain written as `@example.org`; wildcards, whitespace and entries without a dotted domain are refused before any network call. Removal takes explicit entry IDs only (at most 100).
- `spam_samples_list` pages through the account's own spam training samples (`x:SpamTrainingSample/query` and `/get`): spam or ham, sender, subject and expiry, never the blob id. `spam_samples_destroy` destroys explicit `ids` (at most 1000) or, only with `all: true`, every sample of the account, in batches of 250, and reports per-ID failures. This makes a per-account training reset possible from the MCP. Stalwart shows plain users only their own samples, but admin credentials (`impersonate` permission) reach every account's samples through an unfiltered query, `/get` and `/set`. The tools therefore filter every query on the configured account's `accountId` (falling back to an unfiltered query only when the server answers `unsupportedFilter`, as it does for plain users), and never destroy a sample whose `accountId` names another account. One `all: true` call stops after 200 rounds (50,000 samples); the result's `complete` is false when samples remain, and calling again continues.
- `sieve_list` marks the read-only script Stalwart 1.2 maintains for mail rules, the vacation response and the sender lists (`managed`) with `isManaged`.

### Fixed
- `mail_list_recent`, `mail_search` and `mail_move` resolve `folder` by mailbox id, then name, then role, so `folder: "Junk"` finds Stalwart's "Junk Mail". An unknown folder is now an error listing the known folders instead of being sent as a mailbox id, which Stalwart 1.2.4 rejects with `invalidArguments` ("Upstream request failed").

### Changed
- `sieve_put` refuses to replace the `managed` script and refuses the name `managed` for a new or renamed script, with a message pointing to `mail_vacation_set` and `spam_sender_add`, before anything is uploaded.
- `capabilities.spam_training` now gates every spam filter change: `spam_train`, `spam_sender_add`, `spam_sender_remove` and `spam_samples_destroy`. Listing needs no capability. The new list tools need the `mail:read` scope, the changes `mail:modify`.
- Texts no longer claim Stalwart v0.15/v0.16 requirements or a Bayes classifier: Stalwart 1.x trains an FTRL classifier from the stored samples, and it activates only once 100 spam and 100 ham samples exist (the `train_spam_filter` prompt says so). The `spam_train` description says to train only real spam.
- Removed the stale "Contacts tools" roadmap item (`contacts_search` exists).

## [1.1.1-5] - 2026-11-21

### Added
- Per-account `password_command`: an argv array run without a shell whose stdout is the password (stdin closed, at most 4 KiB, one trailing newline stripped, killed after 60 s). A failure names the account and carries the exit status plus at most the first stderr line, never the output. Use it or `password_env`, not both; with neither, `STALWART_PASSWORD` is read as before.
- The config is validated at load: duplicate account names, an empty `name`, `url` or `username`, an empty `password_command`, and a `default_account` that names no configured account are errors.
- `stalwart-mcp account add | list | edit <name> | remove <name> | test [name]` create and maintain the config file; they run without an existing config and honour `--config`. Password sources `env` (`--password-env`), `command` (`--password-command`, one flag per argument, program resolved to an absolute path at add time), `1password` and `keychain` (below). Missing values are prompted for on a terminal, otherwise the error names the flag; `--yes` skips confirmations. `add` checks the credentials in memory with a JMAP session fetch (`--no-verify` skips), writes the config (comments kept, atomic, 0600), then reads the password from the stored source once more; a failing check writes nothing. The first account becomes `default_account`, `--default` sets it, `edit --rename` keeps it pointing at the account, `remove` reports where it moved. `list` (and stable `list --json`) shows name, URL, username, password source (`env VAR`, `command <program>`, `1password`, `keychain`) and the default marker, never a secret or a command's arguments. `test` prints `ok` or the error per account and exits non-zero when any failed. New and renamed account names must match `[A-Za-z0-9_-]{1,64}`.
- Password source `1password` for `account add` and `edit`: detected when an `op` executable is on `PATH` or in `/opt/homebrew/bin` or `/usr/local/bin` and `op account list` shows an account. Reference an existing item with `--op-reference op://vault/item/field`, pick one interactively from the Login items whose URL host or title matches the mail host, or create a new Login item `stalwart-mcp <name>` in `--op-vault` from a typed password (`--password-stdin` reads it from stdin; the item template goes to `op` on stdin). The config stores `password_command = ["<absolute op path>", "read", "-n", "--account", "<account id>", "op://<vault id>/<item id>/password"]`, by ids so it survives renames and works from a client with a minimal `PATH`. Not yet tested against a real `op`.
- Password source `keychain` (macOS): the typed password is stored with `/usr/bin/security -i` (the command goes on stdin, never on a command line; no `-A`) under service `stalwart-mcp` and the account name, and the config stores `password_command = ["/usr/bin/security", "find-generic-password", "-s", "stalwart-mcp", "-a", "<name>", "-w"]`. An existing item is refused unless `--force`; passwords with a line break are refused.
- When the source is asked for on a terminal, the suggested default is 1Password when detected, else the Keychain on macOS, else `env`; without a terminal `--password-source` is required.
- A failure after a secret was stored (writing the config, the final read-back) deletes the 1Password item or Keychain item this run created again, and names it when that fails. An item overwritten with `--force` is not deleted.
- `account remove --delete-secret` deletes the Keychain item, located from the stored `password_command` (only when it has exactly the shape above), after the account is removed from the config; without the flag an interactive run asks. An item that another remaining account also reads is never deleted: `--delete-secret` is refused and the prompt is skipped. 1Password items are never deleted by `remove`. The printed hint for deleting an item by hand single-quotes the service and account for the shell.
- `account add` and `account edit` print a warning naming the path when the program of a written `password_command`, or its directory, belongs to another user (other than root) or is writable by group or others (Unix; a warning, not a refusal).
- `account edit --rename` of an account whose source is its own Keychain item moves the item to the new name (store, write, check, then delete the old item), so the item keeps matching the account.

### Changed
- All accounts connect concurrently at startup, so a slow password command does not delay the others. A failing account is still skipped with a warning. Without a usable `default_account` the first connected account in config order is the default.
- README: new "Connecting a client" section replaces the scattered client snippets (Claude Code, Claude Desktop, other stdio clients, HTTP with tokens); the examples no longer put the password in a client config file. It now starts from `stalwart-mcp account add` with a 1Password or Keychain source, so the client runs the binary directly; the wrapper script with an env file is the fallback.

### Security
- `accounts` can no longer be set or replaced through `STALWART_MCP_*` environment variables; they come from the config file bytes alone, whatever the variable's spelling (also with a space or tab after the prefix, mixed case or a nested key). The environment may only set keys under `server`, `capabilities`, `notifications` and `auth`; the README lists the overrides that work, and that keys with an underscore of their own (`default_account`, `server.allowed_hosts`, `capabilities.spam_training`, `capabilities.masked_email`, `notifications.ping_interval`) cannot be set from the environment, as before.
- On Unix a config containing a `password_command` is refused unless the file is owned by the current user and neither the file nor its directory is writable by group or others; the error names the fix (`chmod 600`). The check runs on the handle the file was read from, and a `password_command` without a config file is refused. Not checked on Windows.
- A password command, and every `op` or `security` call, runs in its own process group on Unix; on a timeout the whole group is killed, so a background process holding the output pipe cannot outlive it.
- A failing `security -i` (Keychain store) or `op item create`, both of which receive the password on stdin, is reported with its exit status only, without any stderr text.
- Passwords are held in a type whose `Debug` output is redacted.

## [1.1.1-4] - 2026-11-21

### Added
- Sieve filter tools (JMAP `SieveScript`, RFC 9661): `sieve_list`, `sieve_get` (source downloaded from the script's blob) and `sieve_validate` (server-side compile, no script stored; the source is uploaded as a temporary blob the server expires, so the tool is rate-limited), scope `mail:read`.
- `sieve_put` creates a script or replaces one by `id`, scope `mail:send` because a script can redirect mail. Behind the new `capabilities.sieve` (default false), checked before any request reaches the mail server, as are the 64 KiB script size cap and the name rules. The script is always validated first, is stored inactive unless `activate: true`, and the reserved name `vacation` is refused. Activation has never been run live; the live test stores its script inactive only.
- `contacts_search` (JMAP `ContactCard/query`, `ContactCard/get` and `AddressBook/get`, RFC 9610), scope `mail:read`, read-only: searches the account's contacts by text (the server matches whole words in name, email, organisation and other card fields) and returns per contact only the name, email addresses, organisations and address book names. Only `id`, `name`, `emails`, `organizations` and `addressBookIds` are requested from the server. Default 20 results, at most 50. Fails with a clear error when the session lacks `urn:ietf:params:jmap:contacts`.
- `mail_get_thread` (JMAP `Thread/get`, RFC 8621), scope `mail:read`: returns the conversation of a message as message summaries in the server's thread order, oldest first. Default 20 messages, at most 50; a longer thread returns the most recent ones plus an `omitted` count. An unknown message id is a not-found error.
- `mail_search` takes an optional `snippets` argument (default false). When true, `SearchSnippet/get` runs for the returned results and each gets a `snippet` with highlighted `subject` and `preview`; the server's `<mark>` tags are kept as returned. Without it the output is unchanged.
- Blob upload and download for the raw JMAP client; the session URLs must stay on the API URL's origin and redirects are not followed.
- Live tests for `spam_train` and `mail_bulk_junk` (`test_spam_training`, new `test_bulk_junk`), both opt-in with `STALWART_TEST_SPAM_TRAIN=1`. Each works on its own draft and destroys exactly the training samples it caused, found as new samples whose subject carries the run's unique token, then checks the sample count is back. `test_bulk_junk` needs this because Stalwart 1.1.1 stores a training sample on every move into Junk (spam) and out of it (ham). Destroying a sample does not undo training the classifier has already done.

### Fixed
- `spam_train` called `SpamTrainingSample/set`, which Stalwart 1.1.1 does not dispatch: its registry objects are only reachable under the `x:` prefix (`jmap-proto/src/request/method.rs` at `v1.1.1`). It now calls `x:SpamTrainingSample/set` with `urn:stalwart:jmap` in `using`.
- A method-level refusal of `spam_train` now reaches the MCP client with the server's reason instead of "Upstream request failed". On `forbidden` it adds that the account needs Stalwart's permission to create spam training samples (`sysSpamTrainingSampleCreate`), which a plain user account on Stalwart 1.1.1 does not have: the live run of `test_spam_training` was refused with exactly that error. A successful `spam_train` remains unproven live.

### Security
- `sieve_put` with an `id` now reads the target script before uploading anything: an unknown id is not found, the server-managed `vacation` script is refused (use `mail_vacation_set`), and replacing the active script, which changes live filtering immediately, is refused unless `activate: true`.
- Script names for `sieve_put` are at most 128 bytes and may not be `.` or `..` or contain `/` or control characters. Script downloads use the fixed name `script.sieve` instead of the server-provided one, and a session URL template value made only of dots is refused.
- Session upload and download URLs that carry a username or password are refused, in addition to the same-origin rule.

## [1.1.1-3] - 2026-11-21

### Security
- **Behaviour change:** JWT scopes and the `--account` restriction are now enforced (#3). Before, the claims were validated and then ignored, so any valid token could modify, send and reach every account. Every tool call and resource read is now checked at one point before it runs: read tools need `mail:read`; `mail_flag`, `mail_move`, `mail_draft`, `mail_bulk_read`, `mail_bulk_junk`, `mail_bulk_delete`, `mail_masked_create`, `mail_masked_disable` and `spam_train` need `mail:modify`; `mail_send` and `mail_vacation_set` need `mail:send`. Tokens created with the default `mail:read` lose write access; re-issue them with the scopes they need.
- A token restricted to an account may only name that account; a call without `account` runs against it, and `mail://accounts` lists only that account. Unknown tool names are refused.
- An HTTP request that reaches the MCP handler without an authorization context is refused (fail closed). The rule follows the transport the server instance was built for, not the shape of a request: a stdio server is unrestricted, and every instance the HTTP service creates requires an authorization context, so an HTTP request without one (or without its HTTP request data) is denied. Secret-less loopback HTTP stays unrestricted through the context the middleware inserts.
- `token create` rejects unknown scope strings; accepted are `mail:read`, `mail:modify`, `mail:send` and `*`.
- **Behaviour change:** `mail_bulk_delete` no longer destroys mail by default (#4). It now moves the emails to the Trash mailbox (resolved by its `trash` role, else a folder named "Trash") and reports how many the server actually moved; without a Trash mailbox it fails and deletes nothing. Permanent destruction needs the new `permanent: true` argument and the new `capabilities.delete = true` (default false); the capability is checked before any request reaches the mail server.
- Without `auth.secret`, a loopback HTTP request that carries any of `Forwarded`, `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Host`, `X-Forwarded-Proto`, `X-Forwarded-Port`, `Via`, `CF-Connecting-IP`, `True-Client-IP` or `X-Client-IP` (any value, any casing) is now rejected with 401 and a warning naming `auth.secret`: a request a reverse proxy forwarded is not a local client. A proxy that adds none of those headers is still trusted, so set `auth.secret` behind any proxy.
- `scripts/e2e.py` follows a redirect on its direct JMAP calls only to the same scheme, host and port as the configured server, so the Basic credential is never sent to another origin; any other redirect fails the run.

### Fixed
- Resource update notifications now name `mail://{account}/folders`, the declared resource, instead of `stalwart://inbox/{account}`, which matched nothing a client could subscribe to.
- The non-localhost warning at HTTP startup now also fires for an empty `auth.secret`.

### Changed
- Removed axum's `DefaultBodyLimit` layer, which never applied because no axum extractor reads the body. The 2 MB request limit is enforced by the MCP transport itself (413), now covered by a test.
- New `scripts/e2e.py`: an end-to-end MCP client for an installed binary against a live Stalwart. It sends no mail unless `--send` is given, cleans up what it creates, and reads all credentials from the environment.

## [1.1.1-2] - 2026-11-20

### Fixed
- `mail_send` uses the sending identity's address as From instead of the login name (a plain login name is not a valid From and does not match the identity the server submits as). It picks the identity whose address matches the account's username, else the first one.
- `mail_send` returns the id of the sent email in Sent, not the EmailSubmission id, and reports a rejected submission with the server's reason. A copy stored in Sent whose submission was rejected is removed again.
- `mail_draft` uses the same identity lookup as `mail_send`, so a draft's From is the identity's address (with its display name) instead of the plain login name.

## [1.1.1-1] - 2026-11-20

Tested against Stalwart 1.1.1.

### Added
- `mail_masked_list`, `mail_masked_create` and `mail_masked_disable`: Stalwart masked email addresses (`x:MaskedEmail/get` and `x:MaskedEmail/set` under `urn:stalwart:jmap`, Stalwart 1.1+). The server generates the address; a create may name a prefix, one of the account's domains, a description, the site it is for and an expiry. Disabling keeps the address.
- `mail_vacation_get` and `mail_vacation_set`: the RFC 8621 vacation response. A set replaces the whole response, so omitted fields are cleared.
- `quota_get` (`Quota/get`, RFC 9425) and `identity_list` (`Identity/get`).
- New capability flags `capabilities.masked_email` (create and disable masked addresses) and `capabilities.vacation` (change the vacation response, which makes the server send auto-replies). Both default to false; the list and get tools are always available.
- Server refusals from the new tools (for example the per-account masked address quota, `overQuota`) are passed to the client with the server's reason instead of a generic upstream error.
- `mail_vacation_set` refuses to enable an auto-reply without an end: `to_date` is required when `is_enabled` is true and must be in the future and at most 90 days ahead. Disabling needs no dates. The tool description now states that the server keeps replying after the session ends and that the reply must not contain private data.
- Input limits on the new tools: masked `description` 256 characters, `url` 2048, `for_domain` 255; vacation `subject` 998 characters, `text_body` and `html_body` 64 KiB each.

### Security
- The HTTP client for the new tools and for `spam_train` no longer follows redirects, so a 307 or 308 cannot re-post a JMAP request with its credentials to another host. It is built once per account instead of on every call.
- JMAP responses read by the new tools and `spam_train` are capped at 8 MB.
- The Authorization header copied from jmap-client is marked sensitive, and the raw JMAP and spam-filter clients print no headers in their `Debug` output.

### Changed
- The `mail_search` description notes that Stalwart indexes full text asynchronously, so very recent mail may not be found yet.

### Fixed
- `mail_draft` and `mail_send` now return the server's message id instead of a placeholder creation id.
- Rejected updates, moves and deletes are reported as errors, and the bulk tools return the number of messages the server actually changed.

## [1.0.3-1] - 2026-11-20

Versioning change: releases are now numbered `<stalwart version>-<mcp revision>`. The first three numbers are the Stalwart Mail Server release this build was tested against, and the number after the hyphen counts MCP-only releases on that Stalwart version (`1.0.3-1`, `1.0.3-2`, then `1.0.4-1` when Stalwart's API changes). This replaces the planned 0.3.0. Earlier releases (0.1.x and 0.2.0) keep their numbers.

### Changed
- The MCP server now reports this crate's name and version to clients; previously it reported rmcp's.
- `stalwart-mcp --version` prints the Cargo package version.
- **BREAKING:** `spam_train` now calls Stalwart v0.16's JMAP `SpamTrainingSample/set` method instead of the removed `/api/spam-filter/upload/*` REST endpoints. Training runs under the user's own account credentials.
- Removed `[admin_api]` config section and the `STALWART_ADMIN_PASSWORD` environment variable; no longer needed.
- `spam_train` no longer downloads raw email bodies locally; the server fetches each email's existing JMAP blob directly.
- HTTP mode refuses to start when `server.allowed_hosts` is set without `auth.secret`. This does not detect proxies: without a secret, a same-host reverse proxy that forwards a loopback Host is still trusted, so set `auth.secret` behind any proxy.
- Updated compatible dependencies, added `rust-version`, sorted the manifest, fixed the repository URL, and CI now builds with `--locked` and runs the tests.
- Upgraded `jsonwebtoken` to 12 (still on the `aws_lc_rs` backend); existing tokens stay valid, and `token create` now errors on an empty `auth.secret` instead of signing with an empty key.
- Upgraded `rmcp` to 3.11 and `axum` to 0.8; tool, prompt and resource definitions are unchanged, and the 2 MB request body cap now also applies inside the MCP transport.

### Compatibility
- Requires Stalwart v0.16.x or later for `spam_train`.
- All other tools remain compatible with v0.15.x and v0.16.x.

## [0.2.0] - 2026-04-15

### Added
- `mail_bulk_read` tool for bulk marking emails as read in a single JMAP request
- `mail_bulk_delete` tool for permanently deleting multiple emails in one JMAP request
- Rate limiter entries for all bulk operations and spam training

### Fixed
- Missing rate limiters for `mail_bulk_junk`, `mail_bulk_delete`, `mail_bulk_read`, and `spam_train`

## [0.1.0] - 2026-04-13

### Added
- JMAP mail client with multi-account support
- Read tools: `mail_list_folders`, `mail_list_recent`, `mail_search`, `mail_get`
- Write tools: `mail_flag`, `mail_move`, `mail_draft`, `mail_send`
- `mail_bulk_junk` tool for bulk marking emails as junk/notjunk
- `spam_train` tool for training Stalwart's Bayes classifier via admin API
- MCP Prompts: `triage_inbox`, `draft_reply`, `search_and_summarize`, `train_spam_filter`
- MCP Resources: accounts list, folder list, message content
- Real-time notifications via JMAP EventSource (SSE)
- Per-tool rate limiting with token bucket algorithm
- JWT authentication for remote HTTP connections
- Dual transport: stdio (local) and Streamable HTTP (remote)
- Structured audit logging with tracing
- Pagination support with offset parameter
