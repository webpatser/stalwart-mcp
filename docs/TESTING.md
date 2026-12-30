# Testing

How stalwart-mcp is tested, how to run each layer locally, and what is not covered.

## What runs where

| Layer | Location | Needs a server | Runs in CI |
|-------|----------|----------------|------------|
| Unit tests | `src/` (`cargo test --locked`) | No | Yes, job `check` |
| Integration tests | `tests/integration_account.rs`, `tests/integration_mail.rs` (all `#[ignore]`) | Yes | Yes, job `integration` |
| End-to-end script | `scripts/e2e.py` | Yes | Yes, job `integration` (with `--send`) |

CI (`.github/workflows/ci.yml`) runs on every pull request and push to `main`. The `integration` job starts a throwaway Stalwart 1.4.0 in Docker with `scripts/ci-stalwart.sh`, runs the integration tests, then runs `scripts/e2e.py --send` against a debug build. Nothing in CI touches a real mail server.

## Unit tests

```bash
cargo test --locked
```

## Integration and end-to-end tests against a throwaway server

`scripts/ci-stalwart.sh` starts the pinned `stalwartlabs/stalwart` image on `http://127.0.0.1:8080` (override with `STALWART_PORT`), completes the bootstrap, creates the domain `example.org` with the users `test@example.org` and `inbox@example.org` (random passwords), seeds one message in the test Inbox and prints `export STALWART_TEST_*` lines. The send test delivers to `inbox@example.org` on the same server; nothing leaves the container. `start` also exports `STALWART_TEST_SEND_TO=inbox@example.org` and `STALWART_TEST_SPAM_TRAIN=1`, so a local run sends mail and trains the classifier on the throwaway server only. Docker is required.

Run it through `eval` so the variables are exported into your shell:

```bash
eval "$(scripts/ci-stalwart.sh start)"
cargo test --locked --no-fail-fast --test integration_account --test integration_mail -- --ignored --test-threads=1
cargo build --locked && python3 -I scripts/e2e.py --send --bin target/debug/stalwart-mcp
scripts/ci-stalwart.sh logs   # server log
scripts/ci-stalwart.sh stop   # remove the container and its data
```

Under GitHub Actions the script also appends the variables to `$GITHUB_ENV` and masks the passwords, which is why the workflow runs `start >/dev/null` instead of `eval`.

## Integration tests against your own server

Use a test account you can afford to touch. The tests clean up after themselves, but they write to the account.

```bash
export STALWART_TEST_URL="https://mail.example.com"
export STALWART_TEST_USER="user@example.com"
export STALWART_PASSWORD="your-password"
cargo test --locked -- --ignored --test-threads=1
```

The account tests (`tests/integration_account.rs`) create, disable and destroy one masked address, and set a disabled vacation response before putting the prior one back. They skip the vacation write when an auto-reply is active.

### Opt-in variables

| Variable | Effect |
|----------|--------|
| `STALWART_TEST_SEND_TO` | Enables `test_send_email`, which sends one real plain-text message per run to this address, checks that the copy lands in Sent without `$draft` and with the identity's address as From, then removes that copy. Keep the address in your environment, never in the repo. |
| `STALWART_TEST_SPAM_TRAIN=1` | Enables `test_spam_training` and `test_bulk_junk`, which feed the account's spam classifier. Each creates its own draft: the first trains it once through `x:SpamTrainingSample/set`, the second moves it into Junk and back through the `mail_bulk_junk` path (Stalwart stores a training sample on each move). Both then destroy exactly the samples they caused and the draft, and check the sample count is back. Destroying a sample does not undo training the classifier has already done. |

```bash
export STALWART_TEST_SEND_TO="someone-who-agreed@example.com"
cargo test --locked --test integration_mail test_send_email -- --ignored --nocapture
```

## End-to-end script

`scripts/e2e.py` drives an installed `stalwart-mcp` binary as an MCP client, over stdio and streamable HTTP, against a live Stalwart. It needs only the Python 3 standard library.

```bash
cargo install --path . --locked
python3 -I scripts/e2e.py        # with the STALWART_TEST_* variables set
```

It covers:

- the initialize handshake and version, tools, prompts and resources
- every read tool
- the draft lifecycle (flags, move, bulk read, both `mail_bulk_delete` modes)
- masked email create, disable and destroy
- a disabled vacation response with restore
- capability gates
- over HTTP: JWT required, tampered token and foreign Host refused, a read-only token refused on `mail_draft`, an account-restricted token refused another account, a forwarded request refused without a secret, and a body over 2 MB answered with 413

It removes what it creates (its draft, masked address, the disabled vacation response restored to the prior one, and the inactive Sieve script that write leaves behind), checks that nothing is left and prints a `CLEANUP` line per item. It skips the vacation write when an auto-reply is active and never trains the spam filter. Config files and logs go to a private temporary directory that is deleted at the end; output never contains the credentials, and email local parts are redacted.

During the run a secret-less instance listens on a loopback port with access to the test mailbox, so run it only on a single-user machine.

| Option | Effect |
|--------|--------|
| `--send` | Send one plain-text message to `STALWART_TEST_SEND_TO` and leave its Sent copy in place |
| `--bin <path>` | Binary to test (default `~/.cargo/bin/stalwart-mcp`) |
| `--port <n>` | HTTP test port (default 38766) |
| `--keep-logs` | Keep the temporary logs |

## Not covered

- Sieve activation: `sieve_put` with `activate: true` is never run live. The tests store scripts inactive only and never activate one.
- `scripts/e2e.py` never trains the spam filter, so the `spam_train` tool's success path is covered only by `test_spam_training` in the integration tests.
- An enabled vacation response (only a disabled one is written) and the masked address quota error.
- Calendar tools do not exist yet.

## Coverage history

CI has run the integration tests and the end-to-end script against a throwaway server, Stalwart 1.3.1 from `1.3.1-2`, 1.3.2 from `1.3.2-1` and 1.4.0 from `1.4.0-1`. Earlier rows record what was run by hand.

| Release | Stalwart | Coverage |
|---------|----------|----------|
| `1.4.0-2` | 1.4.0 | Unit, integration (18) and end-to-end (107 checks) tests in CI against a throwaway server. Bearer authentication: unit tests and a loopback stub, plus a read-only check by its contributor on Stalwart 1.3.2. |
| `1.4.0-1` | 1.4.0 | Unit, integration (18) and end-to-end (107 checks) tests in CI against a throwaway server. |
| `1.3.2-1` | 1.3.2 | Unit, integration (18) and end-to-end (107 checks) tests in CI against a throwaway server. |
| `1.3.1-3` | 1.3.1 | Unit, integration (18) and end-to-end (107 checks) tests in CI against a throwaway server. |
| `1.3.1-2` | 1.3.1 | Unit, integration (18) and end-to-end (107 checks) tests in CI against a throwaway server. |
| `1.3.1-1` | 1.3.1 | Unit tests (284); CI and release build on macOS, Linux and Windows. Live check: read-only `mail_list_folders`. |
| `1.3.0-2` | 1.3.0 | Unit tests; the fixes new in this release were not run against a live server. |
| `1.3.0-1` | 1.3.0 | Read-only calls live with the `1.2.4-2` binary (folders, recent, search, `mail_get` spam headers, sample and sender lists, `sieve_list` with `isManaged`, identities, quota, vacation get). Write calls, integration tests and e2e not run; unchanged upstream handlers checked by source comparison. |
| `1.2.4-1` | 1.2.4 | Live: `mail_get` spam headers, `spam_samples_list`, `spam_sender_add`/`list`, `sieve_list` managed flag, folder lookup by name and role. `spam_sender_remove`, `spam_samples_destroy` and Sieve activation not run live. |
| `1.1.1-4` | 1.1.1 | Live: `mail_bulk_junk` JMAP path passed (one training sample per move, cleaned up). `spam_train` reached the server but a plain user account was refused with `forbidden`; a successful run needs an account with the permission. |
| `1.1.1-2` | 1.1.1 | Every tool except `spam_train` and `mail_bulk_junk` run live, including `mail_send` and a draft from the identity's address. Not exercised: an enabled vacation response, the masked address quota error. |
| `1.1.1-1` | 1.1.1 | Integration tests live: session, mailboxes, listing, search, `mail_get`, drafts, both `mail_bulk_delete` modes, masked email, vacation get/set (disabled)/restore, `Quota/get`, `Identity/get`, `mail_send`. |
| `1.0.3-1` | 1.0.3 | HTTP transport, auth and the Sent/Drafts mailbox lookup against a live Stalwart. |
