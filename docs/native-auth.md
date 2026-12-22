# Native registration and login

On gateways advertising password support, registration uses a USB security key
and an independent account password. With your invite code in `INVITE_CODE`, run:

```sh
caution register --invite-code "$INVITE_CODE"
```

The account password is **not** your security-key PIN. Enter and confirm it in
hidden prompts before touching the key. Use 15-128 characters and avoid common
or compromised passwords. The server applies normalization and password policy.
Passwords are never trimmed by the CLI.

Password-enabled registration requires interactive stdin and stderr. After a
successful begin response, it refuses redirected input or stderr before touching
the key or submitting registration finish. There are no password command-line
arguments or environment variables. This avoids shell-history and process-list
exposure. Do not record your terminal while registering.

After registration, recovery codes are displayed once on the terminal's stderr,
never stdout, verbose diagnostics, or the CLI session config. Save them in a
password manager or another safe offline location, then type `saved` to continue.
Each recovery code requires your passkey as well. The codes remain in terminal
scrollback, so use a trusted private terminal and clear its scrollback afterwards.
The CLI does not copy codes to a clipboard or save a recovery file automatically.
If presentation fails, the account may already exist. Keep your account password,
log in again, and use the dashboard to regenerate codes if necessary.

After a successful begin response advertising password support, `caution login`
prompts for the account password before the key assertion. Leave it blank only
if your account has not enrolled in password authentication. The capability
header does not expose account enrollment, so the CLI cannot select the prompt
based on a username. Existing passkey-only accounts still send
no password when the prompt is blank. Noninteractive legacy login also sends no
password and does not wait for password input. Enrolled users must log in
interactively, or use `caution login --qr --username <name>` and complete
authentication on their other device. Older gateways without the capability
header keep their original passkey-only registration and login, with no
account-password prompt or field.

A failed password does not trigger an automatic retry of the assertion. Start a
new login after correcting the password or waiting for any account protection
limit. CLI recovery-code login and password-management commands are not included,
use the dashboard for these operations.

## SSH and PGP key changes

`caution ssh-keys add`, `ssh-keys remove`, `pgp-keys add`, and `pgp-keys remove`
check `GET /password/status` using the current live user session before starting
a native or QR signing challenge. Enrolled accounts receive a hidden account
password prompt. This is not the security-key PIN. The prompt requires terminal
stdin and stderr and refuses blank input. Key validation, duplicate checks and
key lookup still happen before this step where applicable. A key rejected
locally does not consume a signing challenge or password attempt.

The final key mutation alone carries `X-Account-Password`, standard Base64 of
the exact UTF-8 input, including spaces. The gateway handles NFC normalization.
Use HTTPS for the gateway. The password is not part of the signed body, body
hash, native challenge, QR approval data, URL, CLI arguments, environment, session
config, or verbose diagnostics. Effective URLs must retain the intended key
path, so fingerprint URL normalization cannot move the header to another route.
Password-bearing mutations never follow redirects or automatically retry. A
wrong password, expired session, backoff or other rejection requires starting
the command again with a fresh signature.

A status response with `enabled: false` preserves passkey-only behavior for
unenrolled accounts. HTTP 404 from the status endpoint preserves compatibility
with older gateways that do not implement it. All other status/authentication
failures, redirects, invalid JSON and missing/non-boolean `enabled` values stop
before password collection or signing. Organization access-token authentication
retains its existing behavior without a user-session preflight or account
password. The gateway continues to enforce token permissions.

Key listing, secret release, quorum approval, deployment and unrelated commands
never collect this password or receive this header. This does not add general
account-password handling to other account/security mutation commands.

Account prompts and these key prompts share a cooperative cancellation owner.
Typed Ctrl-C and external SIGINT cancel and join the input worker before the
command returns, restoring terminal echo/raw mode before exit or further work.
This also covers registration confirmation and recovery-code acknowledgement.

## Gateway integration contract

Native clients negotiate support using the successful begin response, before
collecting or sending a password. Both register begin and login begin must return
`X-Caution-Password-Factor: 1` to enable password entry. An absent header means a
legacy passkey-only gateway, so the CLI omits the password and does not prompt.
An unknown, malformed, or duplicate header fails before key touch, without
sending a password. The header advertises the protocol, not a user's enrollment.
Reverse proxies must preserve this header.

Clients then use these public JSON fields:

- `POST /auth/register/begin`: existing `invite_code` and `username` fields.
- `POST /auth/register/finish`: existing WebAuthn attestation fields plus the
  ceremony `session` and a required `password` string when support was advertised.
  The password field is omitted for legacy gateways.
- Successful register finish: existing `expires_at` and session cookie, plus
  `recovery_codes`, an array of strings. Only legacy passkey-only registration
  may omit the codes. If password support was advertised, missing or empty codes
  are an error even though the account may already exist.
- `POST /auth/login/begin`: unchanged `username` field, including blank usernames
  for discoverable login. Read the capability header, not an enrollment hint.
- `POST /auth/login/finish`: existing WebAuthn assertion fields plus the ceremony
  `session` and optional `password` string. An absent password preserves
  unenrolled authentication. Enrolled accounts must reject an absent or wrong
  password rather than create a session.
- Finish failures may be plain text, or JSON with an `error` code. The CLI maps
  `password_required`, `password_invalid`, `password_backoff`, `password_policy`,
  `password_proof_required`, and `password_unavailable` to actionable guidance.
  Other error bodies are preserved. Finish challenges are treated as single-use.

Ship this CLI support before making signup passwords mandatory on a gateway.
No gateway implementation source or private dependency is needed to build it.

## Testing

```sh
cargo test --locked --all-features
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo fmt --check
```

On Unix, exercise the production hidden-input code in a PTY after building tests:

```sh
cargo test --locked --all-features --lib --no-run --message-format=json > test-artifacts.json
python3 -c 'import json; print(next(x["executable"] for x in map(json.loads, open("test-artifacts.json")) if x.get("reason") == "compiler-artifact" and x.get("target", {}).get("name") == "cli" and x.get("executable")))'
# Pass the printed library test binary path:
python3 tests/password_auth_pty.py /path/to/cli-test-binary
python3 tests/key_password_pty.py /path/to/cli-test-binary
```

The account PTY harness checks confirmation, blank unenrolled login, mismatch,
typed Ctrl-C, real external SIGINT, EOF, no-echo behavior, terminal restoration,
stderr-only recovery display, and refusal of redirected registration, key
password input and recovery output. The key-command PTY harness drives all four
real command entry points against an in-process HTTP fixture, including native
challenge ordering, complete QR-signed requests, rejected-password non-replay,
and external-SIGINT cancellation before any challenge. It uses no external
services or USB hardware. Native final signatures still require qualification
with a real security key against the matching gateway.
