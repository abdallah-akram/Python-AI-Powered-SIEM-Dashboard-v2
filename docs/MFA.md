# Two-factor authentication (TOTP MFA) and step-up

Phase 8 adds optional-but-enforceable second-factor login for
dashboard accounts, plus step-up confirmation for sensitive
actions. It protects **dashboard logins only** — ingest keeps
using target API keys + HMAC, unchanged.

## Turning it on safely (read this first)

1. Set `SIEM_ENCRYPTION_KEY` (same key that encrypts
   notification-channel secrets; generate with
   `python -m siem_dashboard.cli notify-keygen`) and restart.
   Without it, enrolment is refused — the MFA secret is never
   stored in plaintext — and the MFA requirement is **not
   enforced** (nobody is locked out) until the key is set. The
   app logs a loud warning while that is the case.
2. Enrol your own Admin account first (Account security in the
   sidebar), save the recovery codes, and test a full
   logout/login with the authenticator code.
3. `SIEM_REQUIRE_MFA` defaults to `admin` (v4 Phase 5): once
   the encryption key is set, an Admin who has not enrolled is
   forced through enrolment after password success — never
   locked out. Set it explicitly to change that:
   - `off` — nobody is forced; voluntary enrolment still
     challenges at login.
   - `admin` (default) — Admins must enrol.
   - `admin_analyst` — Admins and Analysts must enrol.
     **Recommended** for a real deployment.
   - `all` — every role, including Viewers.
   An unrecognised value is a **startup/config error** (fail
   closed): the app refuses to start rather than silently turning
   the requirement off. Use `off` to disable deliberately.

A required user who has not enrolled is sent to enrolment right
after password success and can reach **only** the enrolment page
and logout until they finish. A user with MFA (required or
voluntary) must enter a code to complete every login. The
pending state grants no access to any page, API or stream, and
expires after `SIEM_MFA_PENDING_MINUTES` (default 10).

## Enrolment

Account security → **Start MFA enrolment**. Voluntary enrolment
asks for your **current password** first (forced enrolment after a
successful password login does not ask again). The secret and the
`otpauth://` setup URI are shown **once**:

- In any authenticator app, choose "enter a setup key" and type
  the secret, or paste the URI where the app accepts it.
- There is deliberately **no QR code**: rendering one would need
  a new dependency, and the manual secret/URI work everywhere.
- Confirm with the current 6-digit code. Only then does MFA
  activate; an unconfirmed enrolment expires in 15 minutes and
  grants nothing. Starting again issues a fresh secret and
  invalidates the previous pending one.
- On activation you get **10 single-use recovery codes, shown
  once**. Only salted hashes are stored.

The secret is stored only as Fernet ciphertext under
`SIEM_ENCRYPTION_KEY`. It is never written to the audit log, the
application log, or any page after the one-time display.

## Recovery codes: safekeeping

- Store them **offline** — a password manager entry or a printed
  copy in a safe place — never next to your password and never
  as a screenshot in the same phone as the authenticator.
- Each code works **exactly once** (at login, step-up, disable
  or regenerate). Using one does not disable MFA.
- Account security shows how many remain. Regenerate a fresh set
  before they run low: regeneration needs your password plus a
  fresh code, shows 10 new codes once, and invalidates every
  old code immediately.

## Step-up confirmation

Sensitive actions need a second-factor proof no older than
`SIEM_STEPUP_MINUTES` (default 10) when the acting user has MFA
enrolled. A login or enrolment proof counts as fresh. Gated
actions:

- target API-key create / rotate / revoke;
- user management (create, disable/enable, password reset,
  target assign/unassign, MFA reset);
- notification-channel create / test / delete (the actions that
  set or use channel secrets; enable/disable toggle is not
  gated);
- rule state changes (Enabled / Monitor / Disabled);
- asset confirm/edit and maintenance-window create/delete.

If the proof is stale you are sent to a confirmation page and
returned to where you were; **the original action is not
replayed** — repeat it after confirming. Users without MFA who
are not required to have it keep the pre-Phase-8 behaviour;
required users are forced to enrol before they can reach these
actions at all. Disabling MFA and regenerating recovery codes
always need **both** your password and a fresh code, every time.

## Brute-force and replay protection

- Failed code attempts are rate-limited per user **and** per
  source IP (`SIEM_MFA_MAX_ATTEMPTS`, default 5, per
  `SIEM_MFA_WINDOW_MINUTES`, default 15), persisted in the
  database so restarts do not reset the budget. While limited,
  even a correct code is refused with HTTP 429.
- A TOTP code can never be used twice: the accepted time-step
  must be strictly newer than the last accepted one, even inside
  the ±1-step clock-skew window. If you just used a code, wait
  for the next one.
- Password login rate limiting is unchanged.

## Lockout recovery (break-glass)

In order of preference:

1. **Recovery code** — sign in with one, then regenerate codes
   or disable/re-enrol.
2. **Another Admin** — Users page → **Reset MFA** beside the
   user. This removes their MFA, signs out all their sessions,
   is audited, and forces re-enrolment at next login if their
   role requires MFA. (An Admin cannot reset their own MFA this
   way; use Account security or the CLI.)
3. **Local shell (break-glass)** — for the only Admin losing
   both authenticator and recovery codes:

   ```bash
   python -m siem_dashboard.cli mfa-reset --username <name> --confirm
   ```

   Local shell access to the data directory only — anyone with
   that access could already read the database, so this adds no
   new trust. It is audited as `cli`. Without `--confirm` it
   refuses and changes nothing.

If `SIEM_ENCRYPTION_KEY` is lost or rotated, stored TOTP secrets
cannot be decrypted: the challenge page says so honestly,
recovery codes still work (they are hashes, not encrypted), and
after signing in with one you can disable MFA (password +
recovery code) and re-enrol once the correct key is restored.
Keep the key backed up with the same care as the database;
losing both the key and all recovery codes means Admin/CLI
reset.

## Configuration

| Variable | Meaning |
|---|---|
| `SIEM_REQUIRE_MFA` | `admin` (default) / `off` / `admin_analyst` (recommended) / `all`. Enforced only when `SIEM_ENCRYPTION_KEY` is set. Invalid values are a startup/config error (fail closed); they never silently disable the requirement. |
| `SIEM_ENCRYPTION_KEY` | Required for enrolment (shared with notification secrets). Set it **before** requiring MFA. |
| `SIEM_STEPUP_MINUTES` | How long a second-factor proof stays fresh for sensitive actions. Default `10`. |
| `SIEM_MFA_MAX_ATTEMPTS` / `SIEM_MFA_WINDOW_MINUTES` | Failed-code budget per user and per IP. Defaults `5` / `15`. |
| `SIEM_MFA_PENDING_MINUTES` | Pending login (password proven, code not yet) lifetime. Default `10`. |
| `SIEM_MFA_ISSUER` | Label shown in the authenticator app. Default `SIEM Dashboard`. |

## Honest limitations

- TOTP proves possession of the enrolled secret; it does not
  stop a real-time phishing proxy that relays codes, and it is
  not a hardware key. It still removes password-only account
  takeover, which is the realistic risk for a small dashboard.
- One authenticator per account. Enrolling a different device
  means disabling MFA first (password + code) and re-enrolling.
- Server and phone clocks must be roughly correct (±30 s is
  tolerated). A badly skewed phone clock will fail enrolment
  confirmation — fix the phone's automatic time setting.
- Sessions created before a user enrolled MFA in another browser
  are converted to a pending challenge on their next request;
  they do not silently keep password-only access.
- MFA state lives in the same SQLite database (additive tables
  `user_mfa`, `mfa_recovery_codes`, `mfa_attempts`); backups
  include it, and restoring an old backup restores the MFA state
  of that moment.
