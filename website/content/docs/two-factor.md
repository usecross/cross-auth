---
title: Two-Factor Authentication
description:
  Ask for a code from an authenticator app at sign-in, with single-use recovery
  codes.
order: 5
section: Guides
---

## Overview

Cross-Auth's two-factor authentication (2FA) supports authenticator apps (TOTP,
RFC 6238: 6 digits, 30 seconds, SHA-1) and single-use recovery codes. It is off
until you configure it.

When a user has an authenticator, every sign-in issues nothing until they enter
a code: your password logins, the `/token` password grant, OAuth callbacks
(session and token flows) and `sign_in_with_id_token`. By default, device logins
are the exception (see
[Which sign-ins are challenged](#which-sign-ins-are-challenged)). Between the
two steps there is no session, only a short-lived _challenge_ in your secondary
storage.

For Django, see
[Two-factor authentication on Django](/docs/django#two-factor-authentication).

## Setup

```python
import os

from sqlalchemy import JSON, Column
from sqlmodel import Field, Session

from cross_auth.fastapi import CrossAuth
from cross_auth.storage.sqlmodel import (
    SQLModelMFAFactor,
    SQLModelMFAStorage,
    SQLModelRecoveryCode,
)


class MFAFactor(SQLModelMFAFactor, table=True):
    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id", index=True)
    data: dict = Field(default_factory=dict, sa_column=Column(JSON))


class RecoveryCode(SQLModelRecoveryCode, table=True):
    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="user.id", index=True)


auth = CrossAuth(
    ...,
    session_storage=session_storage,  # required with 2FA
    config={
        "mfa": {
            "issuer": "Acme",  # the name authenticator apps show
            "verify_url": "/login/2fa",  # your code page, for OAuth sign-ins
            "secret_keys": [os.environ["MFA_KEY"]],
        },
    },
    mfa_storage=SQLModelMFAStorage(
        MFAFactor, RecoveryCode, session_factory=lambda: Session(engine)
    ),
)
```

The factor table's `user_id` must be a foreign key to your user table:
`SQLModelMFAStorage` locks that user row so that two changes to one user's
factors and recovery codes run one after the other. Create both tables, with
your migrations, before you turn 2FA on. Any storage implementing the
`MFAStorage` protocol works; the SQLModel one is built in.

| Key                        | Default         | Meaning                                                                                                      |
| -------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------ |
| `issuer`                   | required        | Name shown in authenticator apps. It cannot contain `:`.                                                     |
| `verify_url`               | none            | Your page where a browser enters its code. OAuth callbacks redirect there. Required with providers.          |
| `secret_keys`              | —               | Keys that encrypt TOTP secrets (AES-GCM). The first encrypts, all decrypt: add a new key first to rotate.    |
| `encrypt`, `decrypt`       | —               | Your own functions instead of `secret_keys`, such as a KMS. `decrypt` returns `None` when it cannot decrypt. |
| `require_for_providers`    | `True`          | Whether provider sign-ins (Google, GitHub, Apple, ...) are challenged too.                                   |
| `requires_mfa`             | none            | Your own rule for [which sign-ins are challenged](#which-sign-ins-are-challenged). It then decides alone.    |
| `allow_unverified_email`   | `False`         | Allow users whose email is unverified to turn on 2FA.                                                        |
| `challenge_ttl`            | `300`           | Seconds a sign-in may wait for its code, at most `3600`.                                                     |
| `max_attempts`             | `5`             | Wrong codes one sign-in may try before it must start over.                                                   |
| `lockout_failures`         | `10`            | Wrong codes, across sign-ins, that lock the user's 2FA... Also the attempts `reauthenticate` allows.         |
| `lockout_seconds`          | `900`           | ...for this long, at most `2592000` (30 days).                                                               |
| `reauthentication_max_age` | `300`           | Seconds after a sign-in or `reauthenticate` during which 2FA settings may change, at most `86400`.           |
| `totp_tolerance`           | `1`             | Time steps accepted either side of now.                                                                      |
| `challenge_cookie`         | `mfa_challenge` | Cookie that carries a browser's challenge. HttpOnly.                                                         |

`verify_url` is required when you configure providers, since a provider sign-in
that needs a code is sent there: `CrossAuth` raises `ValueError` without it. The
exception is `require_for_providers=False` without a `requires_mfa` of your own,
which never challenges a provider sign-in.

### Rotating the encryption keys

Put the new key first in `secret_keys` and keep the old one after it. A secret
the old key encrypted is encrypted again with the new one the next time its
authenticator's code is accepted, so each authenticator moves over when it is
next used; a user with two moves them one at a time. Drop the old key only once
every process has the new key first and every authenticator has been used since:
a secret that no key decrypts stops working. Its user's correct codes then
answer `invalid_code` (their recovery codes still work), and each attempt logs a
warning on the `cross_auth._mfa` logger with the factor's and the user's ID. A
setup started under the old key needs it too: confirmed after the key is gone,
it answers `enrollment_not_found` and the user starts again. A setup lasts 10
minutes. Your own `encrypt` and `decrypt` rotate keys themselves.

### Which sign-ins are challenged

By default, every sign-in of a user who has a factor, except device logins: the
[device authorization grant](/docs/oauth#device-authorization-grant), or your
own `issue_session_token(..., login_method="device")`, for a device such as a
CLI that the user approves from a browser where they are signed in. The
approving session passed any second factor already, and the device has nowhere
to enter a code. Since the user proved who they are in that other session, the
device's own session never counts as a recent sign-in (see
[Turning 2FA on and off](#turning-2fa-on-and-off)): it changes 2FA settings only
after it calls `reauthenticate`. With `require_for_providers=False`, provider
sign-ins are not challenged either, and passwords still are. For any other rule
set `requires_mfa`, which then decides alone, for device logins too:

```python
def requires_mfa(user, login_method: str | None) -> bool:
    # Trust Google's 2FA and devices approved from a signed-in browser;
    # challenge everything else.
    if login_method in ("google", "device"):
        return False
    return auth.get_mfa_status_for(user.id).enabled


auth = CrossAuth(
    ...,
    config={
        "mfa": {
            "issuer": "Acme",
            "verify_url": "/login/2fa",
            "secret_keys": [os.environ["MFA_KEY"]],
            "requires_mfa": requires_mfa,
        },
    },
)
```

The device authorization grant cannot ask for a code: a rule that returns `True`
for a `"device"` login ends the device's poll with `mfa_required`.

Approving a device does not check how the approving session signed in. Sessions
from before the user turned 2FA on are revoked by default when they do (see
[Turning 2FA on and off](#turning-2fa-on-and-off)); if you keep them, or let
device sessions approve other devices, a
[`device.approve`](/docs/hooks#deviceapprove) before hook can refuse a
`session_record` whose `mfa_method` is `None`.

With 2FA on, a sign-in for a user your accounts storage does not return is
refused with `access_denied` (403): neither rule can be asked about them.

### Requiring 2FA

Return `True` for a user without a factor and their sign-in waits while they set
one up, so the rule is also how you require 2FA: for everyone, or for a role.
Nothing is issued until their authenticator's first code checks out.

```python
def requires_mfa(user, login_method: str | None) -> bool:
    return user.is_admin or auth.get_mfa_status_for(user.id).enabled
```

Such a sign-in raises `MFARequired` as any other does, with
`enrollment_required=True` and no `methods`. Its challenge stands in for the
session that turning 2FA on otherwise needs:

1. Start the enrollment: `POST /mfa/totp/enroll`, or
   `auth.start_totp_enrollment(request, challenge=...)`.
2. Confirm it with the authenticator's first code: `POST /mfa/totp/confirm`, or
   `auth.confirm_totp_enrollment(request, challenge=..., enrollment_id=..., code=...)`.
   Show the recovery codes it returns.
3. Finish the sign-in as you would with a code, without one: `POST /mfa/verify`,
   `complete_mfa_login()` or `complete_mfa_token_login()`. Before step 2 they
   answer `mfa_enrollment_required` (403).

The routes take the challenge from the body's `challenge`, or from the HttpOnly
challenge cookie that a provider sign-in sets. With the cookie they act for the
browser's newest sign-in: the waiting one, unless a session signed in after it
started. On your verify page, `auth.get_pending_mfa(request)` reads that cookie
and says what to draw: `methods` for a code form, `enrollment_required` for the
setup, and `enrolled` once only step 3 is left.

- The three steps share the sign-in's `challenge_ttl`, 5 minutes by default.
  When it runs out the user signs in again, and is asked for a code if step 2
  was done.
- Step 2 signs the user out of every session they have, as turning 2FA on from a
  session does: those signed in without a second factor. It does so then, not at
  step 3, so a user who leaves before finishing keeps none of them. The sign-in
  holds no session yet, so its `session.revoke` hooks get the scope `"all"`; a
  hook that refuses keeps the sessions, and the authenticator is stored either
  way. Pass `revoke_other_sessions=False` to `confirm_totp_enrollment` to keep
  them.
- The user needs a verified email, as when they turn 2FA on themselves; without
  one, step 1 answers `email_not_verified`. Their sign-in cannot finish until
  the email is verified, or `allow_unverified_email` is set.
- Confirming a user's first factor ends their other sign-ins that are waiting to
  set one up.
- `user_can_authenticate` is asked at steps 1 and 2 as well as when the sign-in
  finishes, so a user refused while it waits cannot turn 2FA on.
- The password grant has no page to set 2FA up on: `/token` answers
  `mfa_enrollment_required` (400) until the user has signed in from a browser.

## Turning 2FA on and off

All of these act on the request's signed-in user; the two enrollment calls also
act for a sign-in that must set up 2FA to finish (see
[Requiring 2FA](#requiring-2fa)). Enrolling, regenerating codes and removing a
factor need a recent sign-in (`reauthentication_max_age`); otherwise they raise
`reauthentication_required` (403) with the `methods` the user can confirm their
identity with. A device login's session is never a recent sign-in, since it was
approved from another session: it must `reauthenticate` first, with a password
or a code. `reauthenticate` checks a password with the
[`password_hasher`](/docs/session-authentication#password-hashing) that sign-in
uses, so an application with its own hasher needs nothing more for 2FA.

`reauthenticate` counts its attempts apart from sign-in, so that a signed-in
session cannot lock its user out of signing in: wrong codes there do not count
toward sign-in's lockout. Passwords and codes (TOTP and recovery codes) each
allow `lockout_failures` attempts in `lockout_seconds`, counted from the first;
past that it raises `mfa_locked` (429) without checking the proof. A correct
proof clears only its own count, so the right password does not start the codes
over. A code is still refused while sign-in is locked. The count is kept in the
secondary storage, with its [`increment`](/docs/storage#secondarystorage).

```python
auth.get_mfa_status(request)  # MFAStatus(enabled, factors, recovery_codes_remaining)
auth.reauthenticate(request, password=...)  # or code=..., or recovery_code=...
enrollment = auth.start_totp_enrollment(request, name="iPhone")
# Render enrollment.otpauth_uri as a QR code yourself; show enrollment.secret too.
confirmed = auth.confirm_totp_enrollment(
    request, enrollment_id=enrollment.enrollment_id, code="492039"
)
confirmed.recovery_codes  # 10 codes with the first factor, shown once; else None
auth.regenerate_recovery_codes(request)
auth.remove_mfa_factor(request, factor_id)  # the last one turns 2FA off
```

Confirming the first factor revokes the user's other sessions by default
(`revoke_other_sessions=False` keeps them). If a `session.revoke` hook refuses
or the revocation fails, the confirmation still returns its recovery codes and
the failure is logged. Enrolling needs a verified email (`email_not_verified`),
and a factor name has at most 255 characters.

The router mounts the same operations as JSON routes:

| Route                                  | Body                                                                           | Answer                                                         |
| -------------------------------------- | ------------------------------------------------------------------------------ | -------------------------------------------------------------- |
| `GET /mfa`                             | —                                                                              | `{"enabled", "factors", "recovery_codes_remaining"}`           |
| `POST /reauthenticate`                 | `{"password"}`, `{"code"}` or `{"recovery_code"}`                              | `{"authenticated_at", "expires_at"}`                           |
| `POST /mfa/totp/enroll`                | `{"name"}` (optional), optional `challenge`                                    | `{"enrollment_id", "secret", "otpauth_uri", "expires_at"}`     |
| `POST /mfa/totp/confirm`               | `{"enrollment_id", "code"}`, optional `challenge`                              | 201 `{"factor", "recovery_codes"}`                             |
| `POST /mfa/recovery-codes`             | —                                                                              | `{"recovery_codes"}`                                           |
| `POST /mfa/factors/{factor_id}/remove` | —                                                                              | the new status                                                 |
| `POST /mfa/verify`                     | `{"code"}` or `{"recovery_code"}`, neither after a setup; optional `challenge` | sign-in finished: 303 to `next`, or `{"redirect_to"}` for JSON |

`POST /mfa/verify` finishes the sign-ins a browser waits on: your `login()`,
provider sign-ins and OAuth clients' sign-ins. A bearer challenge finishes only
through `complete_mfa_token_login()`, and a password grant's only at `/token`;
posted here, they answer `invalid_challenge` without their code being checked.

As with the other routes, CSRF protection for cookie sessions is your job.

## Signing in

### Your password login

`auth.login()` raises `MFARequired` instead of setting a cookie. Show your code
form and finish with `complete_mfa_login`:

```python
from cross_auth.exceptions import CrossAuthException, MFARequired


@app.post("/login")
def login(request: Request, response: Response, form: LoginForm):
    user = auth.authenticate(form.email, form.password)
    if user is None:
        raise HTTPException(400)
    try:
        auth.login(str(user.id), response=response, login_method="password")
    except MFARequired as required:
        return {
            "mfa_required": True,
            "challenge": required.challenge,
            "methods": required.methods,
            # True: set 2FA up with the challenge first (see Requiring 2FA).
            "enrollment_required": required.enrollment_required,
        }
    return {"ok": True}


@app.post("/login/2fa")
def login_2fa(request: Request, response: Response, form: CodeForm):
    try:
        auth.complete_mfa_login(
            request,
            form.challenge,
            response=response,
            code=form.code,  # or None
            recovery_code=form.recovery_code,  # or None
        )
    except CrossAuthException as error:
        return JSONResponse({"error": error.error}, status_code=error.status_code)
    return {"ok": True}
```

Pass exactly one of `code` and `recovery_code`, or neither for a sign-in that
has set 2FA up. A wrong code costs one of the challenge's attempts.

### Bearer tokens

`issue_session_token()` and `sign_in_with_id_token()` raise `MFARequired` too.
The default rule does not challenge a device login
(`issue_session_token(..., login_method="device")`), but a `requires_mfa` of
your own may, so handle `MFARequired` there as well. Finish with
`auth.complete_mfa_token_login(challenge, code=...)`, which returns the token
and its session record.

### OAuth callbacks

A provider sign-in that needs a code sets the HttpOnly challenge cookie and
redirects to `verify_url`. Your page posts the code to `POST /mfa/verify`, which
sets the session cookie and redirects to the sign-in's `next` URL. For an OAuth
client's sign-in, the authorization code is created only after the code checks
out, so `/token` is unchanged. A `token_issuer` gets the method the sign-in
passed in `request.mfa_method`; one that calls `issue_session_token()` passes it
on as `mfa_method=`, or the user is asked for a code again (see
[Custom token issuers](/docs/oauth#custom-token-issuers)).

### The password grant

`/token` with `grant_type=password` answers
`403 {"error": "mfa_required", "mfa_token": ..., "methods": [...]}`. Finish with
`grant_type=urn:cross-auth:grant-type:mfa`, `client_id`, `mfa_token` and `otp`
(or `recovery_code`). For a user your `requires_mfa` asks 2FA of who has no
factor it answers `400 {"error": "mfa_enrollment_required"}`: they set one up by
signing in from a browser.

### Revoking sessions ends waiting sign-ins

A sign-in waiting for its code has passed the password (or provider) but holds
no session yet. Revoking the user's sessions ends it too, so the step a user
takes to lock out someone who knows their password also stops a sign-in that
person has already started:

- `change_password()`, unless `revoke_other_sessions=False`
- `revoke_all_sessions()` and `revoke_other_sessions()`
- `POST /sessions/revoke-others` and `POST /logout` with `{"scope": "all"}`

It does so also when the user has no other session, so call
`revoke_all_sessions()` after a password reset. The waiting sign-in then gets
`invalid_challenge`, as an expired one does (`invalid_grant` from `/token`), and
must start again; its code is not checked. A revocation that lands while a code
is being checked ends that sign-in too: the session or authorization code it
just stored is revoked, and it gets the same error. So does a sign-in that is
still finishing an hour after it started, the longest a challenge may live:
Cross-Auth keeps the record of a revocation only a minute longer than that. The
exception is what a [custom `token_issuer`](/docs/oauth#custom-token-issuers)
stored for that sign-in, which Cross-Auth does not track: the client still gets
the error and no token, but a session the issuer created with
`issue_session_token()` stays until it expires or is revoked. Revoking one
session (`revoke_session()`, `DELETE /sessions/{session_id}`) leaves waiting
sign-ins alone.

## Hooks

- `mfa.challenge` (after): a sign-in started waiting for a code, or, with no
  `methods`, to set 2FA up.
- `mfa.verify` (after): every code check, with `purpose`, `method`, `success`,
  `reason` and, for recovery codes, `recovery_codes_remaining`. If a hook raises
  for a sign-in's code that passed, the code stays spent and the sign-in keeps
  its second factor: it finishes on its next try without another code.
- `mfa.factor.create` and `mfa.factor.delete` (before can refuse; after).
- `mfa.recovery_codes.regenerate` (after).
- `AfterLoginEvent.mfa_method` and `SessionRecord.mfa_method` say which second
  factor a sign-in passed, or `None`.

## Security notes

- Recovery codes have 16 characters (about 79 bits), written in four groups, and
  work once. Only their SHA-256 hashes are stored, so they can be shown only
  when created. Dashes, spaces and capitals do not matter when one is entered.
- A TOTP code is never accepted twice: the last accepted time step is stored.
- 2FA is checked only after the password matched, so it never reveals whether an
  account has 2FA.
- Rate-limit `/mfa/verify`, `/reauthenticate` and your own code routes as you
  would your login route; the lockouts are a backstop.
