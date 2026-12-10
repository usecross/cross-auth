---
title: Session Methods
description: API reference for CrossAuth's session methods.
order: 2
section: API Reference
---

## CrossAuth Methods (FastAPI)

The FastAPI `CrossAuth` class provides these public methods for session
management. See [Session Authentication](/docs/session-authentication) for usage
examples. They are the supported way to create, read and end sessions. The
methods that sign a user in (`login`, `issue_session_token` and
`sign_in_with_id_token`) apply `user_can_authenticate`, two-factor
authentication and the `login` hooks.

### `CrossAuth(..., user_can_authenticate=...)`

`Callable[[User], bool | CrossAuthException]`, called with the user at every
login, once their credentials are verified, and on every use of a session. What
it answers decides what happens:

| Answer                         | At a login                    | On a use of a session |
| ------------------------------ | ----------------------------- | --------------------- |
| `True`                         | Signs in.                     | Uses the session.     |
| `False`                        | Raises `access_denied` (403). | Counts as no session. |
| Returns a `CrossAuthException` | Raises it.                    | Counts as no session. |
| Raises a `CrossAuthException`  | Raises it.                    | Raises it.            |

Cross-Auth's routes answer a raised error with its `error`, `error_description`
and `status_code`, except that `/token` answers 400 and browser sign-in for an
OAuth client redirects to the client. Any other exception it returns raises
`TypeError`. See
[Refuse Suspended or Deleted Users](/docs/session-authentication#refuse-suspended-or-deleted-users).

### `authenticate(email, password)`

Verifies email/password credentials with `password_hasher`. Returns the `User`
or `None`. Once the password matches, raises `CrossAuthException` for a user
`user_can_authenticate` refuses: `access_denied`, or the one it returns or
raises.

### `password_hasher`

The [password hasher](/docs/session-authentication#password-hashing) passed to
`CrossAuth`, or the default `BcryptPasswordHasher`. `authenticate`,
`change_password` and the password grant verify passwords with it, and
`change_password` hashes the new one with it. Hash the passwords you store
yourself with its `hash` method. A hasher with `verify_and_update`, such as
pwdlib's or passlib's, also upgrades outdated hashes as `authenticate` and the
password grant check them, when the accounts storage can replace them.

### `login(user_id, response=...)`

Creates a session and sets the session cookie directly on the provided FastAPI
`Response`. Raises `CrossAuthException` for a user `user_can_authenticate`
refuses, before the `login` hooks run: `access_denied`, or the one it returns or
raises.

### `issue_session_token(user_id, max_age=..., metadata=..., login_method=...)`

Creates a session and returns its bearer token with the session record, for
clients that send `Authorization: Bearer ...` instead of a cookie. No cookie is
set. `max_age` overrides the configured session lifetime. Raises
`CrossAuthException` as `login` does. See
[Bearer Tokens](/docs/session-authentication#bearer-tokens).

### `authenticate_session_token(token, db_session=...)`

Looks a session token up without a request. Returns an `AuthenticatedSession`
with the active `session` record and its `user`, or `None` when the token is
unknown, revoked or expired, or when `user_can_authenticate` refuses the user.
See
[Authenticate a Session Token](/docs/session-authentication#authenticate-a-session-token).

### `logout(request, response=...)`

Reads the session cookie from the request, revokes the session, and sets a
clear-cookie directive on the provided FastAPI `Response`.

### `before(event)`

Registers a typed hook that runs before a Cross-Auth lifecycle event.

### `after(event)`

Registers a typed hook that runs after a Cross-Auth lifecycle event succeeds.

### `get_current_user(request)`

A bound method usable as a FastAPI dependency. Resolves the current user from
the session cookie or `Authorization: Bearer ...` header. Returns `User | None`;
`None` also for a user `user_can_authenticate` refuses, with `False` or a
returned `CrossAuthException`; one it raises propagates.

### `require_current_user(request)`

A bound method usable as a FastAPI dependency. Same as `get_current_user` but
raises a 401 `HTTPException` if no user is found. Returns `User`.

### `list_sessions(user_id, ...)`

Lists session records for a user. Supports status filters, ordering, limits, and
cursors through the configured `SessionStorage`.

### `get_session(session_id, user_id=...)`

Returns one session record for the user, or `None` if the session does not exist
or belongs to a different user.

### `revoke_session(session_id, user_id=...)`

Revokes one session record owned by the user and returns whether it did. An
expired or already revoked session is left as it is.

### `revoke_other_sessions(user_id=..., keep_session_id=...)`

Revokes all of a user's active sessions except one session ID and returns the
number of revoked sessions.

### `revoke_all_sessions(user_id=...)`

Revokes all active sessions for a user and returns the number of revoked
sessions.

### `change_password(request, current_password=..., new_password=..., revoke_other_sessions=True)`

Changes the password of the user the request's session signs in, once
`current_password` matches (`None` only for a user without a password), and
returns the updated user. The accounts storage hashes the new password with
`password_hasher` and stores it. Then it revokes the user's other sessions,
keeping the request's own, unless `revoke_other_sessions` is `False`. Raises
`CrossAuthException`: `unauthorized` (401) without a session, `invalid_password`
(400) for a wrong current password, and `password_too_long` (400) from the
default bcrypt hasher for a password over 72 bytes. The accounts storage needs a
`set_password` method, as the SQLModel one has; without one it raises
`TypeError`. See
[Change a Password](/docs/session-authentication#change-a-password).

The three revoke methods run the
[`session.revoke` hooks](/docs/hooks#sessionrevoke) with `request` set to
`None`. Expired sessions keep their `expired` status and are not counted. With
two-factor authentication, `revoke_other_sessions`, `revoke_all_sessions` and
`change_password` (unless it is called with `revoke_other_sessions=False`) also
end the user's sign-ins that are waiting for their code (see
[Two-Factor Authentication](/docs/two-factor#revoking-sessions-ends-waiting-sign-ins)).

Session methods require `session_storage` to be configured. `auth.router` serves
the caller's own sessions over HTTP with the same storage; see
[List and Revoke Sessions](/docs/session-authentication#list-and-revoke-sessions).

### `get_device_authorization(user_code)`

Returns the pending device authorization request `user_code` belongs to, as a
`DeviceAuthorization` (`client_id`, `client_name`, `scope`, `ip`, `user_agent`,
`metadata`, `created_at`, `expires_at`), or `None` for an unknown or expired
code, one already approved or denied, and one whose client `get_client` no
longer returns. Case and separators in `user_code` are ignored.

### `approve_device_authorization(user_code, user_id=..., session_id=...)`

Approves the request for `user_id` and returns `True`, or returns `False` and
changes nothing in the cases `get_device_authorization` returns `None`. Of
concurrent approvals and denials only one returns `True`. `session_id` is the
session the user approves from: the approval ends with it, so the device's poll
gets `access_denied` once that session is revoked or expired. Pass `None` only
when Cross-Auth does not store that session. Raises `CrossAuthException` for a
`session_id` that is not an active session of the user, for a user
`user_can_authenticate` refuses, or from a
[`device.approve`](/docs/hooks#deviceapprove) before hook, and the request stays
pending. The session, or your `token_issuer`'s credential, is created when the
device's poll of `/token` collects the approval.

### `deny_device_authorization(user_code)`

Denies the request, so the poll that collects the denial gets `access_denied`.
Call it for a signed-in user, as you do the approval. Returns as
`approve_device_authorization` does.

### `start_device_authorization(request, client_id=..., scope=None)`

Starts a device authorization request, as `POST /device/code` does, for an
endpoint of your own that the device calls. `request` is the device's request:
its address and user agent are stored for the approval page, and the
[`device.code`](/docs/hooks#devicecode) hooks get it, without its body or form.
Returns a `DeviceAuthorizationResponse` (`device_code`, `user_code`,
`verification_uri`, `verification_uri_complete`, `expires_in`, `interval`).
Raises `CrossAuthException` and stores nothing for an empty `client_id`
(`invalid_request`), a client `get_client` does not return (`invalid_client`),
or a `device.code` before hook that raises.

### `redeem_device_code(request, client_id=..., device_code=...)`

Answers one poll of the device, as `/token` does for the device code grant, for
an endpoint of your own that the device polls. Once the user has approved, the
poll that collects the approval returns a `TokenResponse` with the
`access_token` and its `expires_in`. That poll creates the session, through the
[`token.device_code`](/docs/hooks#tokendevice-code) and `login` hooks, with the
address and user agent of `request`, or calls your `token_issuer`. Until then it
raises `DeviceCodeError`, from `cross_auth.exceptions`, whose `error` is
`authorization_pending`, `slow_down`, `access_denied`, `expired_token`,
`invalid_grant` or `invalid_client`, with the `error_description` `/token`
sends. A refusal that is not the grant's own is raised as the
`CrossAuthException` it is and ends the request: one from
`user_can_authenticate`, from a `token.device_code` or `login` before hook, or
`mfa_required` when your `requires_mfa` challenges device logins.
`DeviceCodeError` is a `CrossAuthException` too. What a `token.device_code`
after hook raises propagates as well, once the token is issued. See
[Serve the device's endpoints yourself](/docs/oauth#serve-the-devices-endpoints-yourself).

The device methods need `OAuthServer(device=DeviceGrant(...))` and raise
`RuntimeError` without it; see
[Device Authorization Grant](/docs/oauth#device-authorization-grant).
