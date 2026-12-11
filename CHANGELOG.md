CHANGELOG
=========

0.70.1 - 2026-12-11
-------------------

A provider callback that matches no stored request now logs its `error` at info
level, whatever the error.

Anyone can send such a callback, with any `error` value. Before, every value but
`access_denied` was logged at error level, so one request was enough to raise an
error in an application's error tracking.

The answer is unchanged: a redirect to `default_next_url` that carries the
error. A callback that matches a stored request is unchanged too: it logs
`access_denied` at info level and any other error at error level.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#148](https://github.com/usecross/cross-auth/pull/148)

0.70.0 - 2026-12-11
-------------------

An application can now serve the device's side of the
[device authorization grant](https://auth.usecross.dev/docs/oauth#device-authorization-grant)
itself, at its own paths and with its own request and response bodies. Use it
when released clients already call endpoints of yours and cannot move to
`POST /device/code` and `/token`. Cross-Auth still keeps the state, runs the
checks and the hooks, and creates the session.

```python
from cross_auth.exceptions import CrossAuthException, DeviceCodeError


@app.post("/cli/login")
def start_cli_login(request: Request):
    started = auth.start_device_authorization(request, client_id="example-cli")
    return {"code": started.device_code, "user_code": started.user_code}


@app.post("/cli/login/token")
def poll_cli_login(request: Request, body: Poll):
    try:
        token = auth.redeem_device_code(
            request, client_id="example-cli", device_code=body.code
        )
    except DeviceCodeError as error:
        # The grant's own answer, such as authorization_pending.
        return JSONResponse({"status": error.error}, status_code=400)
    except CrossAuthException as error:
        # A refusal that ends the request: user_can_authenticate or a hook.
        return JSONResponse({"status": error.error}, status_code=error.status_code)
    return {"token": token.access_token}
```

- `auth.start_device_authorization(request, client_id=..., scope=None)` does
  what `POST /device/code` does: it checks the client, runs the `device.code`
  hooks with the device's request and stores the request. It returns a
  `DeviceAuthorizationResponse` with both codes, the verification URIs,
  `expires_in` and `interval`.
- `auth.redeem_device_code(request, client_id=..., device_code=...)` does what
  `/token` does for the device code grant. The poll that collects the approval
  creates the session, through the `token.device_code` and `login` hooks, and
  returns a `TokenResponse`. Until then it raises `DeviceCodeError`, from
  `cross_auth.exceptions`, with the `error` and `error_description` `/token`
  sends: `authorization_pending`, `slow_down`, `access_denied`, `expired_token`,
  `invalid_grant` or `invalid_client`. A refusal from `user_can_authenticate` or
  a hook is raised as the `CrossAuthException` it is; `DeviceCodeError` is one
  too.
- The routes now call the code these methods call, and both work on the same
  requests: one started at a route can be redeemed through the method.

The Django integration does not offer the grant yet.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#147](https://github.com/usecross/cross-auth/pull/147)

0.69.0 - 2026-12-10
-------------------

The OAuth server can now sign users in on CLIs and other input-constrained
clients with the OAuth 2.0 Device Authorization Grant
([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628)). The device shows a short
code, the user approves it on a page of your application, and the device polls
`/token` for its token. It is off until you pass `device` to `OAuthServer`:

```python
from cross_auth import DeviceGrant, OAuthClient, OAuthServer

clients = {
    "example-cli": OAuthClient(
        client_id="example-cli",
        client_name="Example CLI",
        redirect_uris=(),
    ),
}

oauth_server = OAuthServer(
    get_client=clients.get,
    device=DeviceGrant(verification_uri="https://example.com/device"),
)
```

- `POST /device/code` gives the device a device code and a user code such as
  `BCDF-GHJK`. `/token` accepts
  `grant_type=urn:ietf:params:oauth:grant-type:device_code` and answers
  `authorization_pending`, `slow_down`, `access_denied` or `expired_token` until
  the user decides.
- Your approval page looks the request up, then approves or denies it for the
  signed-in user: with `GET /device`, `POST /device/approve` and
  `POST /device/deny`, or with `auth.get_device_authorization()`,
  `auth.approve_device_authorization()` and `auth.deny_device_authorization()`.
- The session is created when the device polls, through the `login` hooks and
  with `login_method="device"`. `user_can_authenticate` is asked when the user
  approves and again then. With two-factor authentication, the default rule does
  not challenge the device: the approving session passed any second factor.
- An approval lasts only while the session that gave it is active: revoking the
  user's sessions also ends an approval the device has not collected.
  `auth.approve_device_authorization()` takes that session as `session_id`.
- New hooks: `device.code`, whose before hook can attach metadata the approval
  page reads back, `device.approve`, and `token.device_code`.
- `OAuthClient` gains an optional `client_name`. The authorization code and
  device grants store it on the sessions they create, and the approval page gets
  it from the lookup. `TokenIssueRequest.grant_type` can be `"device_code"`.
- The state lives in `SecondaryStorage`, under hashes of the codes, so there is
  nothing to migrate.

The Django integration does not offer the grant yet.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#131](https://github.com/usecross/cross-auth/pull/131)

0.68.0 - 2026-12-10
-------------------

`reauthenticate` now limits its attempts, and no longer counts toward sign-in's
lockout.

- **Wrong passwords are limited.** Before, `reauthenticate` checked a password
  as often as a signed-in session asked; only codes counted toward a lockout.
  Now passwords and codes (TOTP and recovery codes) each allow
  `lockout_failures` attempts (default 10) in `lockout_seconds` (default 900),
  counted from the first. Past that, `reauthenticate` and `POST /reauthenticate`
  answer `mfa_locked` (429) without checking the proof, and `mfa.verify` reports
  `reason="locked"`. A correct proof clears only its own count, so the right
  password does not start the codes over.
- **Confirming identity cannot lock sign-in.** Before, a wrong code at
  `reauthenticate` counted toward the lockout that blocks signing in, so a
  signed-in session could lock its user out of every new sign-in. Those attempts
  now have their own count. A code is still refused while sign-in is locked.

## Breaking change

`SecondaryStorage` has a new method, which the attempt counts need:

```python
def increment(self, key: str, ttl: int) -> int: ...
```

It adds one to a counter and returns the new count, atomically: two requests
counting at the same moment must get different counts. A missing or expired
counter starts at 1 and expires `ttl` seconds later; counting does not extend
it. `RedisStorage` and `DjangoSecondaryStorage` implement it. Add it to your own
secondary storage before upgrading if you use two-factor authentication; see
[the storage docs](https://auth.usecross.dev/docs/storage#secondarystorage).

This release was contributed by [@patrick91](https://github.com/patrick91) in [#146](https://github.com/usecross/cross-auth/pull/146)

0.67.0 - 2026-12-10
-------------------

**Breaking:** this release renames and removes parts of the public API. Update
your setup before upgrading if you pass `storage=`, `trusted_origins=` or
`requires_mfa=` to `CrossAuth` or `AuthRouter`, call `verify_mfa`, import hook
events from `cross_auth`, or import `get_current_user`, `get_current_session`,
`delete_session` or `hash_password` from the private modules.

## Breaking changes

| Before                                                              | Now                                                     |
| ------------------------------------------------------------------- | ------------------------------------------------------- |
| `CrossAuth(storage=...)`                                            | `CrossAuth(secondary_storage=...)`, as `AuthRouter` has |
| `CrossAuth(trusted_origins=...)`, `AuthRouter(trusted_origins=...)` | Removed. It was deprecated and had no effect            |
| `CrossAuth(requires_mfa=rule)`, also on `AuthRouter` and `Context`  | `config["mfa"]["requires_mfa"] = rule`                  |
| `auth.verify_mfa(challenge, ...)`                                   | `auth.complete_mfa_token_login(challenge, ...)`         |
| `from cross_auth import BeforeLoginEvent` (all 30 hook events)      | `from cross_auth.hooks import BeforeLoginEvent`         |
| `MFARequired.challenge` is `str \| None`                            | Always a `str`                                          |
| `MFARequired.revoked_marker`                                        | Removed. It was Cross Auth's own                        |
| `OAuth2Exception` is an `Exception`                                 | It is a `CrossAuthException` with status 400            |
| Four private functions in `cross_auth._session` and `_password`     | Removed, see "Removed private functions" below          |

There are no aliases: an old argument raises `TypeError`, and importing a hook
event from `cross_auth` raises `ImportError`.

`validate_pkce` now has a public home, `from cross_auth import validate_pkce`.
`OAuth2Provider.intercept_callback` and `finalize_redirect` are annotated with
`cross_web.Response`, so an override annotated with the private
`cross_auth.utils._response.Response` fails a type check: import `Response` from
`cross_web`.

- **`requires_mfa`.** The rule is a key of `config["mfa"]`, next to
  `require_for_providers`, which it replaces when set. `None` is the same as no
  key. A value that is not a function raises `ValueError`. Django is unchanged:
  `CROSS_AUTH["MFA"]["requires_mfa"]` was already there.
- **`MFARequired`.** Every `MFARequired` that `login`, `issue_session_token` and
  `sign_in_with_id_token` raise carries its challenge, so drop any
  `assert required.challenge is not None`. Its constructor now requires
  `challenge`. Inside Cross Auth, a sign-in that needs a second factor is first
  a private exception, which is also a `CrossAuthException` with the error
  `mfa_required` and status 401, so handlers of `CrossAuthException` answer as
  before. Application code that raises an `MFARequired` of its own inside a
  sign-in, such as a `login` before hook, no longer has a new challenge stored
  for it. The password grant on `/token` still stores one, whether a
  `token_issuer` or a hook raises it. `Context.issue_token`, which stores no
  challenge, raises the private exception where it raised an `MFARequired`
  without one.
- **`OAuth2Exception`.** `except CrossAuthException` now catches a provider
  failure too, for example an invalid `id_token` in `sign_in_with_id_token`. If
  you handle both in one `try`, put `except OAuth2Exception` first. The provider
  callback answers these as before. `str()`, `repr()` and `args` of one still
  show its description. One raised where Cross Auth handles only
  `CrossAuthException`, such as in a before hook, is now answered as that hook's
  refusal instead of propagating.
- **`verify_mfa`.** Only the method is renamed, to pair with
  `complete_mfa_login`. The `/mfa/verify` route and its `operation_id` are
  unchanged.

### Removed private functions

The functions in `cross_auth._session` and `cross_auth._password` are private,
and the documentation stopped describing them in the previous release. Four that
nothing in Cross Auth called are removed. Use the `CrossAuth` methods:

| Removed                             | Use                                              |
| ----------------------------------- | ------------------------------------------------ |
| `get_current_user(request, ...)`    | `auth.get_current_user(request)`                 |
| `get_current_session(request, ...)` | `auth.get_current_session(request)`              |
| `delete_session(...)`               | `auth.logout(...)` or `auth.revoke_session(...)` |
| `hash_password(password)`           | `auth.password_hasher.hash(password)`            |

`delete_session` took a session token. With only a token, look its session up
and revoke it:

```python
authenticated = auth.authenticate_session_token(token)
if authenticated is not None:
    auth.revoke_session(authenticated.session.id, user_id=authenticated.user.id)
```

## Documentation

- The docs name FastAPI and Django as the supported frameworks. They described
  the library as framework-agnostic, through functions that are now private.
- The Quick Start no longer defines its own `POST /logout`: the router already
  serves that path, so the example's handler was never reached.
- The package has a README, which is its description on PyPI.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#145](https://github.com/usecross/cross-auth/pull/145)

0.66.0 - 2026-12-10
-------------------

A cleanup of the library's internals. Its routes and views answer a valid
request with the same status and the same content as before. It removes about
300 lines of source, a third of its casts and most of its lint and type
suppressions.

`cross_auth` now exports the types its public signatures already used:
`AccountLinkingConfig`, `Config`, `SessionMetadata`, `UserCanAuthenticate`,
`PasswordStorage`, `SessionActivityStorage`, `TokenErrorResponse` and
`ValidatedUserInfo`. `ReadSessionStorage` is new: the protocol for an accounts
storage with `with_read_session`, which
`authenticate_session_token(..., db_session=...)` needs.
`cross_auth.storage.sqlmodel` declares `__all__`. `typing-extensions`, which the
package already imported, is now a declared dependency.

Changes you can observe:

- `str()` of a `CrossAuthException`, and of its subclasses, is its error code.
  It was the repr of the arguments, and empty for `MFARequired`.
- A provider's `build_authorization_url` receives `login_hint` on connect and
  link flows too (as `None`). An override already had to accept it for sign-in.
- An `AppleProvider` subclass that sets `scopes` gets those scopes. The
  authorization URL used a fixed `name email`.
- `OIDCProvider.issuer` is an instance attribute for type checkers, not a
  `ClassVar`.
- A JWKS key that carries private parameters is skipped, so its token is
  answered as `invalid_token`.
- An error that a provider's `trusts_email` or `allows_different_emails` raises
  while a link is finalized keeps its own status code. It was answered with 400.
- When a stored link record cannot be parsed, the log names the validation error
  types and no longer includes the record, which holds the provider code.
- The JSON body of the 403 `mfa_required` answer has the same keys and values,
  without spaces after separators.
- A storage is asked for `with_read_session` through the `ReadSessionStorage`
  protocol. One that offers it only through `__getattr__` is no longer found, as
  for the other storage protocols.
- `AfterMFAVerifyEvent.success` is always a bool after a password
  reauthentication. It carried whatever the password check returned.
- Django: a `CROSS_AUTH` setting that is not a dict raises
  `ImproperlyConfigured`, and so does a `create_user` that returns something
  other than a user. Both raised `TypeError` or `AttributeError`.
- Django: the storage classes type their id parameters as `object`, not `Any`,
  so an override that narrows one fails a type check.
- Django: `cross_auth.django.views.DjangoLogin` no longer takes a `bridge`
  argument.

The docs no longer say hooks may be async, they document `mfa_method`,
`login_method` and `store_ip`, and the custom provider page's examples match the
provider API.

The docs also no longer describe the functions in `cross_auth._session` and
`cross_auth._password`. They still import, but they are private and may change
without notice. Use the `CrossAuth` methods:

| Function                                 | Use                                                   |
| ---------------------------------------- | ----------------------------------------------------- |
| `create_session(...)`                    | `auth.login(...)` or `auth.issue_session_token(...)`  |
| `get_session(token, storage)`            | `auth.authenticate_session_token(token)`              |
| `get_current_user(request, ...)`         | `auth.get_current_user(request)`                      |
| `get_current_session(request, ...)`      | `auth.get_current_session(request)`                   |
| `delete_session(...)`                    | `auth.logout(...)` or `auth.revoke_session(...)`      |
| `hash_password(password)`                | `auth.password_hasher.hash(password)`                 |
| `authenticate(email, password, storage)` | `auth.authenticate(email, password)`                  |
| The cookie helpers                       | None: `auth.login` and `auth.logout` set and clear it |

This release was contributed by [@patrick91](https://github.com/patrick91) in [#144](https://github.com/usecross/cross-auth/pull/144)

0.65.0 - 2026-12-09
-------------------

Two-factor authentication: authenticator apps (TOTP) and single-use recovery
codes, for FastAPI, SQLModel storage and Django. It is off until you configure
`config["mfa"]` with an `mfa_storage` (or `CROSS_AUTH["MFA"]` on Django).

When a user has an authenticator, no sign-in issues a credential until they
enter a code: password logins, the password grant, OAuth callbacks and
`sign_in_with_id_token`. Provider sign-ins are challenged too unless you set
`require_for_providers` to `False`; `requires_mfa` replaces the rule. The
default rule does not challenge device logins (`login_method="device"`), which a
user approves from a browser where they are already signed in. Their sessions
never count as a recent sign-in: they must `reauthenticate` before they enroll,
regenerate recovery codes or remove a factor. With 2FA on, a `login` before hook
that renames a `"device"` login raises `ValueError`.

- `CrossAuth` gains `start_totp_enrollment`, `confirm_totp_enrollment`,
  `regenerate_recovery_codes`, `remove_mfa_factor`, `reauthenticate`,
  `get_mfa_status`, `complete_mfa_login` and `verify_mfa`; the router mounts
  `/mfa`, `/mfa/totp/enroll`, `/mfa/totp/confirm`, `/mfa/recovery-codes`,
  `/mfa/factors/{id}/remove`, `/mfa/verify` and `/reauthenticate`.
- With 2FA on, `login()`, `issue_session_token()` and `sign_in_with_id_token()`
  raise `MFARequired` for a user who needs a code.
- A `requires_mfa` that returns `True` for a user without a factor requires 2FA
  of them: their sign-in raises `MFARequired` with `enrollment_required`, sets
  an authenticator up with its challenge (`/mfa/totp/enroll` and
  `/mfa/totp/confirm`, or `start_totp_enrollment(challenge=...)` and
  `confirm_totp_enrollment(challenge=...)`), which signs the user out of their
  other sessions unless a `session.revoke` hook refuses, then finishes without a
  code. `get_pending_mfa()` tells a verify page which step is next; Django's
  verify page does all of them. The user needs a verified email unless
  `allow_unverified_email` is set, and the password grant answers
  `mfa_enrollment_required`.
- `challenge_ttl` is at most 3600 seconds, `reauthentication_max_age` at most
  86400 and `lockout_seconds` at most 30 days; a larger value raises
  `ValueError`. So do an `issuer` with a `:` and, with providers, a missing
  `verify_url` (unless `require_for_providers` is `False` and you pass no
  `requires_mfa`).
- With 2FA on, a sign-in for a user the accounts storage does not return is
  refused with `access_denied`.
- TOTP secrets are encrypted with the first of `secret_keys`. One an older key
  encrypted moves to the first when its code is next accepted; one no key reads
  logs a warning. Recovery codes have 16 characters.
- Once the code checks out, every sign-in asks `user_can_authenticate` again, so
  a user refused while their sign-in waited is refused then, with the refusal
  the rule returns or raises.
- `reauthenticate(password=...)` checks the password with `CrossAuth`'s
  `password_hasher`, as sign-in does; Django checks it with `check_password()`.
- Revoking a user's sessions also ends their sign-ins that are waiting for a
  code, which then answer `invalid_challenge` (`invalid_grant` from `/token`):
  `change_password()` (unless called with `revoke_other_sessions=False`),
  `revoke_all_sessions()`, `revoke_other_sessions()`,
  `POST /sessions/revoke-others`, `POST /logout` with `{"scope": "all"}`, and
  Django's `revoke_other_sessions()`. Revoking one session does not.
- SQLModel: `SQLModelMFAFactor`, `SQLModelRecoveryCode` and
  `SQLModelMFAStorage`, whose factor table's `user_id` must be a foreign key to
  your user table; `SQLModelSession` gains `mfa_method`. Before you deploy, add
  the nullable `mfa_method` column to every existing session table, even with
  MFA off: session reads select it.
- Django: migration `0005_mfa` (run `migrate`), `cross_auth.django.mfa` with
  `MFAMiddleware`, the verify page (or your own, with `MFA["verify_url"]` and
  `get_pending_mfa`) and the JSON views, new signals, checks `E006` and `E008`,
  and `cross_auth.django.test.login_with_mfa`. With MFA on,
  `cross_auth.django.sessions` is required and Django's `update_last_login`
  waits for the second factor. A login that waits for its code ends the session
  its user was already signed in to. `W001` now only warns about other MFA apps.
- `BrowserLogin.login`, `SessionStorage.create`, `BeforeLoginEvent` and
  `AfterLoginEvent` gain `mfa_method`. Custom session storages need the new
  argument only when 2FA is on.
- `TokenIssueRequest` gains `mfa_method`, the second factor the sign-in passed,
  and `issue_session_token()` takes it: a `token_issuer` that issues sessions
  with `issue_session_token()` passes `mfa_method=request.mfa_method`, so a
  sign-in that entered its code is not asked again.
- `AfterTokenPasswordEvent` replaces `request` with `scope`, so the event no
  longer carries the password; it now also runs for password grants finished
  through 2FA.
- Custom `MFAStorage` implementations: `create_factor` takes
  `recovery_code_hashes` and returns `(factor, first)`, `delete_factor` returns
  how many factors are left (`None` if none was deleted) and removes the
  recovery codes with the last one, and `replace_recovery_codes` returns `False`
  without a factor. Each runs under a per-user lock, as do `record_failure`,
  `lock`, `reset_failures`, `claim_totp_step` and `use_recovery_code`; take it
  before any factor or recovery-code row. `claim_totp_step` takes `data`, the
  factor's new data to store in the same write. The new `on_commit` delivers the
  2FA after hooks once the change is committed. `MFAStorage`, `MFAFactor` and
  `MFAConfig` are importable from `cross_auth`.
- With the password grant on, the `/token` schema documents the MFA grant and
  its 403 and 429 answers. The MFA grant is refused once `password_grant` is
  off.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#128](https://github.com/usecross/cross-auth/pull/128)

Additional contributors: [@ampagent](https://github.com/ampagent)

0.64.0 - 2026-12-08
-------------------

SQLModel user tables can redeclare `email` with their own type, such as a
required `str`, including through another base class, without ty, pyright or
mypy reporting an incompatible override. `SQLModelUser.email` is still a
nullable, indexed column at runtime; type checkers now see it as `Any`, like
`id`, so a table that keeps the inherited column has an untyped `email` unless
it redeclares it.

Provider endpoints are typed as instance attributes, matching how
`GitHubProvider` and `GoogleProvider` accept custom endpoints:
`authorization_endpoint`, `token_endpoint` and `user_info_endpoint` on
`OAuth2Provider`, and `jwks_uri` and `jwks_cache_key` on `OIDCProvider`.
Subclasses that set them with a plain assignment are unaffected; a subclass that
annotates one as `ClassVar[...]` should drop the annotation.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#139](https://github.com/usecross/cross-auth/pull/139)

0.63.2 - 2026-11-30
-------------------

Apple sign-in no longer answers a server error when the id_token has invalid
claims, such as an unknown `real_user_status`. The callback now answers the
`invalid_token` OAuth error, like other malformed provider responses.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#137](https://github.com/usecross/cross-auth/pull/137)

0.63.1 - 2026-11-30
-------------------

A provider sign-in now asks `user_can_authenticate` before it updates an
identity the user already has. Before, browser sign-in stored the provider's new
tokens, user info and email on that identity, and ran the
`social_account.update` hooks, and only then asked. `sign_in_with_id_token` and
`resolve_id_token_user` updated the user info and email and ran the hooks the
same way. A user refused at that check now keeps their identity as it was, as
auto-linking and linking already did for a new identity.

The user is checked again once the update hooks have run, so a hook can still
refuse them. A refusal there comes after the update, which stays stored, as
before. With `user_can_authenticate`, an allowed sign-in with an existing
identity now loads and checks the user twice.

Apps without `user_can_authenticate` see no change. The Django integration
always checks Django's own rule, `is_active`, so an inactive Django user's
identity is no longer updated either.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#136](https://github.com/usecross/cross-auth/pull/136)

0.63.0 - 2026-11-27
-------------------

Password checks now upgrade outdated password hashes. With a password hasher
that has `verify_and_update`, as pwdlib's `PasswordHash` and passlib's
`CryptContext` do, `auth.authenticate()` and the OAuth password grant store a
new hash for a matching password whose hash is outdated, so users move to the
hasher's current scheme and settings as they sign in:

```python
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher

auth = CrossAuth(
    ...,
    # New hashes use argon2; bcrypt hashes are replaced as users sign in.
    password_hasher=PasswordHash((Argon2Hasher(), BcryptHasher())),
)
```

The accounts storage replaces the hash through a new `replace_password_hash`
method, which the SQLModel adapter has. It writes only if the user still has the
hash that was checked, so a password changed in the meantime keeps its own. A
storage without the method, or a hasher without `verify_and_update`, leaves
hashes as they are. An upgrade that fails never refuses a matching password.

When several instances serve your app, switch schemes in two deploys, as the
Password Hashing docs describe: first a hasher that verifies both schemes but
still hashes with the old one, then the new scheme. Sign-ins now write hashes in
the hasher's preferred scheme, which an instance still on the old hasher cannot
verify.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#134](https://github.com/usecross/cross-auth/pull/134)

0.62.0 - 2026-11-26
-------------------

`user_can_authenticate` can now say why it refuses a user. Return a
`CrossAuthException` instead of `False`, and a sign-in answers with that error
in place of the generic `access_denied` ("Sign-in is not allowed"), while a use
of a session treats it like `False`: the session counts as no session, it is not
extended, and nothing is raised.

```python
from cross_auth.exceptions import CrossAuthException


def user_can_authenticate(user: User) -> bool | CrossAuthException:
    if user.suspended_at is not None:
        return CrossAuthException(
            "account_suspended",
            "This account is suspended. Contact support.",
            status_code=403,
        )
    return True
```

- Every sign-in answers with the returned error as it answers a raised one:
  browser sign-in, connecting and linking with `allow_login`, the OAuth client's
  redirect, `/token` (as a 400 OAuth error), `authenticate()`, `login()`,
  `issue_session_token()`, `sign_in_with_id_token()` and
  `resolve_id_token_user()`.
- Raising a `CrossAuthException` from `user_can_authenticate` works as before:
  it propagates from every check, on each use of a session too.
- Returning any other exception, such as FastAPI's `HTTPException`, raises
  `TypeError` instead of letting the user in.
- A provider sign-in that auto-links a new identity to an existing user found by
  email now checks the user before it attaches the identity, so a refused user
  gains no new way to sign in. The `oauth.id_token` after hooks no longer run
  for a refused user.
- Other `CrossAuthException`s raised while browser sign-in finds or creates the
  user, for example by a `user.create` or `social_account.create` before hook,
  now answer with their own `status_code` instead of always 400.

Apps that suspend or soft-delete accounts should keep those users visible to the
accounts storage and refuse them in `user_can_authenticate`. A SQLModel
`filter_user_query` that hides them breaks sign-in: their provider identity
answers `server_error`, and their email can sign up a second user. The docs no
longer suggest `filter_user_query` for soft deletes. See "Soft-Deleted Users" in
the session authentication guide.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#132](https://github.com/usecross/cross-auth/pull/132)

0.61.0 - 2026-11-26
-------------------

Cross-Auth can now verify and hash passwords with any password hasher, not only
bcrypt, so apps that store argon2 or other hashes can use `auth.authenticate()`,
`auth.change_password()` and the password grant. Pass `password_hasher` to
`CrossAuth`, or to `AuthRouter`:

```python
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher
from pwdlib.hashers.bcrypt import BcryptHasher

auth = CrossAuth(
    providers=providers,
    storage=storage,
    accounts_storage=accounts_storage,
    session_storage=session_storage,
    # New hashes are argon2; the bcrypt hashes users have keep verifying.
    password_hasher=PasswordHash((Argon2Hasher(), BcryptHasher())),
)
```

With several instances, switch in two deploys: first a hasher that verifies both
schemes but still writes the old one, then the new scheme first. Otherwise
instances still on the old hasher can't read the new hashes.

- A hasher has `hash(password) -> str` and `verify(password, hash) -> bool`, the
  new `cross_auth.PasswordHasher` protocol. pwdlib's `PasswordHash` and
  passlib's `CryptContext` fit as they are.
- The default, the new `cross_auth.BcryptPasswordHasher`, behaves as before: it
  verifies the first 72 bytes of a password and refuses to hash a longer one
  with `password_too_long`.
- A stored hash the hasher can't read never matches: whatever `verify` raises
  counts as a wrong password. Cross-Auth logs the error's type on the
  `cross_auth._password` logger, as a warning once per hasher and error type and
  then at debug level.
- Unknown users, users without a password and users whose hash can't be read
  each verify a dummy hash, which the hasher makes once from a random
  64-character ASCII password, so each check costs one verification. That evens
  out timing for hashes of the hasher's current scheme and cost, not across
  schemes or costs: an account with an older hash verifies in that hash's time
  until it's rehashed, and Cross-Auth doesn't rehash on sign-in.
- `verify` should return `False` only for a wrong password, and raise for a hash
  it can't read before doing the work, as bcrypt, pwdlib and passlib do. `hash`
  must accept the dummy password, or every check raises `RuntimeError`.
- `auth.password_hasher` is the hasher in use. Hash the passwords you store
  yourself, such as at signup, with `auth.password_hasher.hash(password)`.
- `cross_auth._password.authenticate()` takes `password_hasher=` too.

`PasswordStorage.set_password` now receives the hasher as a required keyword,
`set_password(user_id, password, *, password_hasher)`, and stores
`password_hasher.hash(password)`. `change_password` passes its own, so the hash
it stores is always one its checks read. Custom accounts storages with a
`set_password` method need the new parameter; without it `change_password`
raises `TypeError`. Code that calls the SQLModel storage's `set_password` itself
passes `password_hasher=auth.password_hasher`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#130](https://github.com/usecross/cross-auth/pull/130)

0.60.0 - 2026-11-20
-------------------

The Django integration can now keep the tokens a provider issues at sign-in, as
the SQLModel storage does. It is off by default. Turn it on with
`CROSS_AUTH["PROVIDER_TOKENS"]`, giving the dotted paths of your own `encrypt`
and `decrypt` functions: Cross Auth stores tokens only encrypted, and your
project keeps the key.

```python
CROSS_AUTH = {
    "PROVIDER_TOKENS": {
        "encrypt": "myproject.tokens.encrypt",
        "decrypt": "myproject.tokens.decrypt",
    },
}
```

- `SocialAccount` gains `encrypted_access_token`, `encrypted_refresh_token`,
  `access_token_expires_at`, `refresh_token_expires_at` and `scope`, in
  migration `0004_social_account_tokens`. Run `migrate`.
- `SocialAccount.access_token` and `refresh_token` return the decrypted tokens.
  They return `None` when the setting is off, when nothing is stored, or when
  `decrypt` returns `None`, for example after a key change.
- Each sign-in, and each link of an identity the user already has, replaces its
  tokens, their expiry times and the granted scope.
- With the setting off, a write to an identity clears any tokens it holds.

Cross Auth does not refresh expired tokens; send the user through the link view
for a fresh one. See "Provider tokens" in the Django guide.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#125](https://github.com/usecross/cross-auth/pull/125)

Additional contributors: [@ampagent](https://github.com/ampagent)

0.59.0 - 2026-11-20
-------------------

In the Django integration, a session that signed a user in now keeps its row
when it ends before it expires, as sessions do in the FastAPI integration. This
applies with `SESSION_ENGINE = "cross_auth.django.sessions"`.

- A logout, `revoke_session`, `revoke_other_sessions`, and Django ending a
  session after a password change no longer delete the session's row. The row
  gets a `revoked_at` time, its session data is emptied, and it stays until it
  would have expired. `clearsessions` then deletes it. An anonymous session that
  ends is deleted, as before.
- The session store treats a revoked row as gone: its cookie loads nothing, and
  a request that still holds the session cannot save it back or move it to a new
  key.
- `DjangoSessionStorage` lists and revokes signed-in browser sessions together
  with bearer tokens. So the OAuth server's `POST logout` with
  `{"scope": "all"}` now ends the user's browser sessions as well as their
  tokens, including a browser session of the sender's own. Without that scope it
  still ends only the request's token.
- `revoke_session` ends the request's own session by its ID before it logs out,
  so a key change by a concurrent request can no longer keep it signed in.
- With `CROSS_AUTH["SESSION_STORE_IP"]` off, a session that ends loses its
  stored IP.

There is no migration: 0.58.0 added the `revoked_at` column.

Upgrade all workers together. A worker on an earlier version does not check
`revoked_at`, so during a rolling deployment a session that a new worker revoked
still works on old workers until they stop, and old workers delete rows instead
of keeping them.

If your own code queries `cross_auth.django.models.Session`, filter on
`revoked_at__isnull=True` to get the sessions that are still signed in.

The Django guide has a new section, "After a password change": Django ends the
user's other browser sessions itself, and their bearer tokens stay until you
call `revoke_other_sessions`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#123](https://github.com/usecross/cross-auth/pull/123)

0.58.0 - 2026-11-20
-------------------

The Django integration now has the OAuth server: your SPA and native clients can
sign users in with a provider and get a bearer token. It is off until you set
`CROSS_AUTH["OAUTH_SERVER"]`:

```python
CROSS_AUTH = {
    "PROVIDERS": [...],
    "OAUTH_SERVER": {
        # Returns the cross_auth.OAuthClient with a client ID, or None.
        "get_client": "core.clients.get_client",
        # Optional. By default a token lasts a day, however much it is used.
        "token_max_age": 30 * 24 * 60 * 60,
        "token_update_age": 24 * 60 * 60,
    },
}
```

`cross_auth.django.urls` then serves three more views:

- `GET <provider>/authorize` starts a client's sign-in, with PKCE, and ends at
  the client's redirect URI with a one-time code.
- `POST token` exchanges that code for a bearer token.
- `POST logout` revokes the request's bearer token, or every bearer token of its
  user with `{"scope": "all"}`.

Check a token in your API views with
`cross_auth.django.tokens.authenticate_bearer(request)`, which returns the user
and the token's session, or `None`.

Run `migrate` after upgrading. `cross_auth.django.models.Session` gets five
columns: `updated_at`, and `token_hash`, `client_id`, `client_name` and
`revoked_at` for the sessions of bearer tokens, which are kept in that table
through the new `DjangoSessionStorage`. Only a token's hash is stored, and
nothing fills `client_name` yet. The migration is needed whether or not you use
the OAuth server.

With `SESSION_ENGINE = "cross_auth.django.sessions"`:

- `list_sessions` also lists the user's bearer tokens, and `SessionInfo` has a
  new field, `client_id`, which is `None` for a browser session.
- `revoke_session` and `revoke_other_sessions` also revoke bearer tokens. A
  revoked token keeps its row, with `revoked_at` set, until it would have
  expired; a revoked browser session is still deleted.
- `clearsessions` also deletes expired tokens.

The OAuth server does not need that engine. It needs `USE_TZ = True`, and a
database router must send `Session` and your user model to the same database.
With `CROSS_AUTH["SESSION_STORE_IP"]` off, a token's session stores no IP, and
one issued earlier loses its IP the next time the token is used.

Signals:

- `before_authorization`, `authorization_started` and `before_callback` have a
  third `flow`, `"authorize"`, for a client's sign-in.
- `before_login` and `after_login` are also sent by the token view, when a
  client exchanges its code.
- A `PermissionDenied` from a `before_*` receiver, or from your `CREATE_USER`
  factory, during a client's sign-in goes to the client as `access_denied`
  instead of Django's 403 page: at its redirect URI from the authorize view and
  the callback, and as JSON from the token and logout views. Refuse a token in
  `before_login`; `after_login` runs once the token is stored.
- `before_session_revoke` and `session_revoked` are also sent by the logout
  view, with `scope` `"one"` or the new `"all"`.

Not in the Django integration yet: connecting another provider from a signed-in
client, session routes over JSON, and custom token issuers. The deprecated
password grant is not offered.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#122](https://github.com/usecross/cross-auth/pull/122)

0.57.0 - 2026-11-16
-------------------

The Django integration's `CROSS_AUTH["SESSION_ACTIVITY_INTERVAL"]` now defaults
to 300 seconds, like core's `activity_interval`, instead of 60. A session's
`last_activity` is then updated at most once every five minutes unless the
session is saved. Set it to `60` to keep the previous interval.

Cross-Auth no longer catches errors that a session storage's `record_activity`
raises: the storage keeps recording best-effort itself. The SQLModel session
storage catches SQLAlchemy's errors, logs a warning on the
`cross_auth.storage.sqlmodel` logger instead of `cross_auth._session`, and the
request keeps its session, as before. A custom session storage with
`record_activity` should catch its own database errors, log them and return
`None`; anything else it raises now fails the request.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#120](https://github.com/usecross/cross-auth/pull/120)

0.56.0 - 2026-11-16
-------------------

A session's `last_active_at` now shows when the session was last used. Before,
it moved only at sign-in and on a sliding refresh, so with `update_age` of a day
it could be a day old for a session in use, and without `update_age` it never
moved.

A request that uses the session, by cookie or bearer token, now updates
`last_active_at` once it is at least `activity_interval` seconds old: five
minutes by default. This writes only `last_active_at`: the session's expiry and
cookie are unchanged, and `update_age` still decides when a session slides. A
session in use costs at most one write per interval. Set the interval with:

```python
CrossAuth(..., config={"session": {"activity_interval": 60}})
```

It is an int from `0`, which records every request, to a year, and `None` keeps
the previous behavior; anything else raises `ValueError`. A failed update is
logged and does not fail the request.

The SQLModel session storage records activity. A custom session storage needs a
new `record_activity(session_id, *, last_active_at, since)` method to do so,
which the storage docs describe; without one, its sessions keep the previous
behavior. Its `refresh` should then also keep a stored `last_active_at` later
than the one it is given.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#119](https://github.com/usecross/cross-auth/pull/119)

0.55.0 - 2026-11-13
-------------------

`auth.change_password()` changes the signed-in user's password and signs their
other devices out, so a stolen session no longer outlives the password change a
user makes to lock an attacker out:

```python
@app.post("/change-password")
def change_password(request: Request, body: PasswordChange):
    auth.change_password(
        request,
        current_password=body.current_password,
        new_password=body.new_password,
    )
    return {"ok": True}
```

- It changes the password of the user the request's session signs in, and raises
  `CrossAuthException("unauthorized")` (401) without one.
- `current_password` must match, or it raises `invalid_password` (400) and
  changes nothing. It is `None` only for a user without a password, such as one
  who signed up with a provider and sets a first password.
- The accounts storage hashes and stores the new password. The SQLModel storage
  stores a bcrypt hash and refuses a password longer than bcrypt's 72 bytes with
  `password_too_long` (400).
- Then it revokes the user's other sessions through the `session.revoke` hooks,
  with `scope="others"`, and keeps the request's session signed in. Pass
  `revoke_other_sessions=False` to keep them all.

A password set any other way, such as from a reset link, signs no one out; call
`auth.revoke_all_sessions(user_id=...)` when it should.

`change_password` needs an accounts storage with a
`set_password(user_id, password)` method, which stores the password and returns
the updated user, or `None` when the user is not found. The SQLModel storage has
one, using the new `cross_auth._password.hash_password`; other accounts storages
need not add it unless they use `change_password`, which raises `TypeError`
without it. The Django storage has none: Django projects keep using Django's
password views.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#116](https://github.com/usecross/cross-auth/pull/116)

0.54.0 - 2026-11-13
-------------------

`CrossAuth` and `AuthRouter` take a `user_can_authenticate` callable that
refuses a user at every point Cross-Auth lets them in: each login, and each use
of a session. It takes the user and returns whether they may sign in, like
Django's `ModelBackend.user_can_authenticate()`:

```python
auth = CrossAuth(
    ...,
    user_can_authenticate=lambda user: user.suspended_at is None,
)
```

When it returns `False`:

- Logins are refused with `403 access_denied` before the `login` hooks run and
  before anything is issued: `auth.login()`, `auth.issue_session_token()`,
  `auth.sign_in_with_id_token()`, browser sign-in and `/token`, including a
  custom `token_issuer`. Browser sign-in checks before it issues an
  authorization code, so an OAuth client gets the error on its redirect.
- `auth.authenticate()` and `auth.resolve_id_token_user()` raise it only once
  the password or token checks out, so nobody learns an account's state without
  its credentials.
- A refused user's session counts as no session: `get_current_user` returns
  `None`, `require_current_user` and the session routes answer 401, and
  `authenticate_session_token` returns `None`. The session is not revoked, and
  is not extended by a sliding refresh. `POST /logout` still works.
- `finalize-link` refuses `allow_login: true`, so a refused user gets no new way
  to sign in.

Raise `CrossAuthException` from it instead to answer with your own error, such
as `CrossAuthException("account_suspended", "Account suspended", 403)`.

Without `user_can_authenticate` every user may sign in, as before. One change
applies either way: `get_current_user` and `authenticate_session_token` now load
the session's user before the sliding refresh, so a session whose user no longer
exists is no longer extended.

Django projects keep Django's own rule: `CrossAuthBackend` refuses users whose
`is_active` is false, at sign-in and on every request.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#115](https://github.com/usecross/cross-auth/pull/115)

0.53.0 - 2026-11-11
-------------------

Sessions now store the client's IP address. Cross-Auth's own logins, such as
`/token` and browser logins, read it from the request's client address as the
framework reports it (`request.client.host` in FastAPI), so behind a proxy run
your server so it trusts your proxies' forwarded headers, such as
`uvicorn --proxy-headers --forwarded-allow-ips=<your proxies>`. `login` hooks
see it in `event.metadata["ip"]`.

To store no IP, set `store_ip` to `False`. New sessions then store no IP, even
one passed in `metadata` or set by a `login` hook:

```python
CrossAuth(..., config={"session": {"store_ip": False}})
```

Django sessions, which already store `REMOTE_ADDR`, get the same switch:
`CROSS_AUTH["SESSION_STORE_IP"] = False`. With it off, a session clears the IP
it has the next time it is saved or used.

Cross-Auth now needs `cross-web>=0.9.0`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#114](https://github.com/usecross/cross-auth/pull/114)

0.52.0 - 2026-11-11
-------------------

Session metadata is now cleaned before it is stored. Clients choose most of it,
and the session list shows it back to users. This applies to every new session,
from any login path, and to values a `login` hook sets:

- In `client_id`, `client_name` and `user_agent`, control and other unprintable
  characters become spaces and runs of whitespace become one space. `user_agent`
  is cut to 512 characters, the other two to 255.
- `ip` must be a single IP address. IPv6 zone IDs are dropped and IPv4-mapped
  IPv6 addresses become IPv4. Anything else is stored as `None`, so pass one
  address, not a whole `X-Forwarded-For` list.
- Values left empty are stored as `None`.

Django sessions use the same cleaners. Malformed IP suffixes are now rejected
instead of silently discarded, and text cleaning uses bounded memory. Sessions
created before this release keep their stored values.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#113](https://github.com/usecross/cross-auth/pull/113)

0.51.0 - 2026-11-11
-------------------

Add support for Django 6.0 and 6.1 alongside Django 5.2 LTS. Python 3.15 is
supported with Django 6.1.3 or later; Python 3.11 continues to use Django 5.2.
The Django test matrix covers each supported series with SQLite and PostgreSQL,
using both Django's default user model and a custom UUID user model, including
Cross Auth's optional session engine.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#112](https://github.com/usecross/cross-auth/pull/112)

0.50.1 - 2026-11-09
-------------------

A sliding-session refresh no longer moves a session's expiry backwards. When two
requests read the same session and both refresh it, the one that committed last
used to write its older `updated_at` and `expires_at` over the newer ones. Now
`refresh` only moves a session forward: if the stored `updated_at` is already at
or after the new one, it returns the session unchanged, and the request stays
signed in. That request no longer re-sends the session cookie either, because
the session's expiry did not move.

Custom `SessionStorage` adapters should do the same: when the stored
`updated_at` is already at or after the `updated_at` passed to `refresh`, return
the session without changing it.

During a rolling deploy, workers still on an older version can move an expiry
backwards until they are replaced.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#111](https://github.com/usecross/cross-auth/pull/111)

0.50.0 - 2026-11-09
-------------------

`authenticate_session_token(token)`, on `Context` and on the FastAPI
`CrossAuth`, looks a session token up without a request. It returns an
`AuthenticatedSession` with the active session record and its user, or `None`
when the token is unknown, revoked or expired, or when the accounts storage no
longer returns the user. Sliding sessions are refreshed as they are for
requests. It never calls `get_user_from_request`, so a resolver that also
accepts other credentials can use it for session tokens.

Pass `db_session` to load the user in your own database session. The user then
belongs to that session: its relationships load lazily, and you can change and
commit it. The session lookup and any sliding refresh still run first, in the
session storage's own sessions, and Cross-Auth never commits or closes yours.
This uses the new `with_read_session(session)` method of the SQLModel accounts
storage, which returns a copy of the storage whose user lookups run in
`session`. Accounts storages without it raise `TypeError` when you pass
`db_session`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#110](https://github.com/usecross/cross-auth/pull/110)

0.49.0 - 2026-11-09
-------------------

Session tokens can carry a recognizable prefix and a checksum, like GitHub's
`ghp_` tokens. Set `config["session"]["token_prefix"]`, for example to
`"myapp"`, and every session Cross-Auth issues (cookie logins, `/token`,
`issue_session_token()` and `sign_in_with_id_token()`) gets a token of the form
`myapp_` plus 32 random base62 characters and a 6-character CRC32 checksum. A
leaked token is then easy to spot and can be matched by secret scanners, and a
malformed one can be rejected without a storage lookup. The prefix must be 1 to
16 lowercase letters and digits starting with a letter; anything else raises
`ValueError` when `CrossAuth` or `Context` is created.

Without `token_prefix` nothing changes: tokens are still
`secrets.token_urlsafe(32)`. Lookups still accept any token, so sessions issued
before you set the prefix keep working until they expire.

`identify_token(token)`, on `Context` and on the FastAPI `CrossAuth`, returns
`"session"` when a prefix is configured and the token has that prefix and a
valid checksum, and `None` otherwise. It checks the shape only and does not
authenticate the token. Its return type is exported as `cross_auth.TokenKind`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#109](https://github.com/usecross/cross-auth/pull/109)

0.48.0 - 2026-11-06
-------------------

**Breaking:** linking a provider sign-in to an existing user by email now also
requires that user to have verified the email. Before, with
`account_linking.enabled`, a provider's verified email was enough to add a
sign-in method to whichever account had that address, so someone who registered
another person's address first, for example with a password that was never
confirmed, got that person's Google or GitHub sign-in attached to their own
account. The existing user now counts as verified when their `email_verified` is
`True`, or when one of their sign-in identities carries the same email with
`provider_email_verified=True`. Otherwise the sign-in fails with
`account_not_linked`, as it already did with linking off. Users created by a
provider sign-in keep working; set `email_verified` on users your application
creates once they confirm their address. Django has no such flag, so there only
users that another provider created can be linked automatically.

Other security fixes:

- A sign-in whose provider email is not verified now fails with
  `email_not_verified` whether or not a user with that email exists, instead of
  `account_not_linked` when one does. The earlier error told whoever added
  someone else's unverified address to their provider account that the person
  had an account. `account_not_linked` is still the answer when the provider
  verified the email and linking is off or the existing user is not verified.
- `GET /{provider}/callback` for Apple, whose callback is a POST, answers
  `400 invalid_request` instead of raising. Apple's `user` form field is
  tolerated in any shape.
- An unreachable JWKS endpoint during ID-token validation raises
  `OAuth2Exception("temporarily_unavailable")`, which the callback and
  `sign_in_with_id_token` report as an OAuth error, instead of an `httpx` error
  that surfaced as a server error.
- The `repr` of hook events, token responses and token requests leaves out
  passwords, client secrets, provider tokens, ID tokens, authorization codes and
  PKCE verifiers, so logging an event no longer logs the credentials Cross-Auth
  handles. The attributes are unchanged. Your own `user` and `social_account`
  records on after events are still shown by their own `repr`.
- `SQLModelAccountsStorage.find_user_by_email` raises `account_not_linked` when
  several users share the email, as the Django storage already did, instead of
  returning one of them for a sign-in to link to.
- While a failed JWKS fetch is cooled down, ID-token validation reports
  `temporarily_unavailable` instead of `invalid_token`, and a failed fetch is
  logged as a warning.

Cross-Auth verifies passwords with the `bcrypt` package directly and no longer
depends on `passlib`, which is unmaintained and incompatible with bcrypt 5. The
hashes are the same `$2b$` bcrypt hashes, so nothing needs re-hashing; passwords
longer than 72 bytes keep verifying by their first 72 bytes, as passlib did. A
hash bcrypt cannot read, such as one produced by another algorithm, now fails
verification instead of raising. If your application imported `passlib` only
because Cross-Auth did, add it to your own dependencies or hash with `bcrypt`.
The `bcrypt<5` pin is gone. Hashes with the original `$2$` prefix, which passlib
accepted and current bcrypt does not, no longer verify; passlib never produced
them, so only hashes imported from a pre-2011 system are affected.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#106](https://github.com/usecross/cross-auth/pull/106)

0.47.0 - 2026-11-05
-------------------

**Breaking:** `SQLModelSession` now declares `token_hash` with a unique index,
`Field(unique=True, index=True)`, instead of a plain one. Every authenticated
request looks its session up by this hash, so the database now makes sure each
hash belongs to exactly one session. Session models no longer need to redeclare
`token_hash` to get that: they only declare their `id` and `user_id`.

Tables created by earlier versions keep their non-unique index until you migrate
them, and Alembic's autogenerate (and `alembic check`) now reports a dropped and
re-added `ix_<table>_token_hash`. Cross-Auth's session tokens are random 256-bit
values, so no two sessions should share a hash, but check before migrating:

```sql
SELECT token_hash, COUNT(*) FROM usersession GROUP BY token_hash HAVING COUNT(*) > 1;
```

If it finds any, delete those rows first; the devices using them have to sign in
again. Then recreate the index as unique:

```python
op.drop_index("ix_usersession_token_hash", table_name="usersession")
op.create_index("ix_usersession_token_hash", "usersession", ["token_hash"], unique=True)
```

If your session model already redeclared
`token_hash: str = Field(unique=True, index=True)`, your table already has this
index: drop the override, and there is nothing to migrate.

Django's `cross_auth.django.models.Session` is unchanged: it is keyed by its
`session_key` primary key, so there is no new Django migration.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#104](https://github.com/usecross/cross-auth/pull/104)

0.46.0 - 2026-11-05
-------------------

**Breaking:** revoking sessions now leaves expired sessions alone, and revoking
a session runs the new `session.revoke` hooks (Django: signals).

- `SessionStorage.revoke()` and `revoke_all_for_user()` only revoke sessions
  that are still active at `revoked_at`. An expired session keeps its `expired`
  status instead of becoming `revoked`, and `revoke_all_for_user()` counts only
  the sessions it actually ended. `revoke()` now returns whether it revoked the
  session, and so does `auth.revoke_session()`. `POST /sessions/revoke-others`,
  `auth.revoke_other_sessions()`, `auth.revoke_all_sessions()` and the
  `revoked_count` of a `logout` with `scope="all"` therefore no longer count
  expired sessions. Custom session storages must do the same; see
  [Storage](/docs/storage).
- `GET /sessions` takes `status=active|expired|revoked|all` (default `active`),
  so a UI can show signed-out devices too. Each session now also has `status`,
  `last_active_at` and `revoked_at`.
- `DELETE /sessions/{session_id}`, `POST /sessions/revoke-others`,
  `auth.revoke_session()`, `auth.revoke_other_sessions()` and
  `auth.revoke_all_sessions()` run `session.revoke` before and after hooks. A
  before hook that raises `CrossAuthException` refuses the revocation, and the
  routes answer with that error. The after hook runs only when at least one
  session was revoked, and its `revoked_count` says how many. Logging out still
  runs only the `logout` hooks.
- `logout` after hooks now follow the same rule: they run only when the logout
  revoked a session. A logout without a session, or whose session was already
  revoked or expired, still answers 204, clears the cookie and runs the before
  hook. `AfterLogoutEvent.session_record` is therefore never `None`.
- Django: `cross_auth.django.sessions.revoke_session()` and
  `revoke_other_sessions()` send the new `before_session_revoke` and
  `session_revoked` signals. Raise `PermissionDenied` from a
  `before_session_revoke` receiver to refuse. `session_revoked` is sent only
  when a session was signed out. `revoke_session()` now leaves expired sessions
  alone, like `revoke_other_sessions()` already did.

```python
from cross_auth.hooks import AfterSessionRevokeEvent


@auth.after("session.revoke")
def audit_revocation(event: AfterSessionRevokeEvent) -> None:
    audit_log.record(
        "sessions_revoked",
        user_id=event.user_id,
        scope=event.scope,  # "one", "others" or "all"
        count=event.revoked_count,
    )
```

This release was contributed by [@patrick91](https://github.com/patrick91) in [#103](https://github.com/usecross/cross-auth/pull/103)

0.45.0 - 2026-11-04
-------------------

`auth.router` now lets users list and revoke their own sessions. Whenever
`session_storage` is configured, it mounts these JSON routes next to
`POST /logout`:

| Route                           | Response                    | Operation ID            |
| ------------------------------- | --------------------------- | ----------------------- |
| `GET /sessions`                 | `200` with a `SessionList`  | `list_sessions`         |
| `DELETE /sessions/{session_id}` | `204 No Content`            | `revoke_session`        |
| `POST /sessions/revoke-others`  | `200` with `{"revoked": n}` | `revoke_other_sessions` |

```python
app.include_router(auth.router, prefix="/api/v1")
# GET /api/v1/sessions?limit=50&cursor=...
```

Like `/logout`, the routes act on the session that authenticates the request
(cookie, then bearer token); without one they answer `401`. `GET /sessions`
returns the caller's active sessions newest first, as
`{"sessions": [...], "next_cursor": ...}`. Each session has `id`, `client_id`,
`client_name`, `user_agent`, `ip`, `login_method`, `created_at`, `expires_at`
and `current`, which marks the session that authenticated the request; session
tokens and their hashes are never included. Pages hold 50 sessions by default
and up to 100 with `limit`.

`DELETE /sessions/{session_id}` answers the same `404 session_not_found` for an
unknown id and for another user's session. Revoking the current cookie session
clears the cookie, as `/logout` does. `POST /sessions/revoke-others` revokes
every other session of the caller and keeps the current one.

The routes run no hooks. If you protect `auth.router` with a CSRF dependency,
cookie requests to `revoke_session` and `revoke_other_sessions` need the same
protection as `logout`; the dependency in the security guide already covers
them. If your application serves its own routes at these paths under the same
prefix, remove them or mount `auth.router` elsewhere.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#101](https://github.com/usecross/cross-auth/pull/101)

0.44.0 - 2026-11-04
-------------------

**Breaking:** linking a sign-in to an existing user by email now requires the
provider to report the email as verified. Before, `GitHubProvider`,
`DiscordProvider` and providers built on `OAuth2Provider` or `OIDCProvider`
(including `AppleProvider`) defaulted to `trust_email=True`. With
`account_linking.enabled`, a provider identity whose email the provider reported
as unverified was added as a login method to the user with that email, even with
`require_verified_email`, which only applies to new users.

- Every provider now defaults to `trust_email=False`, like `GoogleProvider`. A
  sign-in whose email matches an existing user links only when the provider
  reports `email_verified=True`. Otherwise it fails with `account_not_linked`:
  nothing is attached and nobody is signed in.
- `trust_email=True` now only accepts an email the provider sends without a
  verification claim. An email the provider reports as unverified never links,
  and `finalize-link` or a connect that enables login rejects it with
  `email_not_verified`.
- `OAuth2Provider.trusts_email(email_verified)` applies this rule.

Identities that are already linked keep signing in by provider user ID. If a
custom provider verifies email ownership but never reports it, opt back in:

```python
class CustomProvider(OAuth2Provider):
    def __init__(self, client_id: str, client_secret: str):
        super().__init__(client_id, client_secret, trust_email=True)
```

Token exchange failures no longer log provider credentials. Cross Auth logged
the token endpoint's response body on HTTP errors, and the Pydantic validation
error, input included, when it could not parse a response, so access, refresh
and ID tokens could reach your logs. It now logs the HTTP status and OAuth
`error` code, or the failing fields and error types:

```text
HTTP error during token exchange (status=400, error=invalid_grant)
Failed to parse token response (TokenResponse.token_type=missing, TokenErrorResponse.error=missing)
```

The records carry `oauth_provider` in `extra`, and HTTP errors also carry
`oauth_status_code` and `oauth_error`. The `OAuth2Exception` that
`exchange_code()` raises no longer chains the validation or HTTP error.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#100](https://github.com/usecross/cross-auth/pull/100)

0.43.0 - 2026-10-30
-------------------

Django apps can now list and revoke a user's sessions. Opt in with Cross Auth's
session engine and middleware, in place of Django's:

```python
SESSION_ENGINE = "cross_auth.django.sessions"
MIDDLEWARE = [
    # Instead of django.contrib.sessions.middleware.SessionMiddleware:
    "cross_auth.django.sessions.SessionMiddleware",
    # ...
]
```

Sessions then live in the new `cross_auth.django.models.Session` table (run
`migrate`), which records each session's user, `login_method` (the provider for
Cross Auth sign-ins, `None` for other logins such as Django's password login),
user agent, IP, `created_at`, `last_activity` and a `public_id` to name it on
your pages (never show the session key: it is the cookie). Each login starts a
new `created_at` and `public_id`; a new session key without a login, such as
after a password change, keeps them. `last_activity` is updated at most once per
`CROSS_AUTH["SESSION_ACTIVITY_INTERVAL"]` seconds (default 60). Existing
sessions in `django_session` are not moved, so users sign in again after the
switch. Only the database engine is provided; there is no cache or `cached_db`
variant.

```python
from cross_auth.django.sessions import (
    list_sessions,
    revoke_other_sessions,
    revoke_session,
)

sessions = list_sessions(request)  # the user's active sessions, newest first
revoke_session(request, sessions[0].id)  # never another user's session
revoke_other_sessions(request)  # keeps the current one
```

Django's `check` warns (`cross_auth.W002`, `cross_auth.W003`) when the engine is
used without the middleware or the other way round, and reports an error
(`cross_auth.E005`) when the middleware comes after `AuthenticationMiddleware`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#99](https://github.com/usecross/cross-auth/pull/99)

0.42.0 - 2026-10-30
-------------------

Sessions now record how the user signed in, and every `login` hook sees it.

**Breaking:** `SQLModelSession` has a new nullable `login_method` column. Add it
to your session table before deploying, or every session read fails with a
missing-column error. Alembic's autogenerate picks it up; by hand:

```python
op.add_column("usersession", sa.Column("login_method", sa.String(), nullable=True))
```

Existing rows keep `login_method = NULL`.

**Breaking:** Cross-Auth now always passes `login_method: str | None` to
`SessionStorage.create()`. Custom session storages must accept it, store it, and
expose `login_method` on their records (`SessionRecord.login_method`).

**Breaking:** `auth.sign_in_with_id_token()` now also issues the bearer session,
recording the provider as its `login_method`. It takes `max_age` and `metadata`
like `issue_session_token()` and returns `token, session_record, user, created`
(`cross_auth.fastapi.IdTokenSignIn`). Its old behavior, finding or creating the
user without a session, is now `auth.resolve_id_token_user()`.

Before:

```python
user, created = auth.sign_in_with_id_token("apple", id_token, nonce=nonce)
token, record = auth.issue_session_token(str(user.id), metadata={"client_name": "ios"})
```

After:

```python
token, record, user, created = auth.sign_in_with_id_token(
    "apple", id_token, nonce=nonce, metadata={"client_name": "ios"}
)
```

If you mint your own credential, rename the call instead:

```python
user, created = auth.resolve_id_token_user("apple", id_token, nonce=nonce)
```

Like the browser callback, `sign_in_with_id_token()` raises `RuntimeError`
before verifying the token while your accounts storage defers its commits
(inside an application transaction). `resolve_id_token_user()` still works
there; commit before issuing your credential.

`login_method` is `"password"` or a social provider's id (`"github"`,
`"google"`, ...):

| Sign-in                                     | `login_method`                  |
| ------------------------------------------- | ------------------------------- |
| Browser sign-in through `/{provider}/login` | The provider id                 |
| `/token` authorization code grant           | The provider the code came from |
| `/token` password grant (deprecated)        | `"password"`                    |
| `auth.sign_in_with_id_token(provider, ...)` | `provider`                      |

For sessions your code creates, pass it. It is free-form, so you can use your
own values:

```python
auth.login(str(user.id), response=response, login_method="password")
token, record = auth.issue_session_token(str(user.id), login_method="passkey")
```

`BeforeLoginEvent` and `AfterLoginEvent` have a new `login_method` field, set on
every login, including credentials a `token_issuer` mints. A `before` hook can
read it to deny or audit logins by method, or replace it. The approved value is
what the session records, or what the issuer receives as the new
`TokenIssueRequest.login_method`:

```python
@auth.before("login")
def no_password_logins(event: BeforeLoginEvent) -> None:
    if event.login_method == "password":
        raise CrossAuthException("access_denied", "Sign in with GitHub")
```

The authorization code now carries the provider to `/token`
(`AuthorizationCodeGrantData.login_method`). Codes issued before the upgrade
still redeem, with `login_method=None`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#98](https://github.com/usecross/cross-auth/pull/98)

0.41.0 - 2026-10-26
-------------------

`auth.router` now mounts `POST /logout` whenever `session_storage` is
configured. It revokes the caller's session and answers `204 No Content` with a
cleared session cookie. The session token comes from the session cookie or from
`Authorization: Bearer ...`, so the route logs out browser sessions and bearer
tokens from `/token` or `auth.issue_session_token()` alike:

```python
app.include_router(auth.router, prefix="/api/v1")
# POST /api/v1/logout
```

The route answers 204 also when the request has no token, or one that is
unknown, expired, or already revoked, so a client that answers 401 by logging
out cannot loop. Only a `logout` before hook that raises `CrossAuthException`
changes the response.

`auth.logout()` runs the same code as the route, so it now also revokes a
session sent as `Authorization: Bearer ...` when the request has no valid
session cookie. It no longer rolls a sliding session forward before revoking it.

Send `{"scope": "all"}` as the JSON body, or call
`auth.logout(request, response=response, scope="all")`, to log out everywhere:
Cross-Auth revokes every session of the caller's user. Both logout events have a
new `scope` field (`"current"` or `"all"`, exported as
`cross_auth.hooks.LogoutScope`), which a before hook may change, and
`AfterLogoutEvent.revoked_count` reports how many sessions were revoked.

If you protect `auth.router` with a CSRF dependency, note the new `logout`
operation ID: cookie requests to it need the same protection as your other
browser mutations.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#97](https://github.com/usecross/cross-auth/pull/97)

0.40.0 - 2026-10-20
-------------------

**Breaking:** the OAuth password grant is deprecated and off by default.
[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700#section-2.4) says the resource
owner password grant MUST NOT be used.

`OAuthServer` now answers `grant_type=password` at `/token` with
`unsupported_grant_type`, before looking up the account, checking a password, or
running hooks. The authorization code grant is unchanged. Clients that still
send password grants need an explicit, temporary opt-in:

```python
auth = CrossAuth(
    ...,
    oauth_server=OAuthServer(get_client=clients.get, password_grant=True),
)
```

With `password_grant=True`, each `grant_type=password` request emits a
`DeprecationWarning`, without the username, password, client or token in the
message. Starting the application, the authorization code grant,
`authenticate()` and your own password sign-in endpoints do not warn.

The grant and the `password_grant` option will be removed in 1.0. Migrate SPA
and native clients to the authorization code grant with PKCE, and first-party
password sign-in to your own endpoint that calls `authenticate()` and then
`login()` or `issue_session_token()`.

The `/token` OpenAPI request schema now inlines its grant schemas, so it
resolves in a plain FastAPI app without merging `router.extra_schemas`. It lists
only the authorization code grant unless `password_grant=True`, which adds a
password variant marked `deprecated`. `router.extra_schemas` still publishes the
models for applications that merge them. If you generate an SDK from OpenAPI,
regenerate and review its types: inlining can change generated request type
names.

`router.issuer.routes` is now a method, `routes(password_grant=...)`, because
the setting lives only on `OAuthServer`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#95](https://github.com/usecross/cross-auth/pull/95)

0.39.0 - 2026-10-20
-------------------

**Breaking:** the OAuth server is now an opt-in component and is off by default.
Update your `CrossAuth` or `AuthRouter` setup before upgrading if you use
`/{provider}/authorize`, `/token`, `/{provider}/link`,
`/{provider}/finalize-link`, `client_redirect_uris`, `get_client`, or
`token_issuer`.

Without `oauth_server`, Cross Auth mounts browser sign-in with a session cookie
(when `config["session"]["cookies"]["auth"]` is enabled), integration-only
`/{provider}/connect`, disconnect, and the provider callback.
`/{provider}/authorize`, `/token`, `/{provider}/link`, and
`/{provider}/finalize-link` are no longer mounted, and the OpenAPI schema lists
only the mounted routes. `sign_in_with_id_token`, `authenticate`, `login`,
`logout`, `issue_session_token` and session management work without the OAuth
server.

To keep those routes, pass an `OAuthServer`. Its options replace the old
top-level arguments:

```python
from cross_auth import OAuthClient, OAuthServer

clients = {
    "web": OAuthClient(
        client_id="web",
        redirect_uris=("https://app.example.com/auth/callback",),
    ),
}

auth = CrossAuth(
    ...,
    oauth_server=OAuthServer(
        get_client=clients.get,
        token_issuer=issue_token,  # optional
    ),
)
```

Migration from 0.38:

- `config["client_redirect_uris"]` is removed. Register each client as an
  `OAuthClient` and pass a lookup such as `clients.get` to
  `OAuthServer(get_client=...)`. Unknown `config` keys, including
  `client_redirect_uris` and `allowed_client_ids`, now raise `ValueError`.
- `get_client=` and `token_issuer=` move from `CrossAuth`, `AuthRouter` and
  `Context` into `OAuthServer`. Passing them at the top level raises
  `TypeError`. A database-backed `get_client` works unchanged.
- Without `get_client`, authorization-code and linking flows reject every
  client. The legacy password grant does not use this lookup.
- `AuthRouter` takes `providers`, `secondary_storage`, `accounts_storage` and
  `get_user_from_request` positionally; every other argument is keyword-only.
  `Context` takes every argument after `session_storage` by keyword.
- `Context.token_issuer` is replaced by `Context.oauth_server`.

`OAuthServer` keeps the redirect policy: client lookups are not cached, a
returned client with a different `client_id` is an error, and registrations are
checked again at the provider callback, authorization-code redemption at
`/token`, and `/finalize-link`.

Authorization and link attempts started before the OAuth server was removed are
refused at the provider callback with `invalid_request`, after the browser and
state checks and without contacting the provider, changing accounts, or
redirecting to the client.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#94](https://github.com/usecross/cross-auth/pull/94)

0.38.0 - 2026-10-20
-------------------

Add Sign in with Google for native Django projects. Django keeps owning users,
passwords, permissions, `request.user`, sessions, `login()` and `logout()`;
Cross Auth verifies Google and stores the account links.

Install `cross-auth[django]`, add `"cross_auth.django"` to `INSTALLED_APPS` and
`"cross_auth.django.backends.CrossAuthBackend"` to `AUTHENTICATION_BACKENDS`,
configure providers in `settings.CROSS_AUTH`, and include
`cross_auth.django.urls` (namespace `cross_auth`):

```python
CROSS_AUTH = {
    "PROVIDERS": [
        GoogleProvider(
            client_id=os.environ["GOOGLE_CLIENT_ID"],
            client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        ),
    ],
}
```

- CSRF-protected POST views start sign-in (`<provider>/login/`) and connect a
  provider to the signed-in user (`<provider>/link/`), and disconnect an account
  without removing the user's last way to sign in. The provider returns to
  `<provider>/callback`, which reuses Cross Auth's state, browser binding, PKCE,
  and nonce checks.
- Sign-in refuses inactive users, existing users with the same email (connect
  explicitly instead), and unverified emails at signup, then calls
  `django.contrib.auth.login()` and saves the database-backed session.
- Django signals in `cross_auth.django.signals` run code around the provider
  flows: `before_authorization`/`authorization_started` (login and link views),
  `before_callback` (once Google's response is verified, before any account is
  touched), `before_user_create`/`user_created`,
  `before_social_account_create`/`social_account_created`,
  `before_social_account_update`/`social_account_updated`,
  `social_account_linked` (a link's committed connection),
  `before_login`/`after_login`, and
  `before_social_account_disconnect`/`social_account_disconnected`. Connect
  receivers with `@receiver` in your app's `AppConfig.ready()`. `before_*`
  receivers get read-only values such as `email` and string IDs, and refuse by
  raising `PermissionDenied` (403) before that step writes anything. Earlier
  commits remain, so refusing `before_login` does not undo a new user. User and
  account success signals carry native instances after commit;
  `authorization_started` carries the flow after its state is stored. Receiver
  errors propagate and return values are ignored. Django's own `user_logged_in`
  is sent once, by `login()`, and password logins send only Django's signals.
- System checks cover the backend, session engine, middleware and settings, and
  warn when a known multi-factor app is installed, since provider sign-in would
  bypass it.
- When two browsers finish a first sign-in with the same Google account at once,
  one signs in and the other shows `account_not_linked`; signing in again
  reaches the same user.
- A step-by-step guide and `examples/django` show the setup with Google,
  including disconnecting and connecting Google without deleting users.

Core changes shared with FastAPI: browser sign-in can complete through a
framework-owned login instead of a Cross Auth cookie session, an internal
`handle_callback` callback lets a framework adapter see the verified identity of
a session or connect callback before any account is touched (FastAPI's hooks are
unchanged and its connect flow still runs no `oauth.callback` hooks), the
connect flow can add a login method after the same email checks as
`finalize-link`, and `next` URLs containing backslashes or control characters
now fall back to the default redirect. `LoginCredential` gains
`"django_session"`, so code that matches every credential type needs a new case.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#91](https://github.com/usecross/cross-auth/pull/91)

0.37.0 - 2026-10-20
-------------------

Add the storage layer of an optional native Django integration. Install it with
the `django` extra (`cross-auth[django]`, Django 5.2 LTS from 5.2.8) and add
`"cross_auth.django"` to `INSTALLED_APPS`, then run `migrate`.

The app stores provider identities in `cross_auth.SocialAccount`, which
references `settings.AUTH_USER_MODEL`, and short-lived OAuth state in
`cross_auth.ExpiringValue`. `cross_auth.django.storage` implements
`AccountsStorage` and `SecondaryStorage` with the Django ORM:

- A database constraint gives each `(provider, provider_user_id)` one owner.
  Concurrent sign-ups or links of the same identity leave one winner; the others
  roll back and raise `account_already_linked`.
- Concurrent first sign-ins with the same email also leave one user. When the
  native user's unique username or email rejects a sign-up, it rolls back and
  raises `account_not_linked`; signing in again uses the winner's identity, and
  an identity from another provider is not merged into that account. Other
  integrity errors from a user factory propagate.
- A first sign-in creates the user, any rows written by its factory, and the
  identity in one `transaction.atomic` block. The default factory supports user
  models managed by Django's `UserManager`, using the email as the username and
  no usable password. Other models set `CROSS_AUTH["CREATE_USER"]` to a dotted
  path.
- Provider emails and their verification flags stay on the identity. Email
  lookups match case-insensitively and reject several matching users.
- Disconnecting serializes per user on SQLite and PostgreSQL and keeps the last
  way to sign in. A usable Django password counts as one unless
  `CROSS_AUTH["PASSWORD_LOGIN"]` is `False`.
- `on_commit` uses `transaction.on_commit(..., robust=False)` on the user
  model's write database; `pop` is a compare-and-delete with one winner.

Provider access and refresh tokens are not stored. Browser views, the
authentication backend, and documentation follow in the next release.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#90](https://github.com/usecross/cross-auth/pull/90)

0.36.0 - 2026-10-19
-------------------

Run `after` hooks once the storage that owns each write has committed it.
`AccountsStorage` and `SessionStorage` gain a required
`on_commit(callback: CommitCallback) -> None` method (`CommitCallback` is
exported from `cross_auth`). Cross-Auth registers account hooks (`user.create`,
`social_account.*`, `oauth.id_token`, `oauth.finalize_link`, `oauth.disconnect`)
with the accounts storage, and `login`, `logout`, browser `oauth.callback` and
`token.*` hooks with the session storage, or runs them when a custom
`token_issuer` returns. Signup's `user.create` and `social_account.create` hooks
run as one callback, so a failing hook still stops the next one.

Custom storage adapters must add `on_commit`. Adapters whose operations commit
before returning call the callback immediately:

```python
def on_commit(self, callback: CommitCallback) -> None:
    callback()
```

Adapters whose writes join an application transaction run callbacks after the
outermost transaction commits and drop them on rollback. Accounts, sessions,
secondary storage and a custom `token_issuer` still commit separately, and
secondary-storage writes (state, authorization and link codes) complete before
returning. A custom `token_issuer`'s return is its commit point.

With such adapters:

- The browser sign-in flow raises `RuntimeError` rather than issuing a session
  or authorization code while account changes are still uncommitted.
- Cookie logins and a `logout` that revokes a session raise `RuntimeError`
  before writing or changing the response when the session storage defers
  callbacks. A `logout` without a session runs its after hook immediately.
- Bearer sessions (`issue_session_token`, `/token`) are returned before the
  session commits; commit before delivering the token.
- `sign_in_with_id_token` may return uncommitted records; commit before issuing
  a login for them.

The SQLModel adapters commit each operation before returning, so their hooks run
immediately as before. They now raise `RuntimeError` before writing if
`session_factory` returns a session that is already in a transaction, or whose
models are bound (directly, through `binds`, or by a `get_bind` override) to a
connection with an open transaction, because the adapter's commit would not make
the write durable. Return a new `Session(engine)` from the factory.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#89](https://github.com/usecross/cross-auth/pull/89)

0.35.0 - 2026-10-19
-------------------

Before hooks can no longer change an identity Cross-Auth has already
established.

Before hooks now receive read-only records instead of the live provider and
stored objects: `ProviderSnapshot` (`id`, `trust_email`), `UserSnapshot` (`id`,
`email`, `email_verified`), and `SocialAccountSnapshot`, exported from
`cross_auth.hooks`. They appear as `provider` in `oauth.authorize`,
`oauth.callback`, `oauth.link`, `oauth.finalize_link`, and `oauth.disconnect`,
as `user` in `oauth.link`, `oauth.finalize_link`, `oauth.disconnect`, and
`token.password`, and as `social_account` in `oauth.disconnect` and
`social_account.update`. `ValidatedUserInfo` is now frozen. Assigning to any of
them raises `dataclasses.FrozenInstanceError`, so a hook can no longer change a
stored user, social account, or provider configuration in place, even if it then
denies the operation. `after` hooks still receive the stored objects.

Returning an event that changes one of the following raises `ValueError` before
anything is resolved or saved:

- the provider, `validated_user_info`, or the raw `id`, `email`, or
  `email_verified` keys of `user_info` in `oauth.callback` and
  `oauth.finalize_link`
- `email`, `email_verified`, or those raw `user_info` keys in `user.create`
- the signed-in user in `oauth.finalize_link`
- `user_id`, `provider`, `provider_user_id`, `is_login_method`,
  `provider_email`, `provider_email_verified`, or those raw `user_info` keys in
  `social_account.create`
- those fields or the `social_account` snapshot in `social_account.update` (they
  were previously ignored)

`oauth.link`, `oauth.disconnect`, and `token.password` still reject any returned
event with `TypeError`.

Hooks can still read these values to deny an operation, and adjust other
`user_info` profile data, provider tokens, `allow_login`, and `extra_fields`.
Canonicalize emails with the `normalize_email` callback instead of a hook. These
rules cover the data passed to hooks; Cross-Auth does not sandbox hook code that
changes global state or writes to storage directly.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#87](https://github.com/usecross/cross-auth/pull/87)

0.34.0 - 2026-10-19
-------------------

Use one `login` hook lifecycle for every login that issues a credential. Browser
and `CrossAuth.login` cookie logins, `issue_session_token`, and the `/token`
password and authorization-code grants (including credentials minted by a custom
`token_issuer`) now each run exactly one `before("login")` / `after("login")`
pair. The `session.issue` hooks and their event types are removed.

Both login events gain `credential` (`"cookie"` or `"bearer"`), and
`BeforeLoginEvent` gains `max_age` and `metadata`. `response` is set only for
cookie logins, `session_record` is `None` for `token_issuer` credentials, and
`AfterLoginEvent.cookie` is removed. Existing login hooks also run for bearer
logins; check `event.response is not None` before accessing its fields. Login
before hooks can deny a login or adjust its lifetime, metadata, and cookie
response, but changing `user_id` now raises `ValueError` instead of logging in a
different user.

Exceptions raised by after hooks, including `CrossAuthException`, now propagate
instead of being logged and ignored. Work that already completed, such as a
saved session, is not undone.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#86](https://github.com/usecross/cross-auth/pull/86)

0.33.4 - 2026-10-19
-------------------

Hook dispatch now consistently rejects unsupported event names with a clear
`ValueError`, whether the event is being registered or run.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#66](https://github.com/usecross/cross-auth/pull/66)

0.33.3 - 2026-10-19
-------------------

Extract framework-independent authentication setup so the FastAPI facade and
router share one context, provider registry, and token issuer. Preserve public
constructor signatures and existing routes. Facade operations now read the
shared context directly, so later context-attribute reassignment also affects
those operations instead of leaving construction-time copies behind.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#85](https://github.com/usecross/cross-auth/pull/85)

0.33.2 - 2026-10-19
-------------------

Share the internal session-login implementation between browser OAuth callbacks
and programmatic FastAPI login, preserving their existing hook, cookie, and
metadata behavior. Add regression coverage for both login paths and execution
without FastAPI or Starlette imports.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#84](https://github.com/usecross/cross-auth/pull/84)

0.33.1 - 2026-10-19
-------------------

Move native ID-token sign-in into an internal, framework-independent module
while preserving the existing FastAPI API and authentication behavior. Add
regression coverage for core sign-in, hook ordering, and operation without
FastAPI or Starlette imports.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#83](https://github.com/usecross/cross-auth/pull/83)

0.33.0 - 2026-09-29
-------------------

Remove unused code and deprecate the `trusted_origins` argument, which has had
no effect since client redirects moved to exact per-client registration.

**Breaking change:** `trusted_origins` is now optional on `CrossAuth` and
`AuthRouter`, and passing it emits a `DeprecationWarning`. Remove it from your
constructor calls before it is removed in a future release; test suites that
turn warnings into errors fail until you do. It never configured CORS or CSRF
protection, so keep configuring those in your application.

**Breaking change:** `Context` no longer accepts `trusted_origins`, and
`Context.create_session_cookie()` has been removed. Call
`Context.create_session()` and pass the returned token to
`make_session_cookie()` instead.

**Breaking change:** the unused `GitHubUser`, `GitHubPlan`, and `DiscordUser`
models have been removed from `cross_auth.social_providers`.

**Breaking change:** the `AccountsStorage` protocol no longer declares
`create_user` or `delete_social_account`, which Cross-Auth never called. Custom
implementations can drop them. `SQLModelAccountsStorage` keeps both methods for
application code.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#82](https://github.com/usecross/cross-auth/pull/82)

0.32.0 - 2026-09-18
-------------------

User models may omit a `social_accounts` relationship or property; use the
storage adapter's `list_social_accounts` operation for account access.

**Breaking change:** the SQLModel adapter no longer automatically loads
`social_accounts`. Applications that access this relationship after the storage
session closes must configure loading on their model:

```python
social_accounts: list[SocialAccount] = Relationship(
    back_populates="user",
    sa_relationship_kwargs={"lazy": "selectin"},
)
```

Preserve any other relationship options already configured by your application.
This changes ORM loading behavior only; foreign keys and database schemas are
unchanged, and no database migration is needed.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#81](https://github.com/usecross/cross-auth/pull/81)

0.31.0 - 2026-09-18
-------------------

Add shared SQLModel bases for typed model access and explicit session sorting.
The storage adapters now require table models to inherit the corresponding base
from `cross_auth.storage.sqlmodel`:

- User models: `SQLModelUser`.
- Social account models: `SQLModelSocialAccount`.
- Session models: `SQLModelSession`.

**Breaking change:** models that only inherit `SQLModel` are no longer accepted
by these adapters. Update their base classes when upgrading; otherwise storage
initialization raises `TypeError`. Apply this change to database models, not
shared API request or response schemas.

Existing field declarations can remain as overrides. Applications still define
IDs, relationships, verification, provider credential fields, and identity
constraints. Property-backed verification and credentials remain supported.
Session models inherit timestamps, client metadata, and the computed `status`
property. Review the resulting columns and indexes before generating migrations;
no database migration is needed if the schema is unchanged.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#80](https://github.com/usecross/cross-auth/pull/80)

0.30.0 - 2026-09-17
-------------------

Authenticated linking with `allow_login: true` can now enable sign-in for an
existing connection after provider verification and ownership checks.
Previously, this option only applied to new connections. Omitting it or setting
it to `false` preserves an existing account's login eligibility. Ordinary
sign-in and connection flows do not enable login for connection-only accounts.

Custom account storage adapters must accept `enable_login: bool = False` in
`update_social_account`. When true, enable login and save credentials
atomically, enforcing one login owner per provider identity. When false, leave
the stored login flag untouched. The SQLModel adapter relies on the required
database ownership constraints and rolls back credential changes when promotion
conflicts with another login owner. Shared schemas must have the unique
login-identity index installed before promotion is used; the adapter does not
validate or install database constraints.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#79](https://github.com/usecross/cross-auth/pull/79)

0.29.0 - 2026-09-17
-------------------

Expose `get_bearer_token(request)` for applications that provide their own token
verification. Session resolution uses the same helper. Missing headers,
non-Bearer schemes, and whitespace-only credentials return `None`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#78](https://github.com/usecross/cross-auth/pull/78)

0.28.0 - 2026-09-17
-------------------

OAuth client redirects now require per-client registration through
`config["client_redirect_uris"]` or a `get_client(client_id)` callback returning
an `OAuthClient`. This supports hardcoded and database-backed applications with
shared redirect validation. Replace `allowed_client_ids` with a registration
source; the old setting raises a migration error at startup. `trusted_origins`
no longer authorizes client redirects. Without registrations, `/authorize` and
`/link` reject clients; session login and connection flows remain available.

Redirects are checked before sending errors to a client and checked again when
completing pending callbacks or redeeming codes. Matching preserves the original
URL string, including scheme, port, path, and query. Native `OAuthClient`
registrations also support exact reverse-domain private-use URI schemes and HTTP
loopback redirects on `127.0.0.1` or `[::1]`, where only the port may vary.
Client lookup results are not cached; applications can remove or disable
registrations without restarting Cross-Auth. Existing sessions are not revoked
by client removal. Registrations use ASCII URI spelling, with non-ASCII paths
percent-encoded and international hostnames in punycode. Pending flows whose
client/callback is no longer registered must restart after the configuration is
updated.

Link redemption rejects malformed request bodies and verifiers without consuming
the code. Expiry is enforced at the deadline and checked again after atomic
consumption, before contacting the provider. Concurrent redemption still allows
only one provider exchange. Non-ASCII PKCE challenges and verifiers return an
authentication error instead of raising encoding/comparison errors.

The security integration guide documents application-owned CSRF protection and
shared rate limits, including FastAPI dependencies and provider-callback
exemptions. Cross-Auth does not install these protections automatically.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#77](https://github.com/usecross/cross-auth/pull/77)

0.27.0 - 2026-09-17
-------------------

OIDC validation now requires issuer, subject, audience, expiry, and issued-at
claims. Missing or malformed claims and malformed JWT headers fail with
`invalid_token`. Native sign-in nonce checks reject empty and malformed values
without unexpected comparison errors, while retaining raw and SHA-256 matching.

Browser OIDC flows now generate, retain, and validate a nonce for each login,
connection, or link attempt. Static nonce extras cannot override it. Pending
OIDC attempts started before the upgrade must restart. Custom
`build_authorization_url`, `build_authorization_params`, and `fetch_user_info`
overrides must accept and forward the optional `provider_data` keyword.
Providers can generate per-attempt data with `get_authorization_data()`;
Cross-Auth retains it through callbacks and link redemption. Native `nonce=`
remains available; applications own native challenge binding and single-use
consumption.

The minimum PyJWT version is now 2.10.1, which fixes partial issuer matching and
supports the issuer lists used by Google.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#76](https://github.com/usecross/cross-auth/pull/76)

0.26.1 - 2026-09-17
-------------------

Sliding session refresh now atomically rejects revoked or expired sessions. A
revocation between the initial lookup and refresh no longer authenticates the
request or extends its cookie. Custom session adapters must make `refresh`
conditional on an unrevoked session whose stored expiry is at or after the
supplied `updated_at`; rejected refreshes return `None` without changing
storage.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#75](https://github.com/usecross/cross-auth/pull/75)

0.26.0 - 2026-09-17
-------------------

Disconnecting a provider account now checks the current login methods and
deletes in one storage transaction. Concurrent disconnect requests cannot remove
both of a user's last two login identities. Integration-only connections do not
count as login alternatives; usable passwords do.

Custom account storage adapters must implement `disconnect_social_account` with
same-user serialization and atomic validation/deletion. SQLModel implements it
for PostgreSQL and SQLite. After-disconnect hooks run only after deletion
commits. The low-level `delete_social_account` method remains unchecked for
app-owned cleanup; HTTP disconnect routes always use the protected operation.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#74](https://github.com/usecross/cross-auth/pull/74)

0.25.0 - 2026-09-17
-------------------

New-user signup now commits the user, provider identity, and required
application rows together. A failed identity write or before-create hook rolls
back the whole signup. After-create hooks run only after that transaction
commits.

Custom account storage adapters must implement `create_user_with_identity` with
one transaction. SQLModel provides this operation and a public `build_user`
extension for related application records. Move external side effects to after
hooks; failures there cannot undo committed signup. Concurrent signup conflicts
retain the backend integrity error and roll back the losing request's records.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#73](https://github.com/usecross/cross-auth/pull/73)

0.24.0 - 2026-09-16
-------------------

Provider connections now support opt-in sharing with
`account_linking.allow_shared_connections=True`. Exclusive ownership remains the
default and requires a unique provider identity. Shared connections require
per-user identity uniqueness and a partial unique login-owner index. The flag
controls application policy; the matching schema enforces concurrent writes.

SQLModel attachment relies on database constraints instead of explicit table
locks. Same-owner creation retries are idempotent. Other failed inserts retain
the original database integrity error. Reconnecting never implicitly enables
login.

Application-owned tables need an explicit migration. See the storage guide for
both schemas and duplicate-detection queries. Custom stores must support scoped
social-account lookups and `has_social_account`, and enforce ownership through
their schema. Unfiltered lookups raise when several connections match.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#72](https://github.com/usecross/cross-auth/pull/72)

0.23.0 - 2026-09-16
-------------------

OAuth callbacks now require the browser that started the flow. Each attempt uses
an expiring, single-use state and a separate HttpOnly cookie. Connect callbacks
recheck the signed-in user; link finalization checks the user and provider and
consumes the link code atomically. Apple form-post callbacks continue through a
GET so SameSite=Lax cookies can be checked.

Existing sessions remain valid. In-flight OAuth and link requests from earlier
versions must be restarted. Deploy the initiation, callback, and finalize-link
endpoints together: the new state namespace is intentionally incompatible with
old workers. Browser clients calling the link endpoint across origins must use
`credentials: "include"` and credentialed CORS to accept its binding cookie.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#71](https://github.com/usecross/cross-auth/pull/71)

0.22.8 - 2026-09-16
-------------------

Social accounts with `is_login_method=False` can no longer authenticate through
browser, authorization-code, or native ID-token sign-in. Rejected attempts leave
stored credentials unchanged and issue no session or authorization code.
Authenticated account connection and linking remain available.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#69](https://github.com/usecross/cross-auth/pull/69)

0.22.7 - 2026-09-16
-------------------

Native ID-token sign-in now derives authentication identity exclusively from
verified provider claims. Caller-supplied `user_info`, including metadata
returned by `oauth.id_token` before hooks, accepts only `name`, `first_name`,
`last_name`, and `picture`; all other keys are ignored. Applications that
previously passed custom fields through this parameter should move that mapping
to trusted account creation hooks. Provider claim mapping remains customizable
through `extract_user_info_from_claims` and `validate_user_info`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#68](https://github.com/usecross/cross-auth/pull/68)

0.22.6 - 2026-08-31
-------------------

Custom OAuth providers can now return `TokenResponse` or `TokenErrorResponse`
directly from `parse_token_response`. The `OAuth2TokenEndpointResponse` wrapper
has been removed; providers overriding this hook should return the contained
success or error model directly. Built-in token exchange behavior and response
formats are unchanged.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#65](https://github.com/usecross/cross-auth/pull/65)

0.22.5 - 2026-08-31
-------------------

FastAPI applications using sliding sessions now authenticate users and renew
session cookies from one consistent session lookup. This prevents session
changes between cookie renewal and user loading while preserving existing
cookie, bearer token, and custom request resolver behavior.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#64](https://github.com/usecross/cross-auth/pull/64)

0.22.4 - 2026-08-31
-------------------

Password authentication now uses consistent timing-safe checks for existing,
unknown, and passwordless accounts through both `CrossAuth.authenticate` and the
OAuth password grant. This reduces account-enumeration risk without changing
successful or failed authentication responses.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#62](https://github.com/usecross/cross-auth/pull/62)

0.22.3 - 2026-08-31
-------------------

CrossAuth now calls `AccountsStorage.find_user_by_email` once when an OAuth
identity has no linked social account. This removes redundant storage work for
new sign-ins while preserving normalized-email, automatic-linking,
account-conflict, and verified-email behavior.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#61](https://github.com/usecross/cross-auth/pull/61)

0.22.2 - 2026-08-17
-------------------

OAuth token exchanges now preserve recoverable provider errors, such as GitHub's
`bad_verification_code`, so expired authorization codes are returned to the
client instead of being reported as server failures. Expected rejections are
logged at info level, while genuine provider and response failures retain
server-error handling. Token requests now use a configurable 10-second timeout;
timeouts are reported as `temporarily_unavailable` without retrying the one-time
authorization code, so clients can restart the authorization flow safely.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#57](https://github.com/usecross/cross-auth/pull/57)

0.22.1 - 2026-08-13
-------------------

OAuth callback routes now use distinct OpenAPI operation IDs for GET and POST
requests. This removes FastAPI's duplicate operation ID warning and allows
OpenAPI client generators to produce unambiguous callback methods while
preserving the existing operation ID for standard GET callbacks.

This release was contributed by [@YuriiMotov](https://github.com/YuriiMotov) in [#52](https://github.com/usecross/cross-auth/pull/52)

Additional contributors: [@patrick91](https://github.com/patrick91)

0.22.0 - 2026-08-13
-------------------

Cross Auth now exposes typed `user.create`, `social_account.create`, and
`social_account.update` lifecycle events through the existing `CrossAuth.before`
and `CrossAuth.after` hook system. Before hooks can enforce signup policy,
customize writable account fields, and provide app-specific `extra_fields`;
after hooks can observe committed account changes. The hooks run consistently
across browser OAuth, native ID-token sign-in, connect, and finalize-link flows.

The built-in SQLModel account storage validates and writes mapped extra fields,
supports writable `email_verified` aliases, and keeps transaction ownership in
`create_user`. Apps that need related rows in that transaction can override the
private `_build_user` escape hatch. Tokenless social-account models can omit the
five credential columns by listing them in `excluded_social_account_fields`,
while still exposing readable properties for the credential values required by
the core account protocol.

This release replaces the SQLModel-specific `on_signup`, `after_signup`,
`build_user`, `build_social_account_create_values`, and
`build_social_account_update_values` extension methods. Custom `AccountsStorage`
implementations must also accept the optional `extra_fields` argument on user
and social-account writes.

`RedisStorage.from_url()` now creates and owns a reusable redis-py client.
Applications should call `close()` during shutdown; clients passed directly to
`RedisStorage(...)` remain caller-owned.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#53](https://github.com/usecross/cross-auth/pull/53)

0.21.0 - 2026-08-13
-------------------

OAuth callback errors that occur when the stored auth request is missing or
expired no longer return a bare JSON 400. The callback endpoint is a top-level
browser navigation, so those responses stranded real users — anyone who idled
past the state's 10-minute TTL on a provider's consent screen, resumed an
abandoned tab, or refreshed the single-use callback URL — on a JSON document on
the API origin with no way back to the app.

These dead-ends now redirect (302) to `default_next_url` — the same
operator-configured fallback the success paths already use — with the error in
the query string:

- an unknown or expired `state` redirects with `error=session_expired`,
- a callback carrying no `state` at all redirects with `error=invalid_request`,
- a provider-reported error arriving with an unknown `state` passes the
  provider's own error code through.

Each redirect also carries a human-readable `error_description`. Apps can match
on `error=session_expired` to show a "your session expired, please try again"
message. Callbacks whose auth request is still available are handled exactly as
before.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#55](https://github.com/usecross/cross-auth/pull/55)

0.20.1 - 2026-07-06
-------------------

A token-less sign-in — `sign_in_with_id_token`, where no OAuth code exchange
happens — no longer overwrites provider credentials stored on the social account
by an earlier web flow. Previously a repeat sign-in through the native path
nulled the stored access/refresh tokens and scope, silently breaking apps that
call the provider's API later (e.g. a Google refresh token used for background
calendar sync). Identity fields (`provider_email`, `provider_email_verified`,
user info) still refresh from the new token's claims; a web code exchange, which
always carries an access token, updates credentials exactly as before.

The `SocialAccount` protocol now declares the credential fields (`access_token`,
`refresh_token`, their expiries, and `scope`) as read-only properties. Storages
were already required to accept them as
`update_social_account`/`create_social_account` keyword arguments; declaring
them readable is what lets core preserve stored values, and models built for the
documented adapters already expose them.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#51](https://github.com/usecross/cross-auth/pull/51)

0.20.0 - 2026-07-06
-------------------

New
`CrossAuth.sign_in_with_id_token(provider, id_token, *, user_info=None, nonce=None)`
signs in native/SDK logins — Apple's ASAuthorization, Google's Credential
Manager — by validating the provider id_token against its JWKS and then finding
or creating the user through the same core the web OAuth callback uses:
normalized email lookup, the account-linking policy gate, and the
accounts-storage signup hooks. Apps no longer need to hand-roll the
find-or-create around `validate_id_token` (and silently skip email normalization
and the auto-link safety gate while doing so). `user_info` overlays the token
claims for data providers deliver outside the token, such as Apple's
first-authorization name; `nonce`, when given, must match the token's nonce
claim raw or SHA-256 hashed. Returns `(user, created)`; pair it with
`issue_session_token` for a bearer token. The new `oauth.id_token` before/after
hooks run around the flow, and only `OIDCProvider` subclasses support it —
providers without id_tokens (e.g. GitHub) raise a clear error.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#50](https://github.com/usecross/cross-auth/pull/50)

0.19.0 - 2026-07-05
-------------------

New `CrossAuth.issue_session_token(user_id, *, max_age=None, metadata=None)`
mints a revocable opaque bearer token programmatically — for clients that
authenticate outside the built-in `/token` endpoint and outside a browser, such
as a GraphQL sign-in mutation for a native app or a CLI. It returns the raw
token together with the created session record, honors a per-call `max_age`
(e.g. longer-lived mobile sessions than browser cookies), stores the usual
session metadata, and the token resolves through `get_current_user` and revokes
through the existing session-management APIs. No cookie is set, and the new
`session.issue` before/after hooks run around the creation — so programmatic
issuance goes through the same policy and audit surface as cookie logins and
`/token` grants (block suspended users, clamp requested lifetimes, audit issued
sessions). The raw token is never exposed to hooks.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#49](https://github.com/usecross/cross-auth/pull/49)

0.18.0 - 2026-07-05
-------------------

`get_current_user`, `require_current_user`, and `get_current_session` now take
only the request, so one API serves FastAPI dependencies and direct calls
(shared-context builders, GraphQL resolvers, template helpers) alike. Rolling
the sliding-session cookie moved out of the read path into the new
`SessionCookieMiddleware`: reads that refresh a session queue the rolled cookie
on the request state, and the middleware delivers it on whatever response the
handler produces — including responses returned directly (redirects, streaming,
server-rendered pages), which the previous dependency-injected `Response`
mechanism silently could not reach. If a session refreshes without the
middleware installed, Cross-Auth warns instead of letting the browser cookie
lapse silently.

**Upgrade note:** drop the `response` argument from `get_current_user`,
`require_current_user`, and `get_current_session` calls, and if you configure
`update_age`, add `app.add_middleware(SessionCookieMiddleware)`. `login()` and
`logout()` are unchanged. Without `update_age` the middleware is unnecessary.

The storage record protocols (`SocialAccount`, `User`, `SessionRecord`) now
declare their data members as read-only properties, so concrete models satisfy
them structurally under precise type checkers like `ty`: attributes were checked
invariantly, which rejected models that narrow a field (e.g. a non-nullable
`provider_email_verified`) — including the built-in SQLModel adapters
themselves. Core only ever reads these members, so nothing changes at runtime.
`User.email` is now typed `str | None` to match reality (apps may hold users
without an email; core never reads it — lookups go through
`find_user_by_email`), and the `SocialAccount` protocol is now exported from
`cross_auth`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#48](https://github.com/usecross/cross-auth/pull/48)

0.17.0 - 2026-07-03
-------------------

This release adds built-in storage adapters, normalizes emails across every
lookup and signup, and hardens transient OAuth state so abandoned flows don't
linger and callbacks can't be replayed.

- **Built-in storage adapters**: `SQLModelSessionStorage` and
  `SQLModelAccountsStorage` (`cross-auth[sqlmodel]`) implement the session and
  accounts storage protocols on your own SQLModel models, with signup hooks
  (`build_user`, `on_signup`, `after_signup`), query filters, keyset cursor
  pagination that raises `InvalidCursorError` for bad cursors, and model
  validation at construction. `RedisStorage` (`cross-auth[redis]`) implements
  `SecondaryStorage` on a synchronous redis-py client.
- Emails are now trimmed and lowercased before every user lookup and creation —
  password login, the token endpoint, OAuth signup, and account linking all go
  through it. Pass `normalize_email=` to `CrossAuth` to customize the
  normalization.
- Transient OAuth state (authorization requests, auth codes, link codes) is now
  stored with a 10-minute TTL, so abandoned flows no longer accumulate in
  storage. The authorization-request state is also single-use: it's consumed on
  the callback, so a replayed callback is rejected instead of staying valid
  until the TTL expires.
- New public helpers: `session_status`, the canonical active/expired/revoked
  derivation used by the storage adapters, and `normalize_email`.

**Upgrade note:** if you're upgrading from 0.16 or earlier and any stored emails
aren't already lowercase, backfill them before upgrading — e.g.
`UPDATE "user" SET email = lower(trim(email))` — and resolve any duplicate rows
that produces. Skipping this means existing users with non-lowercase stored
emails will fail password login, and OAuth sign-ins can create duplicate
accounts instead of matching the existing one.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#44](https://github.com/usecross/cross-auth/pull/44)

0.16.0 - 2026-05-25
-------------------

This release adds durable session storage support, session management APIs, and
a FastAPI example dashboard for listing and revoking sessions. The built-in
`/token` endpoint now issues revocable opaque session tokens when
`session_storage` is configured. The old `create_token` callback has been
removed; supply a `token_issuer` instead to mint custom tokens (e.g. JWTs).

This release was contributed by [@patrick91](https://github.com/patrick91) in [#42](https://github.com/usecross/cross-auth/pull/42)

0.15.0 - 2026-05-19
-------------------

This release makes auth routes and hooks synchronous, allowing applications that
use synchronous dependencies such as database clients to run auth logic without
blocking the event loop.

It also updates Cross Auth to use `cross-web`'s synchronous `HTTPRequest`
wrapper.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#38](https://github.com/usecross/cross-auth/pull/38)

0.14.1 - 2026-05-18
-------------------

This release lowers the log level for expected OAuth callback errors so they no
longer trigger error-level alerts on routine user actions.

When a user denies consent at the provider (`access_denied`), the OAuth callback
handler now logs at `INFO` instead of `ERROR`. Unexpected provider errors (e.g.
`invalid_request`) continue to be logged at `ERROR`.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#39](https://github.com/usecross/cross-auth/pull/39)

0.14.0 - 2026-05-14
-------------------

Add a new OAuth provider for Google, with local ID token validation against
Google's JWKS endpoint.

This release also includes a few related improvements to the OAuth2 / OIDC base
classes:

- `OAuth2Provider` now accepts an `extra_authorization_params` keyword argument
  for appending custom query parameters to the authorization URL (e.g. Google's
  `access_type=offline`, `prompt=consent`, `hd`, `include_granted_scopes`).
  Provider-controlled parameters such as `state`, `client_id`, and
  `redirect_uri` cannot be overridden.
- `OIDCProvider.issuer` now accepts either a single string or a list of strings
  to support providers (like Google) that emit ID tokens with multiple valid
  issuer forms.
- OIDC JWKS caching now honors the `Cache-Control: max-age` header from the
  provider's JWKS response (clamped between 5 minutes and 24 hours) instead of
  using a fixed 24-hour TTL, so caches no longer outlive the provider's key
  rotation window.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#37](https://github.com/usecross/cross-auth/pull/37)

0.13.1 - 2026-04-27
-------------------

This release fixes the OpenAPI schema for disconnecting a specific linked OAuth
account.

The `DELETE /{provider}/social-accounts/{social_account_id}` route now documents
its required `social_account_id` path parameter, so generated clients and API
docs correctly show the account-specific disconnect endpoint.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#35](https://github.com/usecross/cross-auth/pull/35)

0.13.0 - 2026-04-26
-------------------

This release adds support for disconnecting linked OAuth provider accounts.

Applications can now expose `DELETE /{provider}/social-accounts` to disconnect
the current user's provider account when only one account for that provider is
connected, or `DELETE /{provider}/social-accounts/{social_account_id}` to
disconnect a specific linked account.

Cross Auth prevents users from removing their only login method by checking for
a usable password or another login-enabled social account. The new
`oauth.disconnect` hooks let applications block disconnects, revoke provider
tokens, clear caches, or audit successful account removals.

Storage backends can support this flow through new social-account lookup,
listing, and deletion methods on the accounts storage protocol.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#34](https://github.com/usecross/cross-auth/pull/34)

0.12.0 - 2026-04-24
-------------------

This release adds a typed lifecycle hook system for Cross-Auth. Applications can
now register `before` and `after` callbacks around authentication, session,
OAuth, account-linking, and token issuance flows.

Highlights:

- add typed hook events and a `HookRegistry` for core auth lifecycle events
- expose `auth.before(...)` and `auth.after(...)` on the FastAPI `CrossAuth`
  integration
- support hooks for password authentication, session login/logout, OAuth
  authorize/callback/link/finalize-link, and token password/authorization-code
  grants
- allow `before` hooks to block flows with `CrossAuthException` or replace event
  data with updated dataclass instances
- use framework-neutral `cross_web` request and response objects in hook event
  payloads
- add documentation and examples for choosing the right hook and implementing
  common policy, audit, metrics, and provisioning logic
- add CI type checking with `ty`

This release was contributed by [@patrick91](https://github.com/patrick91) in [#28](https://github.com/usecross/cross-auth/pull/28)

0.11.0 - 2026-04-24
-------------------

This release adds provider-level hooks for advanced OAuth flows. Providers now
receive the incoming request when building authorization URLs, can intercept
callbacks before the standard OAuth handler runs, and can post-process final
redirect responses.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#32](https://github.com/usecross/cross-auth/pull/32)

0.10.0 - 2026-04-23
-------------------

This release adds session-based social login support to `CrossAuth` and the
FastAPI integration.

Highlights:

- add a browser-session OAuth flow so social login can complete directly into a
  session cookie
- expand the FastAPI example app to demonstrate password login, social login,
  session account linking, and the separate SPA auth-code flow together
- add end-to-end coverage for the FastAPI + SPA example setup

This release was contributed by [@patrick91](https://github.com/patrick91) in [#30](https://github.com/usecross/cross-auth/pull/30)

0.9.1 - 2026-03-26
------------------

This release improves error logging in the OAuth2 flow to aid debugging
authentication failures.

- `get_user_info` now logs the endpoint URL, HTTP status code, response body,
  and granted token scope when the provider API returns an error.
- `exchange_code` now logs the token type, granted scope, and expiry after a
  successful token exchange (at DEBUG level).
- GitHub provider's email fetch logs the same details on failure.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#27](https://github.com/usecross/cross-auth/pull/27)

0.9.0 - 2026-03-17
------------------

This release exposes a `prepare_link` method on `OAuth2Provider` which allows to
create custom versions of `initiate_link`

This release was contributed by [@patrick91](https://github.com/patrick91) in [#26](https://github.com/usecross/cross-auth/pull/26)

0.8.0 - 2026-02-22
------------------

This release adds Apple Sign In support via a new OIDC base provider.

Key changes:

- Added `OIDCProvider` base class for OpenID Connect providers, with JWT
  id_token validation against provider JWKS endpoints and automatic key rotation
  handling.
- Added `AppleProvider` for Apple Sign In, supporting ES256 JWT client secret
  generation, `form_post` response mode, and Apple-specific id_token parsing.
- `AppleProvider` now accepts individual constructor args (`client_id`,
  `team_id`, `key_id`, `private_key`) instead of a config object, matching the
  pattern used by other providers.
- Made `client_secret` optional in `OAuth2Provider` for providers like Apple
  that generate it dynamically.
- Renamed `fetch_user_info`/`get_user_info_from_token_response` to
  `get_user_info` for consistency across providers.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#25](https://github.com/usecross/cross-auth/pull/25)

0.7.0 - 2026-02-17
------------------

This release updates the FastAPI session API so `CrossAuth.login()` and
`CrossAuth.logout()` set cookies directly on a provided `Response` rather than
returning cookie objects. Tests and docs were updated to reflect the new usage.

This release was contributed by [@patrick91](https://github.com/patrick91) in [#24](https://github.com/usecross/cross-auth/pull/24)

0.6.0 - 2026-02-16
------------------

This release adds session support via the FastAPI `CrossAuth` class
(`cross_auth.fastapi.CrossAuth`) with high-level `login()` and `logout()`
methods for session management.

- `CrossAuth` class with `authenticate()`, `login()`, `logout()`,
  `get_current_user()`, and `require_current_user()` public methods
- `login(user_id, response=...)` creates a session and sets the cookie on the response
- `logout(request, response=...)` deletes the session and clears the cookie on the response
- `get_current_user()` as a FastAPI dependency with optional `raise_on_missing`
- Server-side session expiry via `expires_at`, enforced on read
- Constant-time password comparison to prevent timing attacks
- `SessionData`, `SessionConfig`, `AccountsStorage`, and `SecondaryStorage`
  exported from `cross_auth`

This release was contributed by [@patrick91](https://github.com/patrick91) in [#21](https://github.com/usecross/cross-auth/pull/21)

0.5.0 - 2026-01-12
------------------

Added `POST /{provider}/link` endpoint for initiating account link flows.

This is the recommended way to start linking a social account. It accepts a JSON body with the OAuth parameters and returns the provider's authorization URL. Authentication happens via the standard `Authorization` header, so tokens never appear in URLs.

### Usage

```javascript
// POST /api/v1/github/link
const response = await fetch("/api/v1/github/link", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    Authorization: `Bearer ${accessToken}`,
  },
  body: JSON.stringify({
    redirect_uri: "https://example.com/callback",
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
    client_id: "my_app",
  }),
})

const { authorization_url } = await response.json()
window.location.href = authorization_url
```

### Breaking Change

The `response_type=link_code` parameter on the `GET /{provider}/authorize` endpoint is no longer supported. Use the new `POST /{provider}/link` endpoint instead.

0.4.0 - 2026-01-12
------------------

This release adds support for `client_id` validation, which is now required when calling `/authorize`.

**Before:**
```
GET /github/authorize?redirect_uri=...&response_type=code&code_challenge=...&code_challenge_method=S256
```

**After:**
```
GET /github/authorize?client_id=my_app&redirect_uri=...&response_type=code&code_challenge=...&code_challenge_method=S256
```

The same `client_id` must be sent in the token exchange request.

0.3.0 - 2026-01-02
------------------

Add secure account linking for social authentication providers.

**New features:**

- Configurable `account_linking` settings:
  - `enabled`: Enable/disable account linking (required for both manual and automatic linking)
  - `allow_different_emails`: Allow linking accounts with different emails
- Manual account linking via `response_type=link_code` flow
- Automatic account linking by email during login

**Security improvements:**

- Fail fast at authorize time if linking is disabled (better UX)
- Email verification checks for untrusted providers
- Link codes are bound to the user who initiated the flow

0.2.0 - 2025-12-23
------------------

Add `id_token` field to `TokenResponse` for OpenID Connect support. This optional field holds the ID token returned alongside the access token in OIDC flows.

0.1.3 - 2025-12-23
------------------

This release adds missing `__init__.py` files

0.1.2 - 2025-12-23
------------------

# GitHub provider: fallback to username when name is not set

Some GitHub users don't have a display name configured on their profile. Previously, this would result in `name` being `null` in the user info. Now, we fall back to using the GitHub username (`login`) when `name` is not set, ensuring users always have a display name.

0.1.1 - 2025-11-24
------------------

Initial release