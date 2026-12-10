---
release type: minor
---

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
