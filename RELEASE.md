---
release type: minor
---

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
