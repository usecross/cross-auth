---
title: Security Integration
description:
  Protect authentication routes with application CSRF checks and rate limits.
order: 7
section: Guides
---

## What the application must provide

Cross-Auth does not install general CSRF protection or rate limiting. Apply both
at your application's HTTP boundary, including routes you write around
`authenticate()`, `sign_in_with_id_token()`, `resolve_id_token_user()`,
`login()`, `logout()`, `change_password()`, session revocation, and device
approval. `SessionCookieMiddleware` only delivers refreshed session cookies.

Browser OAuth callbacks have their own protection: expiring, single-use state,
an initiating-browser binding cookie, provider binding, PKCE where supported,
and a managed nonce for OIDC. These checks do not authorize unrelated browser
requests. Cross-Auth does not configure CSRF or CORS; configure both in your
application. `OAuthServer(get_client=...)` registers OAuth client callbacks; it
does not grant permission to make cookie-authenticated requests.

Route paths below are relative to where you include `auth.router`:

| Route                                                                          | Application protection                                                                                                                                                                        |
| ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /{provider}/connect`                                                      | Check browser origin or a CSRF token before starting an account connection, even though this route uses GET.                                                                                  |
| `POST /{provider}/link`, `POST /{provider}/finalize-link`                      | Require CSRF protection when browser cookies can authenticate the request.                                                                                                                    |
| `DELETE /{provider}/social-accounts[/id]`                                      | Require CSRF protection and retain Cross-Auth's ownership checks.                                                                                                                             |
| `GET` or `POST /{provider}/callback`                                           | Keep Cross-Auth's OAuth checks. Exempt these exact routes from ordinary form-CSRF checks so provider callbacks work. Rate-limit them.                                                         |
| `GET /{provider}/login`, `GET /{provider}/authorize`                           | Rate-limit authorization starts and temporary-state allocation.                                                                                                                               |
| `POST /token`                                                                  | Rate-limit credential verification and token issuance. This endpoint returns a bearer token; it does not authenticate through the browser's session cookie or set that cookie.                |
| `POST /logout`                                                                 | Require CSRF protection when the session cookie authenticates the request. A request that only sends `Authorization: Bearer` carries no ambient credential.                                   |
| `DELETE /sessions/{id}`, `POST /sessions/revoke-others`                        | Require CSRF protection when the session cookie authenticates the request, as for `/logout`. `GET /sessions` revokes nothing; like any authenticated request it can extend a sliding session. |
| `POST /device/code`                                                            | Rate-limit it: each call stores a request. Like `/token`, the device calls it without cookies, so exempt it from browser CSRF checks.                                                         |
| `GET /device`                                                                  | Rate-limit lookups per user and per IP: user codes are short enough to type, so unlimited guesses would find other people's pending requests.                                                 |
| `POST /device/approve`, `POST /device/deny`                                    | Require CSRF protection: an approval hands a session for the user to another device. Rate-limit them like the lookup.                                                                         |
| Your endpoints that call `start_device_authorization` or `redeem_device_code`  | Rate-limit them as `POST /device/code` and `POST /token`. The device calls them without cookies, so exempt them from browser CSRF checks.                                                     |
| Your password/native login, logout, password-change, session-revocation routes | Apply CSRF checks to browser endpoints, including login before a user has a session. Use POST or DELETE for mutations. Apply rate limits before calling Cross-Auth.                           |

## Protect browser requests in FastAPI

Use your application's CSRF middleware or dependency. If it uses CSRF tokens,
validate a session-bound token from a header or form field before the mutation.
Keep tokens out of URLs. `SameSite` and CORS alone do not cover all browser
request patterns. See
[OWASP's CSRF guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html).

The following dependency implements a strict Origin/Referer policy for a browser
application. It rejects missing and `null` origins instead of allowing an
unverified request. Set exact public origins, including scheme and any
nondefault port; do not derive the allowlist from the request's Host or
forwarded headers.

```python
from urllib.parse import urlsplit

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse

BROWSER_ORIGINS = {"https://app.example.com"}


def require_browser_origin(request: Request) -> None:
    origin = request.headers.get("origin")

    if origin is None:
        try:
            referer = urlsplit(request.headers.get("referer", ""))
            origin = f"{referer.scheme}://{referer.netloc}"
        except ValueError:
            origin = None

    if origin not in BROWSER_ORIGINS:
        raise HTTPException(403, "Untrusted browser request")


# Use the same provider list passed to CrossAuth(providers=providers, ...).
callback_posts = {f"{provider.id}_callback_post" for provider in providers}
connect_starts = {f"{provider.id}_connect" for provider in providers}


def protect_auth_browser_requests(request: Request) -> None:
    operation = request.scope["route"].operation_id

    if operation in callback_posts or operation in {"token", "device_authorization"}:
        return

    if request.method in {"GET", "HEAD", "OPTIONS"}:
        if operation not in connect_starts:
            return

    require_browser_origin(request)


app.include_router(
    auth.router,
    prefix="/auth",
    dependencies=[Depends(protect_auth_browser_requests)],
)


@app.post("/logout", dependencies=[Depends(require_browser_origin)])
def logout(request: Request):
    response = JSONResponse({"ok": True})
    auth.logout(request, response=response)
    return response
```

Attach `require_browser_origin` to your browser login and session-management
routes too. FastAPI supports these dependencies when
[including a router](https://fastapi.tiangolo.com/tutorial/bigger-applications/#include-an-apirouter-with-a-custom-prefix-tags-responses-and-dependencies).
The operation IDs above are those supplied by Cross-Auth; adjust the dispatch if
you customize them. Register each router only once, with its protections.

This policy requires an allowed Origin or Referer even for direct navigation to
`/connect`. A browser with both headers suppressed will be rejected; use your
application's CSRF-token mechanism if you need to support that case. Exempt only
the provider callback routes from an outer CSRF middleware, not all of `/auth`.
Apple's cross-site form POST must reach the callback handler; Cross-Auth then
redirects to a GET continuation to verify the initiating browser's binding.

A bearer-only API can use a different policy if it never accepts ambient browser
credentials. Do not bypass CSRF checks just because an Authorization header is
present: Cross-Auth's default resolver prefers a valid session cookie over a
bearer token. Keep cookie-authenticated and bearer-only entry points explicit.

## Apply limits before expensive work

Place request limits in your gateway, ASGI middleware, or FastAPI dependencies.
Cover authorization starts, callbacks, `/token`, account changes, and your own
credential endpoints. Middleware or a gateway can also enforce body-size limits
before FastAPI parses the request body.

Use shared atomic counters across workers. An in-process dictionary and
`SecondaryStorage.get()` followed by `set()` do not provide that guarantee. For
example, an application with Redis can use a small
[atomic counter script](https://redis.io/docs/latest/commands/incr/):

```python
import os

from redis import Redis
from redis.exceptions import RedisError

limit_store = Redis.from_url(
    os.environ["AUTH_RATE_LIMIT_REDIS_URL"],
    socket_connect_timeout=1,
    socket_timeout=1,
)
count_attempt = limit_store.register_script("""
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return count
""")


def limit_auth_requests(request: Request) -> None:
    # Configure your server to trust forwarded addresses only from your proxy.
    address = request.client.host if request.client else "unknown"
    operation = request.scope["route"].operation_id

    try:
        count = count_attempt(
            keys=[f"auth-limit:ip:{operation}:{address}"],
            args=[60],
        )
    except RedisError as exc:
        raise HTTPException(503, "Authentication temporarily unavailable") from exc

    if int(count) > 60:
        raise HTTPException(429, "Too many requests", headers={"Retry-After": "60"})
```

Add `Depends(limit_auth_requests)` to the same `include_router` dependencies
list, and to your own login routes. This is a starting point for a
per-operation, per-IP budget, not a complete credential-attack policy. Tune the
example's 60-attempt/60-second limit for your traffic, including shared networks
and callback retries. The example denies requests when the limiter is
unavailable; make the outage policy explicit in your deployment.

Add an account/normalized-identifier budget to password verification so changing
IP addresses does not reset every limit. Count attempts before verification,
including unknown accounts, with the same external error behavior. Bound the
window and avoid permanent lockouts an attacker could trigger against another
user. See
[OWASP's login-throttling guidance](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#login-throttling).

### Where hooks fit

`before("authenticate")` can enforce an account-level budget before password
verification, using the event's email and your application's shared limiter. It
has no request or source IP. The legacy `/token` password grant calls
`before("token.password")`, not `before("authenticate")`; protect both if that
grant is enabled with `OAuthServer(password_grant=True)`, or leave the
deprecated grant off (the default). `before("oauth.id_token")` runs before
ID-token validation but has only the provider name, raw token, and supplied user
metadata. Those inputs do not establish a trusted user identity, and the hook
has no request or source IP. Apply the request limit outside these hooks.

Before hooks can reject with `CrossAuthException`; after hooks run too late to
block the operation. `/token` converts hook errors into HTTP 400 OAuth errors,
so use the HTTP dependency or middleware for a real HTTP 429 and `Retry-After`.
Your own routes must handle `CrossAuthException` from direct method calls.

## Change passwords

`auth.change_password()` signs the user's other devices out when they change
their password, so a stolen session does not outlive the change the user makes
to lock an attacker out. It needs the current password, so a stolen session
alone cannot change the password and sign the real user out everywhere. A user
without a password, such as one who signed up with a provider, sets a first one
without it. See
[Change a Password](/docs/session-authentication#change-a-password).

Protect your password-change route like a login: require CSRF protection when
the session cookie authenticates it, and rate-limit it per account, since it
checks a password.

Only `change_password()` revokes sessions. A password set any other way, such as
from a reset link or an admin page, leaves the user's sessions signed in until
you revoke them with `auth.revoke_all_sessions(user_id=...)`. The same goes for
other changes that should sign devices out, such as a new email address or a
reset second factor: call
`auth.revoke_other_sessions(user_id=..., keep_session_id=...)` or
`auth.revoke_all_sessions(user_id=...)`.

## Approve devices

The [device authorization grant](/docs/oauth#device-authorization-grant) lets a
signed-in user hand a session to a device that only shows a code. Someone can
start a request on their own machine and send the code, or
`verification_uri_complete`, to a user to approve, so the approval page should
make the user confirm, and show what asked: the user code, to compare with the
one on their device, the client's name, when and from which address and user
agent. Never approve when the page loads.

An approval lasts only while the session that gave it is active. Revoking a
user's sessions with `auth.revoke_all_sessions(user_id=...)` also ends an
approval no device has collected yet, so someone who approved their own device
from a stolen session cannot collect a new session afterwards.

The user code has about 34 bits and is stored only as its SHA-256 hash, which
keeps it out of the storage in plaintext but would not stop someone who reads
the storage from finding a pending code. The device code, which is what gets a
token, is random enough that its hash reveals nothing. Rate-limit the lookup and
the approval as the table above says.

## Refuse suspended and deleted users

When you suspend or delete a user, revoke their sessions with
`auth.revoke_all_sessions(user_id=...)`, and pass `user_can_authenticate` to
`CrossAuth` as the safety net behind it. Cross-Auth then asks it at every login
and on every use of a session, which covers code that forgets to revoke, a login
that races the revocation, and changes made directly in the database. See
[Refuse Suspended or Deleted Users](/docs/session-authentication#refuse-suspended-or-deleted-users).

Cross-Auth asks only after it has verified who is signing in: after the password
matches, the ID token is verified, or the provider has confirmed the identity. A
wrong password or a forged token gets the same answer as before, so the refusal
does not tell anyone without the credentials that an account exists or is
suspended. That holds for an error you return from `user_can_authenticate` to
explain the refusal, such as "This account is suspended": only someone who
proved the credentials sees it. A provider identity found by email is asked
about only when auto-linking would link it to the account. Your own sign-in
routes should keep that order.

Keep suspended and soft-deleted users visible to the accounts storage and refuse
them there, rather than hiding them with a storage filter: a hidden user's email
looks unused, so signing up with it creates a second account with the same
email. See
[Soft-Deleted Users](/docs/session-authentication#soft-deleted-users).

A custom `get_user_from_request` decides itself which users it returns:
`authenticate_session_token` applies `user_can_authenticate`, but check users of
other credentials, such as API keys, yourself. In Django, Cross-Auth uses
Django's own rule instead; see
[How Cross Auth fits into Django](/docs/django#how-cross-auth-fits-into-django).

## Cookie and deployment settings

Session cookies default to Secure, HttpOnly, SameSite=Lax, path `/`, and no
Domain attribute. Keep HTTPS in production and prefer a host-only cookie.
Changing to SameSite=None for a cross-site frontend requires Secure cookies and
explicit CSRF and credentialed-CORS configuration. Do not log session tokens,
authorization codes, passwords, or raw ID tokens when monitoring rejected
requests. The `repr` of hook events and of Cross-Auth's request and token models
leaves out the credentials Cross-Auth itself handles: passwords, client secrets,
provider and ID tokens, authorization codes and PKCE verifiers. The values are
still there as attributes. Your own records are not covered: the `user` and
`social_account` of after events are your models, whose `repr` may include a
password hash or stored provider tokens, and `user_info` is whatever the
provider returned. Redact those before logging an event that carries them.

In Django, keep `CsrfViewMiddleware`: Cross-Auth's views rely on it. See the
[Django](/docs/django) guide.
