# Cross-Auth SPA Example

A separate Vite + React frontend that authenticates against the FastAPI example
backend as if Cross-Auth were a standalone authentication server.

## What It Shows

- PKCE generation in the browser
- redirect to the backend generic provider authorize endpoint
- callback handling in a separate frontend app
- auth-code exchange at `/auth/token`
- client-side storage of an opaque, revocable bearer token
- authenticated API call to the backend with `Authorization: Bearer ...`
- listing connected social accounts and disconnecting one with a bearer `DELETE`
- signing out of every session at once via `/api/sessions/revoke-all`

## Run It

From the repo root, first build the backend's own pages (shared React components
in `examples/frontend`), then start the backend demo:

```bash
(cd examples/frontend && bun install && bun run build)
cd examples/fastapi
uv sync --package cross-auth-fastapi-example
uv run --package cross-auth-fastapi-example fastapi dev main.py
```

Then, in another terminal:

```bash
cd examples/spa
bun install
bun run dev
```

Open `http://localhost:5173`.

### Requiring two-factor authentication

Start the backend with `REQUIRE_2FA=1` to require two-factor authentication of
everyone:

```bash
REQUIRE_2FA=1 uv run --package cross-auth-fastapi-example fastapi dev main.py
```

It sets `config["mfa"]["requires_mfa"]` to `require_two_factor` (in
`examples/fastapi/main.py`). A user without an authenticator is not refused: the
backend's verify page at `/login/2fa` shows the QR code and key, takes the first
code, shows the recovery codes, and then finishes the sign-in. This SPA's
password form uses the password grant at `/auth/token`, which has no page to set
2FA up on, so it answers `mfa_enrollment_required` for such a user. Unset,
nothing changes: only users who turned 2FA on at `/settings/2fa` are asked for a
code.

## End-to-End Test

The cross-app Playwright tests live in the top-level `e2e/` directory because
they test the contract between this SPA and the FastAPI backend together.

Run them with:

```bash
(cd examples/frontend && bun install)
cd e2e
bun install
bunx playwright install chromium
bun run test:e2e
```

## Default Backend Assumptions

The SPA assumes by default:

- backend base URL: `http://127.0.0.1:8000`
- provider: `github`
- client ID: `spa-example`

You can change the backend base URL and client ID in the UI.

## Callback URL

The SPA uses:

- `http://localhost:5173/callback`

That matches the trusted redirect hosts configured by the FastAPI example
backend.

## Why This Exists Separately

This app intentionally lives in `examples/spa` so it is visibly a different
application from the backend demo.

Over time, the same SPA should be reusable against other backend demos, such as:

- FastAPI
- Django
- Litestar

as long as they expose the same Cross-Auth auth-code + token flow.
