# Cross Auth Django example

The project from the [Django guide](../../website/content/docs/django.md): Sign
in with Google next to Django's password login, connecting and disconnecting
Google on a profile page, and Django's own sessions and logout.

The settings, URLs, signals and Cross Auth wiring follow the guide. The pages
are React components in [`../frontend`](../frontend), shared with the FastAPI
example and rendered with
[cross-inertia](https://github.com/usecross/cross-inertia) instead of the
guide's Django templates: `core/views.py` renders them with
`cross_inertia.django.render`, `core/inertia.py` shares the CSRF token, the
signed-in user and URLs with every page, and `core.views.LoginView` is Django's
`LoginView` with its form rendered by the frontend.

## Run it

1. Create a Google OAuth client of type **Web application** with the authorized
   redirect URI `http://127.0.0.1:8000/auth/google/callback`, as described in
   the guide.
2. Copy `.env.example` to `.env` and fill in the client ID and secret.
3. Install the frontend once: `cd ../frontend && bun install`. With `DEBUG`,
   `runserver` starts its Vite dev server on port 5174; set `INERTIA_DEV=0` and
   run `bun run build` there to serve the built bundle instead.
4. From this directory:

   ```bash
   set -a; source .env; set +a
   uv run python manage.py migrate
   uv run python manage.py runserver 127.0.0.1:8000
   ```

5. Open <http://127.0.0.1:8000/> (not `localhost`) and sign in.

`uv run` uses the Cross Auth source from this repository. To try disconnecting
and connecting Google with a password account, follow Steps 10 to 13 of the
guide, which give your Google user a password with
`uv run python manage.py changepassword` instead of creating another user.

`core/signals.py` connects receivers to Cross Auth's Django signals, as in Step
14 of the guide: it prints a line for each new user, and refuses Google accounts
outside `ALLOWED_EMAIL_DOMAIN`, before anything is written, when you set that
variable in `.env`. Unset, everyone may sign in.

Two-factor authentication is on: after signing in, open **Two-factor
authentication** on the profile page to set up an authenticator app (the page
shows a QR code), get recovery codes, regenerate them, or remove the
authenticator. Every later sign-in, with Google or a password, then asks for a
code at `/auth/mfa/verify`. The settings views in `core/views.py` are built on
the functions in `cross_auth.django.mfa` and render the two-factor pages shared
with the FastAPI example (`../frontend/src/pages/two-factor`). The code step at
sign-in is the shared Verify page too: `CROSS_AUTH["MFA"]["verify_url"]` sends
sign-ins there, `core.views.two_factor_verify` reads the methods with
`get_pending_mfa`, and its forms post to Cross Auth's verify view. Turning on
2FA needs a Google account connected with the user's email address, which counts
as a verified email.

To require two-factor authentication of everyone, set `REQUIRE_2FA=1` (in
`.env`, or before `runserver`). It sets `CROSS_AUTH["MFA"]["requires_mfa"]` to
`core.two_factor.require_two_factor`, which returns `True` for every sign-in. A
user without an authenticator is not refused: their sign-in waits on the verify
page, which shows the QR code and key (`core.views.two_factor_verify`), takes
the first code and shows the recovery codes (`core.views.two_factor_setup`), and
then signs them in. The rule about a verified email still applies, so a user
with only a password, such as one made with `createsuperuser`, is told to
connect Google and cannot sign in while the variable is set. Unset, nothing
changes: only users who turned 2FA on are asked for a code.

The project uses SQLite (`db.sqlite3`, ignored by Git) and Django's development
settings. See the guide's production checklist before deploying anything based
on it.
