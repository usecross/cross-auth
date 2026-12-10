"""Signals sent around Cross Auth's provider sign-in, linking and disconnecting,
around revoking sessions, and around two-factor authentication.

Connect receivers with ``@receiver`` in a module that your app's
``AppConfig.ready()`` imports. Each signal's sender is the user model, and
every receiver gets ``request`` (the view's ``HttpRequest``) besides the
arguments listed below. The provider flows' signals also get ``provider`` (the
provider ID, such as ``"google"``).

``before_*`` receivers get plain values: IDs are strings, and nothing is a
model instance. Raise ``PermissionDenied`` to refuse that step; Django answers
with its 403 response. Earlier committed changes remain: a first sign-in has
already created its user before ``before_login`` runs. Success signals follow
their completed state write, account commit or saved session; user and account
notifications carry native model instances.

A refusal during the OAuth server's sign-in for one of your clients goes to
the client instead, as ``access_denied`` with the exception's message as its
``error_description``: at the client's redirect URI from the authorize view
and the callback, and as JSON from the token and logout views.

Signals are sent with ``Signal.send()``: a receiver's exception propagates and
return values are ignored.

Apart from the session and two-factor signals, they cover only Cross Auth's
provider flows. Django emits ``user_logged_in`` and ``user_logged_out``
through its native login and logout functions, including password flows.
Provider failures do not emit Django's ``user_login_failed``; that signal
belongs to failed calls to Django's ``authenticate()``.
"""

from django.dispatch import Signal

before_authorization = Signal()
"""Sent by the login, link and authorize views before they redirect to the
provider.

Arguments: ``flow`` (``"login"``, ``"link"`` or ``"authorize"``, the OAuth
server's sign-in for one of your clients) and ``user_id``, the signed-in
user's for ``"link"`` and ``None`` otherwise. Refusing stores no state. The
authorize view sends it only for a request whose client and redirect URI are
registered.
"""

authorization_started = Signal()
"""Sent once the login, link or authorize view stored its state, before the
redirect.

Arguments: ``flow``. For ``"link"``, ``request.user`` is the user linking.
"""

before_callback = Signal()
"""Sent when the provider's callback is verified, before any account is
looked up or written.

The state, browser binding, PKCE code exchange and ID token (signature,
audience, nonce) have all been checked. Arguments: ``flow``,
``provider_user_id``, ``email`` and ``email_verified`` as the provider
reported them, and ``user_id``, the linking user's for ``"link"`` and ``None``
for ``"login"`` and ``"authorize"``.
"""

before_user_create = Signal()
"""Sent before a first provider sign-in creates a user.

Arguments: ``email`` (normalized) and ``email_verified``. Nothing has been
written yet, so refusing here creates no user.
"""

user_created = Signal()
"""Sent once the new user, its rows from ``CREATE_USER`` and its provider
identity are committed.

Arguments: ``user``, the native user. A failing receiver cannot undo the sign-up.
"""

before_social_account_create = Signal()
"""Sent before a provider identity is connected to a user: at sign-up, when a
sign-in connects it, or when a link connects it.

Arguments: ``user_id``, ``provider_user_id``, ``email``, ``email_verified``
and ``is_login_method``. At sign-up it runs inside the sign-up's transaction,
so refusing creates no user either.
"""

social_account_created = Signal()
"""Sent once a new provider identity is committed.

Arguments: ``social_account``, the ``cross_auth.SocialAccount``.
"""

before_social_account_update = Signal()
"""Sent before a connected identity is refreshed with the provider's latest
email: on every later sign-in, and when a link reconnects it.

Arguments: ``social_account_id``, ``user_id``, ``provider_user_id``, the new
``email`` and ``email_verified``, and the stored ``is_login_method``.
"""

social_account_updated = Signal()
"""Sent once the refreshed identity is committed.

Arguments: ``social_account``, the updated ``cross_auth.SocialAccount``.
"""

social_account_linked = Signal()
"""Sent after a link callback committed its identity, following
``social_account_created`` or ``social_account_updated``.

Arguments: ``social_account``. Sign-ins and sign-ups never send it.
"""

before_login = Signal()
"""Sent before a provider sign-in logs a user in.

Arguments: ``user_id`` (the primary key as a string) and ``email``. On a first
sign-in the user already exists; refuse in ``before_user_create`` to stop
sign-ups.

A sign-in for one of the OAuth server's clients sends it from the token view,
when the client exchanges its code for a bearer token: the callback has
already sent the client that code. Refusing there issues no token, and the
client gets ``access_denied`` as JSON. It gets no ``flow`` argument there
either, as in a browser sign-in.
"""

after_login = Signal()
"""Sent once the provider sign-in's session is saved.

Arguments: ``user``, the native user. Django's ``user_logged_in`` was sent
before it. A failing receiver cannot undo the login.

The token view sends it once a bearer token's session is stored. That is not
a Django login: ``user_logged_in`` is not sent and ``request.user`` is not
the user.
"""

before_social_account_disconnect = Signal()
"""Sent before the disconnect view removes one of the signed-in user's
identities.

Arguments: ``social_account_id``, ``user_id`` and ``provider_user_id``.
"""

social_account_disconnected = Signal()
"""Sent once the identity's removal is committed. Not sent when it was the
user's last way to sign in and stayed.

Arguments: ``social_account``, the removed ``cross_auth.SocialAccount``; its
``pk`` and ``user_id`` still name what it was.
"""

before_session_revoke = Signal()
"""Sent by ``revoke_session`` and ``revoke_other_sessions`` in
``cross_auth.django.sessions`` before they sign out any session, and by the
OAuth server's logout view before it revokes bearer tokens. A login that
sets two-factor authentication up sends it too, once its first code checks
out and before it signs its user out of their sessions.

Arguments: ``user_id``, ``scope`` and ``session_id``. ``scope`` is ``"one"``
for ``revoke_session`` and for a logout of the request's own token,
``"others"`` for ``revoke_other_sessions`` and for a login that sets 2FA up,
and ``"all"`` for a logout of every session of the user. ``session_id`` is
the session's ``id`` for ``"one"`` and ``None`` otherwise. It is sent only
for an active session of the user, except by a login that sets 2FA up, which
sends it whether or not its user has one. No ``provider``. Refusing signs
nothing out; the logout view then answers ``access_denied`` as JSON in place
of Django's 403 response, and a login that sets 2FA up goes on.
"""

session_revoked = Signal()
"""Sent once sessions were signed out; not sent when none were.

Arguments: ``user``, ``scope``, ``session_id`` and ``revoked_count``, how many
sessions were signed out. ``user`` is ``request.user``, as Django's
``user_logged_out`` sends it; from the logout view and from a login that sets
2FA up, where ``request.user`` is not signed in, it is the token's or the
login's user. No ``provider``.
"""

mfa_verified = Signal()
"""Sent once a sign-in that needed two-factor authentication passed it and
the user is logged in: the full sign-in. For users with 2FA, Django's
``user_logged_in`` marks only the first factor of a login through
``login()``; for a Cross Auth provider sign-in it too is sent once the second
factor passed.

Arguments: ``user``, the native user, and ``method``, ``"totp"`` or
``"recovery_code"``. Not sent for an OAuth client's sign-in, which logs no one
in; its ``after_login`` comes from the token view.
"""

mfa_verification_failed = Signal()
"""Sent for each wrong or refused second-factor code.

Arguments: ``user_id``, ``purpose`` (``"sign_in"``, ``"reauthenticate"`` or
``"enrollment"``), ``method`` and ``reason`` (``"invalid_code"`` or
``"locked"``, or ``"invalid_password"`` when reauthenticating).
"""

mfa_factor_added = Signal()
"""Sent once a new authenticator is stored, after its first code checked out.

Arguments: ``factor``, the ``cross_auth.MFAFactor``, and ``enabled_mfa``,
True when it is the user's first factor and so turned 2FA on.
"""

mfa_factor_removed = Signal()
"""Sent once a factor is deleted.

Arguments: ``user_id``, ``factor_id``, ``type`` and ``mfa_enabled``, False
when it was the user's last factor and so turned 2FA off.
"""

recovery_codes_regenerated = Signal()
"""Sent once a user's recovery codes were replaced.

Arguments: ``user_id`` and ``count``.
"""

recovery_code_used = Signal()
"""Sent when a recovery code passed a sign-in or a reauthentication.

Arguments: ``user_id`` and ``remaining``, how many unused codes are left.
Send the user an email from here: a code they did not use means someone else
has their password and their codes.
"""
