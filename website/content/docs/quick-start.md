---
title: Quick Start
description:
  Get up and running with Cross-Auth session authentication in minutes.
order: 3
section: Getting Started
---

## Overview

This guide walks you through adding email/password login to a FastAPI
application using Cross-Auth's `CrossAuth` class. The class provides high-level
`login()` and `logout()` methods that handle session creation, deletion, and
cookie management for you.

## Step 1: Set Up Storage

Cross-Auth needs three storage backends:

- **`SecondaryStorage`** -- For transient OAuth data such as authorization
  codes, PKCE challenges, and link codes.
- **`AccountsStorage`** -- For looking up and creating users.
- **`SessionStorage`** -- For durable, revocable browser sessions and bearer
  tokens.

The built-in adapters cover the common Redis + SQLModel setup. Install the
extras:

```bash
uv add 'cross-auth[redis,sqlmodel]'
```

Use `RedisStorage` for secondary storage, and the SQLModel adapters for your
accounts and sessions. You own the models; the adapters implement the protocols.
See the [Storage](/docs/storage) guide for the model definitions (`User`,
`SocialAccount`, `UserSession`) used below.

```python
from sqlmodel import Session, create_engine

from cross_auth.storage.redis import RedisStorage
from cross_auth.storage.sqlmodel import (
    SQLModelAccountsStorage,
    SQLModelSessionStorage,
)

# User, SocialAccount and UserSession are your own SQLModel models — see the
# Storage guide for the definitions used here. The "+psycopg" driver needs a
# database driver installed (e.g. `pip install psycopg`).
engine = create_engine("postgresql+psycopg://localhost/myapp")

secondary_storage = RedisStorage.from_url("redis://localhost:6379")


# User and SocialAccount inherit SQLModelUser and SQLModelSocialAccount.
accounts_storage = SQLModelAccountsStorage(
    User, SocialAccount, session_factory=lambda: Session(engine)
)
# UserSession inherits SQLModelSession.
session_storage = SQLModelSessionStorage(
    UserSession, session_factory=lambda: Session(engine)
)
```

Map required user-model columns with the typed `user.create` hook. Subclass the
accounts storage only when related rows must join the signup transaction; the
[Storage](/docs/storage) guide documents the public `build_user` extension. For
signup policy, telemetry, and social-account metadata, use the typed
[`user.create`, `social_account.create`, and `social_account.update` hooks](/docs/hooks).

Using a different ORM? The [Storage](/docs/storage) guide shows how to implement
the protocols directly.

## Step 2: Create the CrossAuth Instance

```python
from cross_auth.fastapi import CrossAuth

auth = CrossAuth(
    providers=[],
    secondary_storage=secondary_storage,
    accounts_storage=accounts_storage,
    session_storage=session_storage,
)
```

Emails are trimmed and lowercased before every lookup and signup, so
`Alice@Example.com` and `alice@example.com` are the same account. Pass a
callable as `normalize_email=` to customize this (e.g. to also collapse Gmail
dot-aliases).

## Step 3: Login

```python
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel

app = FastAPI()
app.include_router(auth.router)


class LoginForm(BaseModel):
    email: str
    password: str


@app.post("/login")
def login(form: LoginForm):
    user = auth.authenticate(form.email, form.password)
    if user is None:
        return JSONResponse({"error": "Invalid credentials"}, status_code=401)

    response = JSONResponse({"user": str(user.id)})
    auth.login(str(user.id), response=response)
    return response
```

## Step 4: Logout

The router you included in Step 3 already serves `POST /logout`: it revokes the
caller's session, clears the cookie and answers `204 No Content`. See
[Logout](/docs/session-authentication#logout).

To log out from an endpoint of your own, call `auth.logout`. Give it another
path: the router's `/logout` was included first, so it would answer instead.

```python
@app.post("/sign-out")
def sign_out(request: Request):
    response = JSONResponse({"ok": True})
    auth.logout(request, response=response)
    return response
```

## Step 5: Get the Current User

```python
from typing import Annotated

from fastapi import Depends


@app.get("/me")
def me(user: Annotated[User | None, Depends(auth.get_current_user)]):
    if user is None:
        return {"user": None}
    return {"user": user.id}


@app.get("/protected")
def protected(user: Annotated[User, Depends(auth.require_current_user)]):
    return {"user": user.id}  # raises 401 if not logged in
```

## Step 6: Sign In with Google (Optional)

To also sign in with Google, add the provider and turn on cookie sign-in. A
browser application like this one doesn't need the
[OAuth server](/docs/oauth#the-oauth-server), which serves SPA and native
clients:

```python
import os

from cross_auth.social_providers.google import GoogleProvider

auth = CrossAuth(
    providers=[
        GoogleProvider(
            client_id=os.environ["GOOGLE_CLIENT_ID"],
            client_secret=os.environ["GOOGLE_CLIENT_SECRET"],
        )
    ],
    secondary_storage=secondary_storage,
    accounts_storage=accounts_storage,
    session_storage=session_storage,
    config={"session": {"cookies": {"auth": True}}},
)
```

Link to `/google/login?next=/me`; Google redirects back to `/google/callback`,
which signs the user in with the same session cookie as `auth.login()`.

## Next Steps

- [Session Authentication](/docs/session-authentication) -- Full guide on
  session management.
- [Hooks](/docs/hooks) -- Add typed lifecycle hooks around auth flows.
- [Storage](/docs/storage) -- How to implement the storage protocols.
- [OAuth 2.0](/docs/oauth) -- Add OAuth authorization flows.
