# Cross-Auth

Cross-Auth is an authentication library for Python web applications, with
integrations for FastAPI and Django.

- Email and password sign-in with durable, revocable sessions, as a cookie or a
  bearer token
- Social sign-in with GitHub, Google, Apple and other OAuth 2.0 and OpenID
  Connect providers, and account linking
- Two-factor authentication with authenticator apps and recovery codes
- An OAuth 2.0 authorization server for your own clients, with PKCE
- Storage protocols for your own database, with adapters for SQLModel, Redis and
  the Django ORM
- Typed hooks that run before and after each step

Documentation: <https://auth.usecross.dev>

## Install

```bash
uv add cross-auth
```

The adapters are extras:

```bash
uv add 'cross-auth[redis,sqlmodel]'  # Redis and SQLModel storage
uv add 'cross-auth[django]'          # the Django app
```

Cross-Auth needs Python 3.11 or newer.

## FastAPI

Create one `CrossAuth` object. It gives you a router to include and the methods
your own endpoints call. The three storages are yours: the
[Storage guide](https://auth.usecross.dev/docs/storage) shows the built-in
adapters and how to write your own.

```python
from typing import Annotated

from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from cross_auth import User
from cross_auth.fastapi import CrossAuth

auth = CrossAuth(
    providers=[],
    secondary_storage=secondary_storage,
    accounts_storage=accounts_storage,
    session_storage=session_storage,
)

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


@app.get("/me")
def me(user: Annotated[User, Depends(auth.require_current_user)]):
    return {"user": user.id}
```

The router already serves `POST /logout`, which ends the session and clears the
cookie. The [Quick Start](https://auth.usecross.dev/docs/quick-start) builds
this step by step. Protect these routes against CSRF as the
[Security guide](https://auth.usecross.dev/docs/security) describes.

## Django

Cross-Auth is also a Django app that works with Django's own users and sessions.
The [Django guide](https://auth.usecross.dev/docs/django) adds Sign in with
Google to a new project.
