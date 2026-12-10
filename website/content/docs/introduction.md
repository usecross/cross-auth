---
title: Introduction
description:
  Cross-Auth is an authentication library for Python web applications, with
  integrations for FastAPI and Django.
order: 1
section: Getting Started
---

## What is Cross-Auth?

Cross-Auth is an authentication library for Python web applications. It provides
the building blocks for implementing secure authentication flows, including
OAuth 2.0, session-based authentication, and social login.

Cross-Auth integrates with FastAPI and with Django. In FastAPI you create a
`CrossAuth` object: it gives you the routes, and the methods your own endpoints
call. In Django it is an app that works with Django's own users and sessions.

## Key Features

- **Session-based authentication** -- Authenticate users with email/password and
  manage sessions via secure cookies.
- **OAuth 2.0** -- Full authorization code flow with PKCE support.
- **Social login** -- Connect with providers like GitHub, Google, and more.
- **Secure by default** -- Password checks that cost one verification whether or
  not the account exists, HttpOnly cookies, and SameSite protection out of the
  box.
- **Storage agnostic** -- Bring your own database. Implement the storage
  protocol with SQLAlchemy, Django ORM, MongoDB, or anything else.

## How It Works

Cross-Auth separates concerns into three layers:

1. **Storage protocols** -- Define how users, transient OAuth data, and durable
   sessions are persisted. You implement these for your database.
2. **Core** -- Authentication, session management, and token issuance, shared by
   both integrations.
3. **Framework integration** -- `CrossAuth` for FastAPI, with its routes and
   methods, and a native Django app for Google sign-in with Django's own users
   and sessions.

```python
from cross_auth.fastapi import CrossAuth
from fastapi import Request
from fastapi.responses import JSONResponse

auth = CrossAuth(
    providers=[],
    secondary_storage=secondary_storage,
    accounts_storage=accounts_storage,
    session_storage=session_storage,
)


# Authenticate + login: creates session + sets cookie on the response
def login_endpoint(email: str, password: str):
    user = auth.authenticate(email, password)
    if user is None:
        return JSONResponse({"error": "Invalid email or password"}, status_code=401)
    response = JSONResponse({"user": str(user.id)})
    auth.login(str(user.id), response=response)
    return response


# Logout: deletes session + clears cookie on the response
def logout_endpoint(request: Request):
    response = JSONResponse({"message": "logged out"})
    auth.logout(request, response=response)
    return response
```

## Next Steps

- [Installation](/docs/installation) -- Add Cross-Auth to your project.
- [Quick Start](/docs/quick-start) -- Build a login flow in minutes.
- [Django](/docs/django) -- Add Sign in with Google to a Django project.
- [Hooks](/docs/hooks) -- Extend auth flows with typed lifecycle callbacks.
