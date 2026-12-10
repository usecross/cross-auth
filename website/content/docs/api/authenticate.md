---
title: authenticate
description: API reference for CrossAuth.authenticate.
order: 1
section: API Reference
---

## authenticate()

Verifies an email/password combination against the accounts storage.

```python
user = auth.authenticate(email, password)
```

`auth` is your [`CrossAuth`](/docs/session-authentication) instance. It looks
the user up in its `accounts_storage` and verifies the password with its
[`password_hasher`](/docs/session-authentication#password-hashing).

### Parameters

| Parameter  | Type  | Description                       |
| ---------- | ----- | --------------------------------- |
| `email`    | `str` | The user's email address.         |
| `password` | `str` | The plaintext password to verify. |

### Returns

| Type           | Description                                                 |
| -------------- | ----------------------------------------------------------- |
| `User \| None` | The user object if credentials are valid, `None` otherwise. |

### Raises

`CrossAuthException`, once the password matches, for a user
[`user_can_authenticate`](/docs/session-authentication#refuse-suspended-or-deleted-users)
refuses: `access_denied`, or the error it returns or raises. A wrong password
returns `None` without asking it.

It does not create a session. Pass the user's ID to `login()` or
`issue_session_token()`, which also ask for a second factor when
[two-factor authentication](/docs/two-factor) is on. The
[`authenticate` hooks](/docs/hooks#authenticate) run around it.

### Security

When a user is not found, has no password or has a hash the hasher can't read,
this method still verifies a dummy hash made by the same hasher, so every check
costs one verification. That evens out response times for hashes of the hasher's
current scheme and cost, which makes valid email addresses harder to find. It
isn't constant-time across schemes or costs: an account whose hash has an older
scheme or a lower cost verifies in that hash's time until it's rehashed. A hash
the hasher can't read never matches: whatever `verify` raises counts as a wrong
password. See [Password Hashing](/docs/session-authentication#password-hashing).
