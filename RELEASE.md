---
release type: minor
---

`reauthenticate` now limits its attempts, and no longer counts toward sign-in's
lockout.

- **Wrong passwords are limited.** Before, `reauthenticate` checked a password
  as often as a signed-in session asked; only codes counted toward a lockout.
  Now passwords and codes (TOTP and recovery codes) each allow
  `lockout_failures` attempts (default 10) in `lockout_seconds` (default 900),
  counted from the first. Past that, `reauthenticate` and `POST /reauthenticate`
  answer `mfa_locked` (429) without checking the proof, and `mfa.verify` reports
  `reason="locked"`. A correct proof clears only its own count, so the right
  password does not start the codes over.
- **Confirming identity cannot lock sign-in.** Before, a wrong code at
  `reauthenticate` counted toward the lockout that blocks signing in, so a
  signed-in session could lock its user out of every new sign-in. Those attempts
  now have their own count. A code is still refused while sign-in is locked.

## Breaking change

`SecondaryStorage` has a new method, which the attempt counts need:

```python
def increment(self, key: str, ttl: int) -> int: ...
```

It adds one to a counter and returns the new count, atomically: two requests
counting at the same moment must get different counts. A missing or expired
counter starts at 1 and expires `ttl` seconds later; counting does not extend
it. `RedisStorage` and `DjangoSecondaryStorage` implement it. Add it to your own
secondary storage before upgrading if you use two-factor authentication; see
[the storage docs](https://auth.usecross.dev/docs/storage#secondarystorage).
