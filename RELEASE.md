---
release type: patch
---

Apple sign-in no longer answers a server error when the id_token has invalid
claims, such as an unknown `real_user_status`. The callback now answers the
`invalid_token` OAuth error, like other malformed provider responses.
