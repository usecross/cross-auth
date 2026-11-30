---
release type: patch
---

Apple's `real_user_status` now rejects a string that is not one of
`unsupported`, `unknown` or `likely_real`, with a validation error, the same as
an unknown integer. Before, any string passed through unchecked.
