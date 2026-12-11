---
release type: patch
---

A provider callback that matches no stored request now logs its `error` at info
level, whatever the error.

Anyone can send such a callback, with any `error` value. Before, every value but
`access_denied` was logged at error level, so one request was enough to raise an
error in an application's error tracking.

The answer is unchanged: a redirect to `default_next_url` that carries the
error. A callback that matches a stored request is unchanged too: it logs
`access_denied` at info level and any other error at error level.
