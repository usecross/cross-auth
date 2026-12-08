---
release type: minor
---

SQLModel user tables can redeclare `email` with their own type, such as a
required `str`, including through another base class, without ty, pyright or
mypy reporting an incompatible override. `SQLModelUser.email` is still a
nullable, indexed column at runtime; type checkers now see it as `Any`, like
`id`, so a table that keeps the inherited column has an untyped `email` unless
it redeclares it.

Provider endpoints are typed as instance attributes, matching how
`GitHubProvider` and `GoogleProvider` accept custom endpoints:
`authorization_endpoint`, `token_endpoint` and `user_info_endpoint` on
`OAuth2Provider`, and `jwks_uri` and `jwks_cache_key` on `OIDCProvider`.
Subclasses that set them with a plain assignment are unaffected; a subclass that
annotates one as `ClassVar[...]` should drop the annotation.
