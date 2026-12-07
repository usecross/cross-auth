# Repository guidance

## Attribute access and typing

- Prefer direct attribute access when the attribute name is known. Do not use
  `getattr` or `setattr` with a literal name to bypass missing type information.
- Express required attributes with concrete types or small protocols. For ORM
  adapters, use the shared SQLModel bases and `col(model.field)` for query
  expressions while preserving callers' concrete model types. Prefer explicit
  typed mappings when selecting among a fixed set of fields. Avoid column
  protocol casts, casts to `Any`, or lookup wrappers that hide missing types.
- Keep reflection for genuinely dynamic field names and runtime capability or
  configuration checks, where an attribute may legitimately be absent.
- Run the relevant tests and `ty check . --exclude website` after typing
  changes.

## Rules and what enforces them

When a correction repeats, make the check fail instead of adding more text. A
rule with no enforcement is a judgment call and says so.

| Rule                                                                                            | Enforced by                                                                                                                      |
| ----------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| No blanket `# type: ignore` or `# noqa`; name the code                                          | ruff `PGH003`, `PGH004` (`[tool.ruff.lint]` in `pyproject.toml`); pre-commit and the Lint workflow                               |
| No bare `# ty: ignore`; name the rule                                                           | pre-commit `ty-ignore-names-rule` (pygrep); pre-commit and the Lint workflow                                                     |
| Type errors fail the build                                                                      | `ty check . --exclude website`; Lint workflow and `nox -s typecheck`                                                             |
| No `getattr`/`setattr` with a literal name to dodge types                                       | Judgment. Ruff `B009` only fires without a default, so it misses the allowed capability checks. Review against the bullets above |
| No casts to `Any` in `src/`                                                                     | Judgment. Tests may use `cast(Any, ...)` to feed invalid input on purpose                                                        |
| Auth checks such as `user_can_authenticate` run on every path that accepts a session or sign-in | Not enforced yet. See the review of this rule before adding a path                                                               |
