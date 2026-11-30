---
release type: patch
---

A provider sign-in now asks `user_can_authenticate` before it updates an
identity the user already has. Before, browser sign-in stored the provider's new
tokens, user info and email on that identity, and ran the
`social_account.update` hooks, and only then asked. `sign_in_with_id_token` and
`resolve_id_token_user` updated the user info and email and ran the hooks the
same way. A user refused at that check now keeps their identity as it was, as
auto-linking and linking already did for a new identity.

The user is checked again once the update hooks have run, so a hook can still
refuse them. A refusal there comes after the update, which stays stored, as
before. With `user_can_authenticate`, an allowed sign-in with an existing
identity now loads and checks the user twice.

Apps without `user_can_authenticate` see no change. The Django integration
always checks Django's own rule, `is_active`, so an inactive Django user's
identity is no longer updated either.
