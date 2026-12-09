import { expect, test } from "../support/fixtures.js"

test.use({ serverEnv: { REQUIRE_2FA: "1" } })

// Django-only: turning 2FA on needs a verified email, and here only a
// connected Google account with the user's address counts as one. A user
// with nothing but a password cannot set 2FA up, so their sign-in cannot
// finish, and the verify step says why.
test("a password-only user is told to connect Google instead of setting 2FA up", async ({
  app,
  page,
  googleUser,
}) => {
  const user = googleUser("two-factor-required")
  const password = "correct-horse-battery-staple"
  await app.seedPasswordUser(user.email, password)

  await app.signInWithPassword(page, user.email, password)
  await expect(page.getByRole("alert")).toContainText(
    "Connect a Google account with your email address",
  )
  await expect(page.getByTestId("totp-secret")).toHaveCount(0)
  await expect(page.getByRole("link", { name: "Sign in again", exact: true })).toBeVisible()
  await app.expectSignedOut(page)
})
