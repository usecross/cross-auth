import { expect, test } from "../support/fixtures.js"

test.use({ serverEnv: { REQUIRE_2FA: "1" } })

// FastAPI-only: the example's own password form catches MFARequired and sets
// the challenge cookie itself, and its users carry email_verified, which
// turning 2FA on needs. Django's password-only users have no verified email.
test("a password user sets 2FA up while signing in", async ({
  app,
  page,
  googleUser,
}) => {
  const user = googleUser("two-factor-required")
  const password = "correct-horse-battery-staple"
  await app.seedPasswordUser(user.email, password)

  await app.signInWithPassword(page, user.email, password)
  await expect(page.getByRole("heading", { name: "Set up an authenticator app" })).toBeVisible()
  await expect(app.profileHeading(page, user.email)).toHaveCount(0)

  const enrollment = await app.confirmTotpAtSignIn(page)
  expect(enrollment.recoveryCodes).toHaveLength(10)
  await page.getByRole("button", { name: "I saved them", exact: true }).click()
  await expect(app.profileHeading(page, user.email)).toBeVisible()
})
