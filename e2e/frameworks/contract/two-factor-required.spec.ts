import type { Page } from "@playwright/test"

import type { App } from "../support/app.js"
import { expect, test } from "../support/fixtures.js"
import { chooseGoogleAccount, type GoogleIdentity } from "../support/google.js"
import { totp, wrongCode } from "../support/totp.js"

// Both examples read REQUIRE_2FA=1 as a requires_mfa rule that asks every
// sign-in for a second factor. A user without an authenticator is not
// refused: the verify step has them set one up before any session exists.
test.use({ serverEnv: { REQUIRE_2FA: "1" } })

// Google alone does not sign the user in: the browser waits on the setup
// step, and the profile is still out of reach.
async function startSetupWithGoogle(app: App, page: Page, user: GoogleIdentity) {
  await app.startGoogleSignIn(page)
  await chooseGoogleAccount(page, user)
  await expect(page.getByRole("heading", { name: "Set up an authenticator app" })).toBeVisible()
  await expect(app.profileHeading(page, user.email)).toHaveCount(0)
}

test("a new user sets 2FA up while signing in, and the next sign-in asks for a code", async ({
  app,
  page,
  googleUser,
}) => {
  test.setTimeout(60_000)
  const user = googleUser("two-factor-required")
  await startSetupWithGoogle(app, page, user)

  // A wrong first code keeps the same key on the page.
  const key = (await page.getByTestId("totp-secret").textContent()) ?? ""
  await page.getByLabel("Code from your authenticator app").fill(wrongCode(key.trim()))
  await page.getByRole("button", { name: "Turn on", exact: true }).click()
  await expect(page.getByRole("alert")).toContainText("That code is not correct")
  await expect(page.getByTestId("totp-secret")).toHaveText(key)

  const enrollment = await app.confirmTotpAtSignIn(page)
  expect(enrollment.secret).toBe(key.trim())
  expect(enrollment.recoveryCodes).toHaveLength(10)
  await expect(app.profileHeading(page, user.email)).toHaveCount(0)

  // Saving the codes finishes the sign-in: the first code was its second factor.
  await page.getByRole("button", { name: "I saved them", exact: true }).click()
  await expect(app.profileHeading(page, user.email)).toBeVisible()
  await app.gotoTwoFactorSettings(page)
  await expect(app.twoFactorStatus(page)).toHaveText("Two-factor authentication is on.")
  await expect(app.recoveryCodesRemaining(page)).toHaveText("10 recovery codes left.")

  // The next sign-in is the ordinary code step.
  await app.gotoProfile(page)
  await app.signOut(page)
  await app.startGoogleSignIn(page)
  await chooseGoogleAccount(page, user)
  await expect(page.getByRole("heading", { name: "Two-factor authentication" })).toBeVisible()
  await expect(app.profileHeading(page, user.email)).toHaveCount(0)
  await app.enterSignInCode(page, totp(enrollment.secret, enrollment.step + 1))
  await expect(app.profileHeading(page, user.email)).toBeVisible()
})

test("a sign-in that set 2FA up can still finish after its recovery codes page is reloaded", async ({
  app,
  page,
  googleUser,
}) => {
  const user = googleUser("two-factor-required")
  await startSetupWithGoogle(app, page, user)
  await app.confirmTotpAtSignIn(page)

  // The codes page answered a form post, so the reload cannot show it again.
  // The authenticator is stored: the app goes back to its verify step, which
  // offers only the post that finishes the sign-in.
  await page.reload()
  await expect(page.getByText("Two-factor authentication is on.")).toBeVisible()
  await expect(page.getByRole("alert")).toHaveCount(0)
  await expect(app.profileHeading(page, user.email)).toHaveCount(0)

  await page.getByRole("button", { name: "Continue", exact: true }).click()
  await expect(app.profileHeading(page, user.email)).toBeVisible()
})
