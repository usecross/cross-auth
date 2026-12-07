import { Link } from "@inertiajs/react"

import { Actions, Grid, Hero, PostForm, Section } from "../../components/ui"
import { SitePage } from "../../layouts"
import { type TwoFactorProps, useCsrfToken } from "./shared"

interface Props extends TwoFactorProps {
  codes: string[]
  next?: string
  // done: the settings page to go back to. finish: the library's verify
  // endpoint, for a sign-in that set two-factor authentication up; a post to
  // it without a code finishes that sign-in.
  urls: { done?: string; finish?: string }
}

export default function RecoveryCodes({ site, codes, next, urls }: Props) {
  const csrfToken = useCsrfToken()
  return (
    <SitePage site={site} title="Recovery codes">
      <Hero eyebrow={urls.finish ? "Sign in" : "Settings"} title="Your recovery codes">
        Save these somewhere safe. Each one signs you in once without your
        phone. They are shown only now.
      </Hero>
      <Grid single>
        <Section>
          <ul data-testid="recovery-codes">
            {codes.map((code) => (
              <li key={code}>
                <code>{code}</code>
              </li>
            ))}
          </ul>
          {urls.finish ? (
            <PostForm action={urls.finish} csrfToken={csrfToken} next={next || undefined}>
              <Actions>
                <button className="primary" type="submit">
                  I saved them
                </button>
              </Actions>
            </PostForm>
          ) : (
            <p>
              <Link href={urls.done ?? "/"}>I saved them</Link>
            </p>
          )}
        </Section>
      </Grid>
    </SitePage>
  )
}
