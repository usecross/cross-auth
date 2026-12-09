import { readFileSync, writeFileSync } from "node:fs"

// One self-contained page with the video of every test in a Playwright JSON
// report: `bun video-page.ts report.json page.html`. CI uploads the page as it
// is, not zipped, so the link in the job summary opens it in the browser. It is
// a single file: its styles are inline and it loads nothing else.

interface Suite {
  specs?: Spec[]
  suites?: Suite[]
}

interface Spec {
  title: string
  file: string
  tests: { projectName: string; results: Result[] }[]
}

interface Result {
  status: string
  duration: number
  attachments: { name: string; path?: string }[]
}

const STYLES = `
:root { color-scheme: light dark; --line: #d1d9e0; --muted: #59636e; --card: #f6f8fa; --good: #1a7f37; --bad: #cf222e; }
@media (prefers-color-scheme: dark) {
  :root { --line: #3d444d; --muted: #9198a1; --card: #151b23; --good: #3fb950; --bad: #f85149; }
}
body { margin: 0 auto; max-width: 76rem; padding: 2.5rem 1.5rem 5rem; font: 16px/1.5 system-ui, sans-serif; }
h1 { margin: 0; font-size: 1.6rem; line-height: 1.25; }
h2 { margin: 0 0 0.9rem; font-size: 1.1rem; line-height: 1.35; text-wrap: balance; }
section { margin-top: 3rem; }
.count, .file, figcaption span { color: var(--muted); }
.count { margin: 0.35rem 0 0; }
.file { margin: 0 0 0.15rem; font: 0.8rem/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
.takes { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 22rem), 1fr)); gap: 1rem; }
figure { margin: 0; padding: 0.75rem; border: 1px solid var(--line); border-radius: 0.6rem; background: var(--card); }
figcaption { display: flex; gap: 0.6rem; align-items: baseline; margin-bottom: 0.6rem; font-size: 0.9rem; }
figcaption span { margin-left: auto; font-variant-numeric: tabular-nums; }
figcaption b { color: var(--bad); }
figcaption b.passed { color: var(--good); }
video { display: block; box-sizing: border-box; width: 100%; height: auto; border: 1px solid var(--line); border-radius: 0.3rem; }
`

const [reportPath, pagePath] = process.argv.slice(2)

function specsOf(suite: Suite): Spec[] {
  return [...(suite.specs ?? []), ...(suite.suites ?? []).flatMap(specsOf)]
}

function escapeHtml(text: string): string {
  return text.replace(/[&<>"]/g, (char) => `&#${char.charCodeAt(0)};`)
}

// Each test's videos together: one per app, and one more for each retry.
interface Test {
  file: string
  title: string
  takes: { app: string; html: string }[]
}

const report: { suites: Suite[] } = JSON.parse(readFileSync(reportPath, "utf8"))
const tests = new Map<string, Test>()
for (const spec of report.suites.flatMap(specsOf)) {
  for (const { projectName: app, results } of spec.tests) {
    for (const [retry, result] of results.entries()) {
      const path = result.attachments.find(({ name }) => name === "video")?.path
      if (!path) continue
      const key = `${spec.file} ${spec.title}`
      const test = tests.get(key) ?? { file: spec.file, title: spec.title, takes: [] }
      tests.set(key, test)
      const time = `${(result.duration / 1000).toFixed(1)} s${retry ? `, retry ${retry}` : ""}`
      const status = escapeHtml(result.status)
      test.takes.push({
        app,
        html: [
          "<figure>",
          `<figcaption><strong>${escapeHtml(app)}</strong> <b class="${status}">${status}</b> <span>${time}</span></figcaption>`,
          `<video controls preload="metadata" src="data:video/webm;base64,${readFileSync(path).toString("base64")}"></video>`,
          "</figure>",
        ].join("\n"),
      })
    }
  }
}

// No page without a video: CI then uploads nothing.
if (tests.size > 0) {
  const sorted = [...tests.entries()].sort(([a], [b]) => a.localeCompare(b))
  const videos = sorted.reduce((count, [, { takes }]) => count + takes.length, 0)
  const sections = sorted.map(([, { file, title, takes }]) =>
    [
      "<section>",
      `<p class="file">${escapeHtml(file)}</p>`,
      `<h2>${escapeHtml(title)}</h2>`,
      '<div class="takes">',
      ...takes.sort((a, b) => a.app.localeCompare(b.app)).map(({ html }) => html),
      "</div>",
      "</section>",
    ].join("\n"),
  )
  writeFileSync(
    pagePath,
    [
      "<!doctype html>",
      '<html lang="en">',
      '<meta charset="utf-8">',
      '<meta name="viewport" content="width=device-width, initial-scale=1">',
      "<title>E2E videos</title>",
      `<style>${STYLES}</style>`,
      "<h1>Videos of the e2e specs this pull request changes</h1>",
      `<p class="count">${videos} videos of ${tests.size} tests</p>`,
      ...sections,
      "",
    ].join("\n"),
  )
}
