import { readFileSync, writeFileSync } from "node:fs"

// One self-contained page with the video of every test in a Playwright JSON
// report: `bun video-page.ts report.json page.html`. CI uploads the page as it
// is, not zipped, so the link in the job summary opens it in the browser. It
// has no stylesheet and no script, which GitHub does not show such a page with.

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

const [reportPath, pagePath] = process.argv.slice(2)

function specsOf(suite: Suite): Spec[] {
  return [...(suite.specs ?? []), ...(suite.suites ?? []).flatMap(specsOf)]
}

function escapeHtml(text: string): string {
  return text.replace(/[&<>"]/g, (char) => `&#${char.charCodeAt(0)};`)
}

const report: { suites: Suite[] } = JSON.parse(readFileSync(reportPath, "utf8"))
const videos: { name: string; app: string; html: string }[] = []
for (const spec of report.suites.flatMap(specsOf)) {
  for (const test of spec.tests) {
    for (const [retry, result] of test.results.entries()) {
      const path = result.attachments.find(({ name }) => name === "video")?.path
      if (!path) continue
      const name = `${spec.file} › ${spec.title}`
      const seconds = (result.duration / 1000).toFixed(1)
      const outcome = `${test.projectName}: ${result.status} in ${seconds} s`
      videos.push({
        name,
        app: test.projectName,
        html: [
          `<h2>${escapeHtml(name)}</h2>`,
          `<p>${escapeHtml(retry ? `${outcome}, retry ${retry}` : outcome)}</p>`,
          `<video controls width="800" src="data:video/webm;base64,${readFileSync(path).toString("base64")}"></video>`,
        ].join("\n"),
      })
    }
  }
}

// No page without a video: CI then uploads nothing.
if (videos.length > 0) {
  videos.sort((a, b) => a.name.localeCompare(b.name) || a.app.localeCompare(b.app))
  writeFileSync(
    pagePath,
    [
      "<!doctype html>",
      '<html lang="en">',
      '<meta charset="utf-8">',
      "<title>E2E videos</title>",
      "<h1>Videos of the e2e specs this pull request changes</h1>",
      ...videos.map(({ html }) => html),
      "",
    ].join("\n"),
  )
}
