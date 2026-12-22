/**
 * What the build refuses to put into the intake documents' scripts
 * (`scripts/ui-safety.ts`), beside the eval and storage check that
 * `test/redteam/intake/cli-build.redteam.test.ts` attacks: each check
 * refuses, the real bundles and sources pass, and every allowance for a
 * library's code is still needed, exact and counted.
 */
import { readFileSync } from "node:fs"
import { join } from "node:path"
import { describe, expect, it } from "vitest"
import {
  BUNDLE_ALLOWANCES,
  bundleProblems,
  escapeEmptyScriptLiteral,
  sourceProblems,
} from "../../scripts/ui-safety.ts"
import { BUNDLED_FILES, LOCAL_SCRIPT, MCP_APP_HTML } from "./generated/assets.ts"

const ROOT = join(import.meta.dirname, "..", "..")
const appScript = /<script>([\s\S]*)<\/script>/.exec(MCP_APP_HTML)?.[1] ?? ""
const bundles = [
  ["the localhost page", LOCAL_SCRIPT],
  ["the MCP App", appScript],
] as const
const ownSources = BUNDLED_FILES.filter((f) => /^src\/.*\.tsx?$/.test(f))

/** Spellings that no code of ours, and no code of a library beyond the listed strings, may have. */
const REFUSED = [
  "el.outerHTML=text",
  'el["outer"+"HTML"]=text',
  "el.insertAdjacentHTML('beforeend',text)",
  "el.setHTMLUnsafe(text)",
  "new DOMParser().parseFromString(text,'text/html')",
  "range.createContextualFragment(text)",
  "frame.srcdoc=text",
  "document.write(text)",
  'setTimeout("run()",1)',
  'el.setAttribute("onclick",code)',
  'el.setAttribute("style",css)',
  'location="javascript:run()"',
  'load("https://example.com/x.js")',
  'load("//example.com/x.js")',
  'open("wss://example.com")',
]

/** What a library of the bundles does itself, somewhere: allowed there, and nowhere else. */
const ONE_MORE = [
  "el.innerHTML=reason",
  'el["inner"+"HTML"]=reason',
  "(e.innerHTML=a)",
  '.innerHTML="\\x3Cscript>\\x3C/script>"',
  "(l!=null?l.__html:void 0)!==a&&(e.innerHTML=a)",
  "(l!=null?l.__html:void 0)!==a&&(e.innerHTML=b)",
  'jsx("p",{dangerouslySetInnerHTML:{__html:reason}})',
  "p.dangerouslySetInnerHTML={__html:reason}",
  'case"innerHTML":',
  'case"dangerouslySetInnerHTML":',
  'fetch("https://react.dev/errors/"+value)',
  'open("https://base-ui.com/production-error")',
  'load("http://www.w3.org/2000/svg")',
  'e.setAttribute("oninput","return;")',
]

describe("what the build refuses in the documents' scripts", () => {
  it("I4: the real bundles pass, and nothing in them ends its own script element", () => {
    for (const [name, code] of bundles) {
      expect(code.length, name).toBeGreaterThan(100_000)
      expect(bundleProblems(code), name).toEqual([])
      expect(code, name).not.toMatch(/<\/script|<!--/i)
    }
  })

  it("I4: a bundle with HTML or code made from text, an inline handler or style, or a URL is refused, also inside the real one", () => {
    for (const bad of REFUSED) {
      expect(bundleProblems(bad), bad).not.toEqual([])
      expect(bundleProblems(`${LOCAL_SCRIPT};${bad}`), bad).not.toEqual([])
    }
  })

  it("I4: a sink beside the ones React DOM has is refused, also one spelled exactly like them: each allowance is counted", () => {
    for (const [name, code] of bundles) {
      for (const bad of ONE_MORE) {
        expect(bundleProblems(`${code};${bad}`), `${name}: ${bad}`).not.toEqual([])
      }
      // One fewer is refused as well: a library changed, and its allowance has to be looked at.
      const fewer = code.replace('case"innerHTML":', "")
      expect(bundleProblems(fewer), name).toEqual(['case"innerHTML": 1 times, not 2'])
    }
    expect(bundleProblems("el.innerHTML=reason", [])).toEqual(["HTML made from text"])
  })

  it("I4: an allowance admits its exact text only", () => {
    for (const near of [
      '"https://react.dev/errors"',
      '"https://react.dev/errors/?x="',
      "https://base-ui.com/production-error",
      "http://www.w3.org/2000/svg.js.example.com//cdn.example.com",
      '"javascript:run()"',
      '.setAttribute("oninput",code)',
    ]) {
      expect(bundleProblems(`${LOCAL_SCRIPT};f(${near})`), near).not.toEqual([])
    }
    const problemsWith = (code: string) => bundleProblems(`${LOCAL_SCRIPT};${code}`)
    expect(problemsWith('f("https://react.dev/errors/?x=")')).toEqual(["a URL"])
    expect(problemsWith('e.setAttribute("oninput",code)')).toEqual(["an inline event handler"])
  })

  it("I4: every allowance has a reason, still occurs in both bundles, and is needed", () => {
    for (const allowance of BUNDLE_ALLOWANCES) {
      const text = String(allowance.text)
      expect(allowance.why.length, text).toBeGreaterThan(20)
      // `bundleProblems` counts it in both bundles; one that may occur 0 times would allow nothing.
      expect(allowance.times, text).toBeGreaterThan(0)
      // Needed: without it, the real bundle is refused.
      const others = BUNDLE_ALLOWANCES.filter((a) => a !== allowance)
      expect(bundleProblems(LOCAL_SCRIPT, others), text).not.toEqual([])
    }
  })

  it("I2/I4: our own sources in the bundles make no HTML from text and no style or script element, with no allowance", () => {
    expect(ownSources.length).toBeGreaterThan(20)
    for (const file of ownSources) {
      expect(sourceProblems(readFileSync(join(ROOT, file), "utf8")), file).toEqual([])
    }
    for (const bad of [
      ...REFUSED,
      "el.innerHTML = reason",
      'el["inner" + "HTML"] = reason',
      "<p dangerouslySetInnerHTML={{ __html: reason }} />",
      'document.createElement("style")',
      'document.createElement("script")',
      "<style>{css}</style>",
      "<script src={x} />",
      "<iframe src={x} />",
      "<p style={{ color }} />",
    ]) {
      expect(sourceProblems(bad), bad).not.toEqual([])
    }
    // What a comment says does not count; what follows it on the next line does.
    expect(sourceProblems("// never innerHTML\n/* or <style> */ const a = 1")).toEqual([])
    expect(sourceProblems("// safe\nel.innerHTML = reason")).not.toEqual([])
  })

  it("I4: only React's empty script literal is escaped, to the same string", () => {
    const literal = '"<script></script>"'
    const escaped = escapeEmptyScriptLiteral(`x(${literal})`)
    expect(escaped).toBe('x("\\x3Cscript>\\x3C/script>")')
    expect(JSON.parse(escaped.slice(2, -1).replaceAll("\\x3C", "\\u003C"))).toBe(
      "<script></script>",
    )
    for (const other of ['"</script>"', '"<script>a</script>"', "'<script></script>'"]) {
      expect(escapeEmptyScriptLiteral(other)).toBe(other)
    }
  })
})
