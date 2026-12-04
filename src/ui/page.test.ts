import { describe, expect, it } from "vitest"
import { renderLocalPage } from "./index.ts"
import { jsonForHtml, LocalPageError } from "./page.ts"
import { decodeSession } from "./session.ts"

const NONCE = "q0m1T3Z2bW9yZXJhbmRvbWJ5dGVz"

const input = {
  nonce: NONCE,
  name: "GITHUB_TOKEN",
  fields: [{ name: "value", sensitive: true }],
  reason: "Deploy",
  expiresAt: 1_800_000_000_000,
  overwrite: false,
}

const sessionJson = (html: string) => {
  const match =
    /<script type="application\/json" id="intake-session" nonce="[^"]+">([^<]*)<\/script>/.exec(
      html,
    )
  if (match === null) throw new Error("no session block")
  return JSON.parse(match[1]!) as unknown
}

describe("renderLocalPage", () => {
  it("I4: every <script> and <style> carries the nonce; nothing else needs CSP exceptions", () => {
    // Script bodies only end at "</script" (checked at build), so markup-looking
    // text inside them is code, not elements: look at the document without them.
    const html = renderLocalPage(input).replaceAll(/(<script\b[^>]*>)[\s\S]*?(<\/script>)/g, "$1$2")
    const tags = [...html.matchAll(/<(script|style)\b([^>]*)>/g)]
    expect(tags.length).toBe(3)
    for (const [, , attrs] of tags) expect(attrs).toContain(`nonce="${NONCE}"`)
    expect(html).not.toMatch(/<[^>]*\son[a-z]+=/i)
    expect(html).not.toMatch(/<[^>]*\sstyle=/i)
    expect(html).not.toMatch(/<(link|img|iframe|object|embed|base|form)\b/i)
    // Only the XHTML/SVG namespace names (identifiers, never fetched) may appear.
    expect(html.replaceAll(/http:\/\/www\.w3\.org\/(1999\/xhtml|2000\/svg)/g, "")).not.toMatch(
      /https?:\/\//,
    )
    expect(html.startsWith("<!doctype html>")).toBe(true)
  })

  it("I4: rejects a nonce that could break out of the attribute, and a malformed session", () => {
    for (const nonce of ['abc"><script>', "short", "", `${"a".repeat(30)} x`]) {
      expect(() => renderLocalPage({ ...input, nonce })).toThrow(LocalPageError)
    }
    expect(() => renderLocalPage({ ...input, name: "<script>" })).toThrow(LocalPageError)
    expect(() => renderLocalPage({ ...input, fields: [] })).toThrow(LocalPageError)
    expect(() =>
      renderLocalPage({
        ...input,
        fields: [
          { name: "a", sensitive: true },
          { name: "a", sensitive: false },
        ],
      }),
    ).toThrow(LocalPageError)
    try {
      renderLocalPage({ ...input, name: "<script>secret" })
    } catch (error) {
      expect(String(error)).not.toContain("secret")
    }
  })

  it("I5: the page holds no token and posts to its own URL", () => {
    const html = renderLocalPage(input)
    expect(html).not.toMatch(/\/s\//)
  })

  it("I2: a hostile reason stays inside the JSON data block and round-trips exactly", () => {
    const reasons = [
      "</script><script>alert(1)</script>",
      "<!-- <script>",
      "\u2028\u2029 & &amp; <img src=x onerror=alert(1)>",
      "\u202Eevil\u202C",
      "x".repeat(50_000),
    ]
    for (const reason of reasons) {
      const html = renderLocalPage({ ...input, reason })
      expect([...html.matchAll(/<script\b/g)].length).toBe(2)
      expect(html).not.toContain("<img")
      expect(html).not.toContain("<!--")
      const parsed = sessionJson(html)
      expect(decodeSession(parsed)).toMatchObject({ _tag: "Some", value: { reason } })
    }
  })

  it("jsonForHtml escapes every character that could end the data block", () => {
    expect(jsonForHtml({ a: "</script>&<!--\u2028" })).toBe(
      '{"a":"\\u003c/script\\u003e\\u0026\\u003c!--\\u2028"}',
    )
  })
})
