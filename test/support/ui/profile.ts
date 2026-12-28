/**
 * A Chromium with a profile on disk, as a user's browser has, for tests of
 * what it writes there (I9). `browser.ts` gives every page a context in memory,
 * and the headless shell saves no sessions, so this takes the whole browser:
 * `bunx playwright-core install chromium`.
 */
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join, relative } from "node:path"
import { type BrowserContext, chromium } from "playwright-core"
import type { TestContext } from "vitest"
import { browserEnv } from "./browser.ts"

export interface Profile {
  readonly context: BrowserContext
  /** The profile's files that hold `text`, in UTF-8 or UTF-16, by their paths in it. */
  readonly filesWith: (text: string) => ReadonlyArray<string>
  /** Closes the browser as a user does; its files stay until `remove`. */
  readonly quit: () => Promise<void>
  readonly remove: () => Promise<void>
}

/** Skips the running test when the browser is missing, but never in CI (as `skipWithout`). */
export const openProfile = async (test: TestContext): Promise<Profile> => {
  if (!existsSync(chromium.executablePath()) && (process.env.CI ?? "") === "") {
    test.skip(
      'chromium is not installed: bunx playwright-core install chromium (docs/testing.md, "Browser tests")',
    )
  }
  const dir = mkdtempSync(join(tmpdir(), "secrets-profile-"))
  const context = await chromium.launchPersistentContext(dir, {
    channel: "chromium",
    headless: true,
    env: browserEnv(),
  })
  let open = true
  const quit = async () => {
    if (open) await context.close()
    open = false
  }
  return {
    context,
    filesWith: (text) => {
      // As bytes: `includes` with the encoding "utf16le" finds a text only at an even offset.
      const forms = [Buffer.from(text, "utf8"), Buffer.from(text, "utf16le")]
      return readdirSync(dir, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile())
        .flatMap((entry) => {
          const file = join(entry.parentPath, entry.name)
          let bytes: Buffer
          try {
            bytes = readFileSync(file)
          } catch {
            return [] // The browser removed it meanwhile.
          }
          return forms.some((form) => bytes.includes(form)) ? [relative(dir, file)] : []
        })
    },
    quit,
    remove: async () => {
      await quit()
      rmSync(dir, { recursive: true, force: true, maxRetries: 5 })
    },
  }
}
