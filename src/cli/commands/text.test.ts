import { Console, Context, Effect } from "effect"
import { CliError } from "effect/cli"
import { describe, expect, it } from "vitest"
import { makeCanary } from "../../../test/support/canary.ts"
import { secretName } from "../../../test/support/provider-contract.ts"
import { FieldMetadata } from "../../domain/metadata.ts"
import type { FieldName } from "../../domain/names.ts"
import type { ListedSecret } from "../../provider/Registry.ts"
import { describeStores, formatDuration, formatUtc, renderList, storedLine } from "./text.ts"
import { isStoreCommandPath, presenter, usageProblemText } from "./usage.ts"

const field = (name: string, sensitive: boolean, link = false) =>
  new FieldMetadata({
    name: name as FieldName,
    sensitive,
    ...(link ? { link: { invalid: true as const } } : {}),
  })

const NOW = Date.UTC(2026, 11, 7, 12, 0, 30)

describe("secrets list: the text", () => {
  it("S7 T9: one row per secret with store, expiry and fields (secret or not, or a link); unusable and ambiguous entries are marked", () => {
    const secrets: Array<ListedSecret> = [
      {
        name: secretName("NPM"),
        fields: [field("value", true)],
        expiresAt: new Date(NOW + 90 * 60_000).toISOString(),
        revision: "0".repeat(32),
        provider: "local",
        ambiguous: true,
      },
      {
        name: secretName("npm"),
        fields: [field("token", true, true), field("user", false)],
        provider: "onepassword",
        ambiguous: true,
      },
      { name: secretName("OLD"), fields: [], unusable: true, provider: "local", ambiguous: false },
    ]
    const lines = renderList(
      describeStores([{ id: "local" }, { id: "onepassword" }], "Agents"),
      secrets,
      NOW,
    )
    expect(lines[0]).toBe('Stores: local store, 1Password (vault "Agents")')
    expect(lines[1]).toMatch(/^NAME\s+STORE\s+EXPIRES\s+FIELDS$/)
    expect(lines[2]).toMatch(
      /^NPM\s+local store\s+2026-12-07 13:30 UTC \(in 1 hour 30 min\)\s+value \(secret\) \[more than one secret has this name/,
    )
    expect(lines[3]).toMatch(
      /^npm\s+1Password\s+never\s+token \(link\), user \[more than one secret/,
    )
    expect(lines[4]).toMatch(
      /^OLD\s+local store\s+-\s+unusable: remove it with `secrets remove OLD`$/,
    )
    expect(lines).toHaveLength(5)
  })

  it("T9: an empty listing says so; configuration text is shown as printable ASCII only", () => {
    expect(renderList(describeStores([{ id: "local" }], undefined), [], NOW)).toEqual([
      "Stores: local store",
      "No secrets.",
    ])
    expect(describeStores([{ id: "onepassword" }], "A\u001b[2Jb")).toBe(
      '1Password (vault "A?[2Jb")',
    )
  })

  it("expiry text: UTC rounded down to the minute, durations in days, hours and minutes", () => {
    expect(formatUtc(NOW)).toBe("2026-12-07 12:00 UTC")
    expect(formatDuration(59)).toBe("59 s")
    expect(formatDuration(60)).toBe("1 min")
    expect(formatDuration(86_400)).toBe("1 day")
    expect(formatDuration(604_800)).toBe("7 days")
    expect(formatDuration(90_061)).toBe("1 day 1 hour 1 min")
  })
})

describe("secrets add: the success line", () => {
  it("T9: names the secret, its fields and until when; in a runtime directory, also that it may be deleted earlier, never that it will be", () => {
    const line = (runtimeDir: boolean) =>
      storedLine(secretName("DB"), ["user", "password"] as never, NOW + 3600_000, NOW, runtimeDir)
    expect(line(false)).toBe(
      "Stored DB (fields user, password) in the local store until 2026-12-07 13:00 UTC (in 1 hour).",
    )
    expect(line(true)).toBe(
      "Stored DB (fields user, password) in the local store until 2026-12-07 13:00 UTC (in 1 hour). The system may delete it earlier, when you log out or restart.",
    )
  })
})

describe("secrets add, list, remove: usage errors", () => {
  it("T9: a wrong invocation of a store command is described by kind only, never by the argument typed", () => {
    for (const tag of [
      "MissingArgument",
      "UnexpectedArgument",
      "UnrecognizedOption",
      "DuplicateOption",
      "MissingOption",
      "InvalidValue",
      "UnknownSubcommand",
    ]) {
      expect(usageProblemText(tag)).toMatch(/^[a-z][a-z ,;()]+[a-z)]$/)
    }
    expect(isStoreCommandPath(["secrets", "add"])).toBe(true)
    expect(isStoreCommandPath(["secrets", "remove"])).toBe(true)
    expect(isStoreCommandPath(["secrets", "mcp"])).toBe(false)
    expect(isStoreCommandPath(["secrets"])).toBe(false)
  })

  it("T9: every wrong invocation, at the root, of `secrets mcp` or of a store command, is printed without the argument typed", async () => {
    const value = makeCanary()
    const errors = [
      new CliError.UnknownSubcommand({ subcommand: value, suggestions: [] }),
      new CliError.UnexpectedArgument({ arguments: [value] }),
      new CliError.UnrecognizedOption({ option: `--${value}`, suggestions: [] }),
      new CliError.InvalidValue({ option: "completions", value, expected: "bash", kind: "flag" }),
    ]
    for (const commandPath of [["secrets"], ["secrets", "mcp"], ["secrets", "add"]]) {
      const printed: Array<string> = []
      const capture = (...args: ReadonlyArray<unknown>) => void printed.push(args.join(" "))
      const console = { log: capture, error: capture } as unknown as Console.Console
      await Effect.runPromise(
        presenter
          .present({
            _tag: "InvalidInvocation",
            commandPath,
            helpDoc: { description: "d", usage: "u", flags: [], annotations: Context.empty() },
            errors,
          })
          .pipe(Effect.provideService(Console.Console, console)),
      )
      const text = printed.join("\n")
      expect(text, commandPath.join(" ")).not.toContain(value)
      expect(text).toContain("secrets: unknown command; see the usage above")
      expect(text).toContain("secrets: unknown option; see the usage above")
    }
  })
})
