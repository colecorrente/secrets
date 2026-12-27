/**
 * Fake 1Password CLI (`op`) for tests. See docs/testing.md, "The fake `op`",
 * for the contract.
 *
 *   FAKE_OP_STATE  JSON state file (vaults, items, sign-in), read and written
 *   FAKE_OP_LOG    JSONL file; one record per invocation: argv, stdin, OP_* env names
 *   FAKE_OP_FAIL   optional failure mode, see `FailMode` in ./index.ts
 *   FAKE_OP_FAIL_ON optional command path the failure applies to (e.g. "item get");
 *                  every command when unset
 *
 * Run it with `node` (type stripping, no build step). `setupFakeOp()` in
 * ./index.ts writes an `op` shim that does so, so the CLI under test finds
 * it on PATH whether it runs from source or as the compiled binary.
 *
 * Compared with `op` 2.44.0 and 2.32.0 without an account (docs/design.md 7.4
 * has what was seen and what is only assumed): the version, the pipe on stdin,
 * the shape of a whole item, `--fields`, Connect and the failure texts.
 *
 * To add a command: implement it in ./commands/ and register it in COMMANDS.
 */
import {
  appendLog,
  type Context,
  formatError,
  json,
  makeContext,
  OpError,
  parseArgs,
} from "./cli.ts"
import { ITEM_COMMANDS } from "./commands/item.ts"

type Handler = (ctx: Context, args: ReadonlyArray<string>) => number

const whoami: Handler = (ctx, args) => {
  const p = parseArgs(args, {})
  const state = ctx.state()
  if (!state.signedIn) throw new OpError("account is not signed in")
  const a = state.account
  if ((p.flags.get("format") ?? process.env.OP_FORMAT) === "json") ctx.out(json(a))
  else {
    ctx.out(
      `URL:        ${a.url}\nEmail:      ${a.email}\nUser ID:    ${a.user_uuid}\nUser Type:  ${a.user_type}\n`,
    )
  }
  return 0
}

const subcommands =
  (group: string, table: Readonly<Record<string, Handler>>): Handler =>
  (ctx, args) => {
    const [sub, ...rest] = args
    const handler = sub === undefined ? undefined : table[sub]
    if (handler === undefined) {
      throw new OpError(`unknown command "${sub ?? ""}" for "op ${group}"`)
    }
    return handler(ctx, rest)
  }

const COMMANDS: Readonly<Record<string, Handler>> = {
  whoami,
  item: subcommands("item", ITEM_COMMANDS),
}

const allValues = (ctx: Context): ReadonlyArray<string> =>
  ctx
    .state()
    .vaults.flatMap((v) => v.items.flatMap((i) => i.fields.map((f) => f.value ?? "")))
    .filter((v) => v !== "")

/** Without `[ERROR]` and a time, unlike every other text. */
const NO_ACCOUNT = `No accounts configured for use with 1Password CLI.

 - Turn on the 1Password desktop app integration to sign in with the accounts you've added to the app: https://www.1password.dev/cli/app-integration/ for details.
 - Add an account manually with 'op account add' and sign in by entering your password on the command line. See 'op account add --help' for details.
 - Authenticate using a 1Password service account by setting the 'OP_SERVICE_ACCOUNT_TOKEN' environment variable to your service account token. Learn more: https://www.1password.dev/service-accounts/
 - Use 1Password CLI with a Connect server by setting the 'OP_CONNECT_HOST' and 'OP_CONNECT_TOKEN' environment variables to your Connect host and token, respectively. Learn more: https://www.1password.dev/connect/
`

/** The failure mode, if it applies to this command. */
const failModeOf = (ctx: Context): string | undefined => {
  const path = (process.env.FAKE_OP_FAIL_ON ?? "").split(" ")
  return path[0] === "" || path.every((word, i) => ctx.argv[i] === word) ? ctx.failMode : undefined
}

const applyFailMode = (ctx: Context): number | undefined => {
  const mode = failModeOf(ctx)
  switch (mode) {
    case undefined:
    case "killed": // Afterwards, in `main`.
      return undefined
    case "no-account":
      ctx.err(NO_ACCOUNT)
      return 1
    case "app-unreachable":
      throw new OpError(
        "connecting to desktop app: cannot connect to 1Password app, make sure it is running",
      )
    case "not-approved":
      throw new OpError("authorization prompt dismissed, please try again")
    case "bad-token":
      throw new OpError("failed to DecodeSACredentials: failed to parseToken, format is invalid", 9)
    case "not-signed-in":
      throw new OpError(
        "You are not currently signed in. Please run `op signin --help` for instructions",
      )
    case "stderr-leak":
      ctx.err(formatError(`internal error while reading items: ${allValues(ctx).join(" ")}`))
      return 1
    case "malformed-json":
      ctx.out(`[{"id": "x", "title": "${allValues(ctx).join('", "')}`)
      return 0
    case "wrong-shape":
      ctx.out(json({ id: 1, title: 2, type: 3, values: allValues(ctx) }))
      return 0
    case "crash":
      return 2
    default:
      throw new OpError(`fake op: unknown FAKE_OP_FAIL mode "${mode}"`, 99)
  }
}

const run = (ctx: Context): number => {
  const [first, ...rest] = ctx.argv
  if (first === "--version" || first === "-v") {
    ctx.out(`${ctx.state().version}\n`)
    return 0
  }
  const failed = applyFailMode(ctx)
  if (failed !== undefined) return failed
  const handler = first === undefined ? undefined : COMMANDS[first]
  if (handler === undefined) throw new OpError(`unknown command "${first ?? ""}" for "op"`)
  return handler(ctx, rest)
}

const main = (): void => {
  const ctx = makeContext(process.argv.slice(2))
  let exitCode: number
  try {
    exitCode = run(ctx)
  } catch (e) {
    if (e instanceof OpError) {
      ctx.err(formatError(e.message))
      exitCode = e.exitCode
    } else {
      ctx.err(`fake op crashed: ${e instanceof Error ? e.stack : String(e)}\n`)
      exitCode = 98
    }
  }
  appendLog({
    argv: ctx.argv,
    stdin: ctx.stdinRead(),
    opEnv: Object.keys(process.env)
      .filter((k) => k.startsWith("OP_"))
      .sort(),
    exitCode,
  })
  if (failModeOf(ctx) === "killed") process.kill(process.pid, "SIGKILL")
  process.exitCode = exitCode
}

main()
