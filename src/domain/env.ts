/**
 * Environment variables: name syntax (X4), name patterns shared by the
 * provider (which declares its credential variables) and the runner (which
 * strips them, X3), and the minimal environment every child gets (X7) next
 * to the prose the approval prompt uses for it.
 */
import { ENV_VAR_NAME_PATTERN } from "./patterns.ts"

/**
 * X4 syntax only (no denylist): `ENV_VAR_NAME_PATTERN`, and not `__proto__`,
 * which matches the pattern but is not an ordinary property name on a plain
 * object. Exact, case-sensitive comparison: only the lower-case spelling is
 * special to JavaScript. (`parseEnvVarName` refuses every spelling of
 * `__PROTO__` through the denylist as well.)
 */
export const isEnvVarNameSyntax = (name: unknown): name is string =>
  typeof name === "string" && ENV_VAR_NAME_PATTERN.test(name) && name !== "__proto__"

/**
 * A pattern for an environment variable name. A trailing `*` matches any
 * suffix (`OP_SESSION_*`); anything else is an exact, case-sensitive name.
 */
export type EnvNamePattern = string

/** Whether `name` matches any of `patterns` (see `EnvNamePattern`). */
export const matchesEnvNamePattern = (
  patterns: ReadonlyArray<EnvNamePattern>,
  name: string,
): boolean =>
  patterns.some((pattern) =>
    pattern.endsWith("*") ? name.startsWith(pattern.slice(0, -1)) : name === pattern,
  )

/**
 * Passed to every child when set in the server's environment. Exact names
 * only (no prefixes, so `LC_SECRET_TOKEN` is not passed). Each is needed for
 * ordinary commands to work and none is a credential or a handle to one:
 *
 * - `PATH`: `command[0]` is resolved through it; without it `sh`, `curl` and
 *   friends are not found.
 * - `HOME`: tools read their configuration from it (and fail without it).
 *   This hands out no new access: the command runs as the same user and can
 *   read the same files by path anyway.
 * - `USER`, `LOGNAME`: the user's login name; tools default usernames to it.
 * - `SHELL`: the user's shell; some tools spawn it.
 * - `LANG`, `LANGUAGE`, `LC_*` (the POSIX and glibc categories by name):
 *   locale, so output and UTF-8 handling match the user's terminal.
 * - `TZ`: time zone.
 * - `TERM`: terminal type; some tools warn or refuse without it.
 * - `TMPDIR`: where to put temporary files (per user on macOS).
 *
 * Deliberately not passed (add them with `SECRETS_PASS_ENV` if a command
 * needs them; the prompt then names them):
 *
 * - `SSH_AUTH_SOCK`: the SSH agent's socket. Whoever holds it can sign with
 *   every key the agent holds (log into servers, push to repositories)
 *   without reading the key.
 * - `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`: lead to the user's session
 *   bus and runtime sockets, including the desktop keyring (Secret Service),
 *   which may hand out stored passwords while unlocked.
 * - `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`: on X11 any client may read
 *   the screen and inject keystrokes into other windows.
 * - `GPG_AGENT_INFO`, `GNUPGHOME`, proxies, CA bundles, tool settings: not
 *   credentials as such, but each changes where a command connects or what
 *   it trusts; the user opts in per name.
 */
export const DEFAULT_PASS_ENV: ReadonlyArray<string> = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "LANG",
  "LANGUAGE",
  "LC_ALL",
  "LC_ADDRESS",
  "LC_COLLATE",
  "LC_CTYPE",
  "LC_IDENTIFICATION",
  "LC_MEASUREMENT",
  "LC_MESSAGES",
  "LC_MONETARY",
  "LC_NAME",
  "LC_NUMERIC",
  "LC_PAPER",
  "LC_TELEPHONE",
  "LC_TIME",
  "TZ",
  "TERM",
  "TMPDIR",
]

/**
 * X7: how the approval prompt describes `DEFAULT_PASS_ENV`. Kept in step with
 * the list by `env.test.ts` (every non-`LC_` name, and the `LC_` family). The
 * e2e tests parse the prompt, so the text is part of its contract.
 */
export const MINIMAL_ENV_TEXT =
  "only these variables of the server's environment: PATH, HOME, USER, LOGNAME, SHELL, " +
  "TMPDIR, TERM, TZ, LANG, LANGUAGE and the LC_ locale variables"
