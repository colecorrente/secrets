/**
 * Validated identifiers. Everything the agent sends is hostile input, so each
 * of these is checked against a strict pattern before it reaches a provider or
 * a child process (P2, X4).
 *
 * Validation failures never echo the rejected input: it may be crafted to
 * smuggle control characters or other surprises into logs and transcripts.
 */
import { Result, Schema } from "effect"
import { InvalidInput } from "./errors.ts"

/** P2: `^[A-Za-z][A-Za-z0-9_-]{0,63}$` */
export const SECRET_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/

/** P2: `^[a-z][a-z0-9_]{0,31}$` */
export const FIELD_NAME_PATTERN = /^[a-z][a-z0-9_]{0,31}$/

/** X4: `^[A-Za-z_][A-Za-z0-9_]*$`, capped at 128 characters. */
export const ENV_VAR_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/

/** The field a bare `NAME` reference points at. */
export const DEFAULT_FIELD = "value"

export const SecretName = Schema.String.check(
  Schema.isPattern(SECRET_NAME_PATTERN, {
    message: "secret names must match ^[A-Za-z][A-Za-z0-9_-]{0,63}$",
  }),
).pipe(Schema.brand("SecretName"))
export type SecretName = typeof SecretName.Type

export const FieldName = Schema.String.check(
  Schema.isPattern(FIELD_NAME_PATTERN, {
    message: "field names must match ^[a-z][a-z0-9_]{0,31}$",
  }),
).pipe(Schema.brand("FieldName"))
export type FieldName = typeof FieldName.Type

/**
 * X4: names that change how a program or its loader/interpreter behaves,
 * where it reads or writes files, or where it sends traffic. Binding a secret
 * to one of these could turn the value into a file or directory name on disk,
 * a host name or URL on the network, or loader/interpreter input, all outside
 * the masker's reach, so they are refused outright.
 *
 * A denylist can never be complete; it is a safety net next to the approval
 * prompt, which shows every name. An allowlist is not workable: legitimate
 * names are arbitrary (`GITHUB_TOKEN`, `STRIPE_KEY`, `DATABASE_URL`).
 *
 * Rules, all compared on the upper-cased name (Windows env names are
 * case-insensitive), in this order:
 * 1. `ENV_DENYLIST`: exact names. Refused.
 * 2. `ENV_DENYLIST_PREFIXES`: loader/interpreter families. Refused.
 * 3. `ENV_DENYLIST_SUFFIXES`: names whose value is, by convention, a path, a
 *    file, a directory, an option/flag string, a hook, an init/rc script, a
 *    proxy or registry endpoint, a history file or a program to run. Refused.
 * 4. `ENV_TOOL_PREFIXES`: tool configuration namespaces (npm, pip, docker,
 *    cargo, ...) where almost every name is an option, refused unless the name
 *    ends with one of `ENV_CREDENTIAL_SUFFIXES` (`DOCKER_PASSWORD`,
 *    `CARGO_REGISTRY_TOKEN`, `YARN_NPM_AUTH_TOKEN` stay usable).
 */
export const ENV_DENYLIST: ReadonlySet<string> = new Set([
  // JavaScript object magic: the env is built as an object (buildChildEnv
  // uses a null-prototype object, but the platform spawner does not).
  "__PROTO__",
  // shell and process basics
  "PATH",
  "IFS",
  "ENV",
  "BASH_ENV",
  "SHELLOPTS",
  "BASHOPTS",
  "PS4",
  "PROMPT_COMMAND",
  "CDPATH",
  "GLOBIGNORE",
  "HOME",
  "SHELL",
  "TMPDIR",
  "ZDOTDIR",
  "XDG_CONFIG_HOME",
  // node
  "NODE_OPTIONS",
  "NODE_PATH",
  "NODE_EXTRA_CA_CERTS",
  "NODE_TLS_REJECT_UNAUTHORIZED",
  "NODE_REPL_EXTERNAL_MODULE",
  "BUN_OPTIONS",
  "DENO_DIR",
  // jvm
  "JAVA_TOOL_OPTIONS",
  "_JAVA_OPTIONS",
  "JDK_JAVA_OPTIONS",
  "CLASSPATH",
  // other interpreters
  "PHPRC",
  "PHP_INI_SCAN_DIR",
  "LUA_INIT",
  "LUA_PATH",
  "LUA_CPATH",
  "ERL_FLAGS",
  "ERL_AFLAGS",
  "ERL_ZFLAGS",
  "R_PROFILE",
  "R_PROFILE_USER",
  // glibc
  "GCONV_PATH",
  "LOCPATH",
  "HOSTALIASES",
  "RESOLV_HOST_CONF",
  // programs that run other programs
  "EDITOR",
  "VISUAL",
  "PAGER",
  "MANPAGER",
  "BROWSER",
  "LESSOPEN",
  "LESSCLOSE",
  "SSH_ASKPASS",
  "SUDO_ASKPASS",
  // TLS trust and proxies (a value used as a host leaks through DNS)
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "REQUESTS_CA_BUNDLE",
  "CURL_CA_BUNDLE",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "ALL_PROXY",
  "NO_PROXY",
  "FTP_PROXY",
  // more shell state
  "PS0",
  "PS1",
  "PS2",
  "PS3",
  "PWD",
  "OLDPWD",
  "TMP",
  "TEMP",
  "TERMINFO",
  "MANOPT",
  "LOCALDOMAIN",
  "DISPLAY",
  "WAYLAND_DISPLAY",
  "XAUTHORITY",
  "KUBECONFIG",
  "WINEPREFIX",
  "WINELOADER",
  "WINESERVER",
  "WINEDLLOVERRIDES",
  // node: files and directories written or read, IPC
  "NODE_V8_COVERAGE",
  "NODE_REDIRECT_WARNINGS",
  "NODE_ICU_DATA",
  "NODE_COMPILE_CACHE",
  "NODE_CHANNEL_FD",
  "NODE_CHANNEL_SERIALIZATION_MODE",
  "NODE_UNIQUE_ID",
  "NODE_TEST_CONTEXT",
  "NODE_DEBUG",
  "NODE_DEBUG_NATIVE",
  // go (no `GO` prefix: it would catch `GOOGLE_API_KEY`)
  "GOROOT",
  "GOENV",
  "GOCACHE",
  "GOMODCACHE",
  "GOBIN",
  "GOWORK",
  "GOSUMDB",
  "GONOSUMDB",
  "GONOSUMCHECK",
  "GOPRIVATE",
  "GOINSECURE",
  "GOVCS",
  "GOTOOLCHAIN",
  "GOAUTH",
  "GODEBUG",
  "GOEXPERIMENT",
  // R
  "R_LIBS",
  "R_LIBS_USER",
  "R_LIBS_SITE",
  "R_ENVIRON",
  "R_ENVIRON_USER",
])

/** X4: loader/interpreter families refused by prefix, with no exception. */
export const ENV_DENYLIST_PREFIXES: ReadonlyArray<string> = [
  "LD_",
  "DYLD_",
  "PYTHON",
  "PERL",
  "RUBY",
  "GIT_",
  "MALLOC_",
  "GLIBC_",
  "BASH_",
  "LUA_",
  "ERL_",
  "JAVA",
  "_JAVA_",
  "JDK_",
  "RUST",
  "CGO_",
  "DOTNET_",
  "COMPLUS_",
  "CORECLR_",
  "ASPNETCORE_",
  "OPENSSL_",
  "KRB5",
  "XDG_",
  "DBUS_",
  "SOCKS",
  "LESS",
  "ELECTRON_",
]

/**
 * X4: names refused by suffix: the value is, by convention, a path, file or
 * directory, an option string, a hook, an init/rc script, a proxy or
 * registry endpoint, a history file, or a program to run.
 */
export const ENV_DENYLIST_SUFFIXES: ReadonlyArray<string> = [
  "PATH",
  "DIR",
  "DIRS",
  "HOME",
  "FILE",
  "FILES",
  "CONFIG",
  "CONF",
  "RC",
  "INIT",
  "STARTUP",
  "HISTORY",
  "OPTIONS",
  "OPTS",
  "FLAGS",
  "ARGS",
  "HOOK",
  "HOOKS",
  "PROXY",
  "REGISTRY",
  "INDEX_URL",
  "BUNDLE",
  "LIBRARY",
  "LIBS",
  "MODULES",
  "SOCK",
  "EDITOR",
  "PAGER",
  "ASKPASS",
  "SHELL",
]

/**
 * X4: tool configuration namespaces. Nearly every name in them is an option
 * (a registry URL, a cache directory, a log file), so they are refused unless
 * the name ends with one of `ENV_CREDENTIAL_SUFFIXES`.
 */
export const ENV_TOOL_PREFIXES: ReadonlyArray<string> = [
  "NPM_CONFIG_",
  "YARN_",
  "BUN_",
  "DENO_",
  "PIP_",
  "UV_",
  "DOCKER_",
  "CARGO_",
  "MAVEN_",
  "GRADLE_",
  "COMPOSER_",
  "GEM_",
  "SSH_",
]

/** X4: suffixes that keep a name in a tool namespace usable (credentials). */
export const ENV_CREDENTIAL_SUFFIXES: ReadonlyArray<string> = [
  "_TOKEN",
  "_TOKENS",
  "_PASSWORD",
  "_PASSWD",
  "_SECRET",
  "_KEY",
  "_AUTH",
  "_USER",
  "_USERNAME",
]

export const isDeniedEnvVarName = (name: string): boolean => {
  const upper = name.toUpperCase()
  if (ENV_DENYLIST.has(upper)) return true
  if (ENV_DENYLIST_PREFIXES.some((prefix) => upper.startsWith(prefix))) return true
  if (ENV_DENYLIST_SUFFIXES.some((suffix) => upper.endsWith(suffix))) return true
  return (
    ENV_TOOL_PREFIXES.some((prefix) => upper.startsWith(prefix)) &&
    !ENV_CREDENTIAL_SUFFIXES.some((suffix) => upper.endsWith(suffix))
  )
}

export const EnvVarName = Schema.String.check(
  Schema.isPattern(ENV_VAR_NAME_PATTERN, {
    message: "environment variable names must match ^[A-Za-z_][A-Za-z0-9_]*$ (max 128)",
  }),
  Schema.makeFilter((name: string) =>
    isDeniedEnvVarName(name)
      ? "this environment variable name is on the loader/interpreter denylist"
      : undefined,
  ),
).pipe(Schema.brand("EnvVarName"))
export type EnvVarName = typeof EnvVarName.Type

/** `NAME` (meaning `NAME.value`) or `NAME.field`. */
export class SecretRef extends Schema.Class<SecretRef>("secrets/domain/SecretRef")({
  name: SecretName,
  field: FieldName,
}) {
  override toString(): string {
    return `${this.name}.${this.field}`
  }
}

const decodeSecretName = Schema.decodeUnknownResult(SecretName)
const decodeFieldName = Schema.decodeUnknownResult(FieldName)
const decodeEnvVarName = Schema.decodeUnknownResult(EnvVarName)

const invalid = (kind: InvalidInput["kind"], reason: string) => new InvalidInput({ kind, reason })

/** Parse an untrusted secret name. The error never contains the input. */
export const parseSecretName = (input: unknown): Result.Result<SecretName, InvalidInput> =>
  Result.mapError(decodeSecretName(input), () =>
    invalid("secretName", "secret names must match ^[A-Za-z][A-Za-z0-9_-]{0,63}$"),
  )

/** Parse an untrusted field name. The error never contains the input. */
export const parseFieldName = (input: unknown): Result.Result<FieldName, InvalidInput> =>
  Result.mapError(decodeFieldName(input), () =>
    invalid("fieldName", "field names must match ^[a-z][a-z0-9_]{0,31}$"),
  )

/** Parse an untrusted env var name (X4). The error never contains the input. */
export const parseEnvVarName = (input: unknown): Result.Result<EnvVarName, InvalidInput> =>
  Result.mapError(decodeEnvVarName(input), () =>
    typeof input === "string" && ENV_VAR_NAME_PATTERN.test(input)
      ? invalid("envVarName", "this environment variable name is on the denylist")
      : invalid("envVarName", "environment variable names must match ^[A-Za-z_][A-Za-z0-9_]*$"),
  )

/** Parse `NAME` or `NAME.field`. Exactly zero or one `.` is allowed. */
export const parseSecretRef = (input: unknown): Result.Result<SecretRef, InvalidInput> => {
  if (typeof input !== "string") {
    return Result.fail(invalid("secretRef", "a secret reference must be a string"))
  }
  const parts = input.split(".")
  if (parts.length > 2) {
    return Result.fail(invalid("secretRef", "a secret reference is NAME or NAME.field"))
  }
  const [rawName, rawField = DEFAULT_FIELD] = parts
  const name = parseSecretName(rawName)
  if (Result.isFailure(name)) return Result.fail(name.failure)
  const field = parseFieldName(rawField)
  if (Result.isFailure(field)) return Result.fail(field.failure)
  return Result.succeed(new SecretRef({ name: name.success, field: field.success }))
}
