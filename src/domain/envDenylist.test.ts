import { describe, expect, it } from "@effect/vitest"
import { Result } from "effect"
import fc from "fast-check"
import {
  ENV_CREDENTIAL_NAMES,
  ENV_CREDENTIAL_SUFFIXES,
  ENV_DENYLIST,
  ENV_DENYLIST_PREFIXES,
  ENV_DENYLIST_SUFFIXES,
  ENV_TOOL_PREFIXES,
  envVarNameRefusal,
} from "./envDenylist.ts"
import { parseEnvVarName } from "./names.ts"

const names = (text: string) => text.split(/\s+/)

/**
 * What X4 must refuse, by what a program does with the value. Written out by
 * hand, never taken from the tables: one of their entries that goes missing
 * fails here. For a family (a prefix or a suffix) it takes a name that only
 * this family refuses, a real one where there is one.
 */
const REFUSED: ReadonlyArray<readonly [what: string, names: ReadonlyArray<string>]> = [
  ["JavaScript takes for the prototype of an object", names(`__PROTO__`)],
  [
    "a shell runs, expands in its prompt, or splits and finds commands with",
    names(`PATH IFS ENV BASH_ENV SHELLOPTS BASHOPTS CDPATH GLOBIGNORE PROMPT_COMMAND PS0 PS1 PS2
      PS3 PS4 BASH_XTRACEFD`),
  ],
  [
    "the loader and the C library read before the program starts",
    names(`LD_PRELOAD LD_LIBRARY_PATH DYLD_INSERT_LIBRARIES GCONV_PATH LOCPATH GLIBC_TUNABLES
      MALLOC_TRACE`),
  ],
  [
    "Node, Bun and Deno take for options, code, a file to write or a channel to a parent",
    names(`NODE_OPTIONS NODE_PATH NODE_REPL_EXTERNAL_MODULE NODE_V8_COVERAGE NODE_REDIRECT_WARNINGS
      NODE_ICU_DATA NODE_COMPILE_CACHE NODE_CHANNEL_FD NODE_CHANNEL_SERIALIZATION_MODE
      NODE_UNIQUE_ID NODE_TEST_CONTEXT NODE_DEBUG NODE_DEBUG_NATIVE NODE_MODULES
      ELECTRON_RUN_AS_NODE BUN_OPTIONS DENO_DIR`),
  ],
  [
    "Python, Perl, Ruby, PHP, Lua, Erlang or R takes for options, code or a place to load it from",
    names(`PYTHONINSPECT PYTHONPATH PERL5OPT PERL5LIB RUBYOPT RUBYLIB RUBYGEMS_GEMDEPS PHPRC PHP_INI_SCAN_DIR
      LUA_INIT LUA_INIT_5_4 LUA_PATH LUA_CPATH ERL_FLAGS ERL_AFLAGS ERL_ZFLAGS ERL_CRASH_DUMP
      R_PROFILE R_PROFILE_USER R_LIBS R_LIBS_USER R_LIBS_SITE R_ENVIRON R_ENVIRON_USER`),
  ],
  [
    "Java or .NET takes for options, or for code to load at startup",
    names(`JAVA_TOOL_OPTIONS _JAVA_OPTIONS JDK_JAVA_OPTIONS CLASSPATH JAVACMD _JAVA_VERSION_SET
      JDK_ALTERNATE_VM DOTNET_STARTUP_HOOKS DOTNET_ROOT COMPlus_DbgMiniDumpName
      CORECLR_PROFILER ASPNETCORE_HOSTINGSTARTUPASSEMBLIES`),
  ],
  [
    "Go, C and Rust builds take for flags, a compiler, a cache or a server to trust",
    names(`GOROOT GOENV GOCACHE GOMODCACHE GOBIN GOWORK GOSUMDB GONOSUMDB GONOSUMCHECK GOPRIVATE
      GOINSECURE GOVCS GOTOOLCHAIN GOAUTH GODEBUG GOEXPERIMENT CGO_LDFLAGS_ALLOW RUSTC_WRAPPER`),
  ],
  [
    "Git runs as a command",
    names(`GIT_SSH_COMMAND GIT_SSH GIT_PROXY_COMMAND GIT_ASKPASS GIT_EXTERNAL_DIFF GIT_EDITOR
       GIT_CONFIG_PARAMETERS GIT_TEMPLATE_DIR`),
  ],
  [
    "another program runs, or hands to one it runs",
    names(`SHELL EDITOR VISUAL PAGER MANPAGER MANOPT BROWSER LESSOPEN LESSCLOSE LESSKEY SSH_ASKPASS
      SUDO_ASKPASS WINELOADER WINESERVER WINEDLLOVERRIDES`),
  ],
  [
    "programs take for a directory or a file to read or to create",
    names(`HOME PWD OLDPWD TMPDIR TMP TEMP ZDOTDIR TERMINFO KUBECONFIG XDG_CONFIG_HOME
      XDG_CURRENT_DESKTOP XAUTHORITY WINEPREFIX KRB5CCNAME OPENSSL_ENGINES`),
  ],
  [
    "decides which server a program believes, or turns the check off",
    names(`NODE_EXTRA_CA_CERTS NODE_TLS_REJECT_UNAUTHORIZED SSL_CERT_FILE SSL_CERT_DIR
      REQUESTS_CA_BUNDLE CURL_CA_BUNDLE`),
  ],
  [
    "is a host to connect to or to look up, which gives it away in a DNS query",
    names(`HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY FTP_PROXY SOCKS_SERVER HOSTALIASES
      RESOLV_HOST_CONF LOCALDOMAIN DISPLAY WAYLAND_DISPLAY DBUS_SESSION_BUS_ADDRESS`),
  ],
  [
    "is a path, by the end of the name",
    names(`GOPATH IPYTHONDIR PLUGIN_DIRS GNUPGHOME SSLKEYLOGFILE MAKEFILES TALOSCONFIG TMUX_CONF
      PSQL_HISTORY AWS_CA_BUNDLE CRYPTO_LIBRARY LIBS GPG_AGENT_SOCK`),
  ],
  [
    "is run at startup, as a hook or as a program, by the end of the name",
    names(`MYVIMRC VIMINIT TCL_STARTUP PRE_PUSH_HOOK PRE_PUSH_HOOKS SUDO_EDITOR AWS_PAGER
      BORG_ASKPASS MAKESHELL`),
  ],
  [
    "is options, by the end of the name",
    names(`ASAN_OPTIONS HADOOP_OPTS MAKEFLAGS ANSIBLE_SSH_ARGS`),
  ],
  [
    "is a server to fetch from, by the end of the name",
    names(`GOPROXY HELM_REGISTRY PDM_INDEX_URL`),
  ],
  [
    "is an option of a tool that reads its configuration from the environment",
    names(`NPM_CONFIG_PREFIX npm_config_userconfig YARN_NPM_REGISTRY_SERVER BUN_INSTALL DENO_CERT
      PIP_LOG UV_PYTHON DOCKER_HOST CARGO_BUILD_RUSTC_WRAPPER MAVEN_BATCH_ECHO
      GRADLE_RO_DEP_CACHE COMPOSER_ROOT_VERSION GEM_SPEC_CACHE SSH_SK_PROVIDER`),
  ],
]

const refused = (name: string) => envVarNameRefusal(name) !== undefined

describe("the denylist (X4)", () => {
  it.each(REFUSED)("X4: refuses a name whose value %s", (_, group) => {
    const accepted = group.filter((n) => Result.isSuccess(parseEnvVarName(n)))
    expect(accepted).toEqual([])
  })

  it("X4 (property): refuses each of them in any letter case, and says why", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...REFUSED.flatMap(([, group]) => group)),
        fc.array(fc.boolean(), { minLength: 64 }),
        (name, mask) => {
          const mixed = [...name]
            .map((c, i) => (mask[i] ? c.toLowerCase() : c.toUpperCase()))
            .join("")
          const r = parseEnvVarName(mixed)
          expect(Result.isFailure(r) && r.failure.reason, mixed).toContain("refused")
        },
      ),
    )
  })

  it("X4: the list above has every exact name, and for every family a name that nothing else refuses", () => {
    const listed = REFUSED.flatMap(([, group]) => group.map((n) => n.toUpperCase()))
    expect([...ENV_DENYLIST].filter((n) => !listed.includes(n))).toEqual([])
    const families = [
      ...ENV_DENYLIST_PREFIXES.map((f) => [f, (n: string) => n.startsWith(f)] as const),
      ...ENV_DENYLIST_SUFFIXES.map((f) => [f, (n: string) => n.endsWith(f)] as const),
      ...ENV_TOOL_PREFIXES.map((f) => [f, (n: string) => n.startsWith(f)] as const),
    ]
    const only = listed.flatMap((n) => {
      const by = families.filter(([, has]) => has(n))
      return by.length === 1 && !ENV_DENYLIST.has(n) ? by.map(([f]) => f) : []
    })
    expect(families.map(([f]) => f).filter((f) => !only.includes(f))).toEqual([])
  })

  it("X4: every table entry is upper case (names are compared upper-cased)", () => {
    for (const entry of [
      ...ENV_DENYLIST,
      ...ENV_CREDENTIAL_NAMES,
      ...ENV_DENYLIST_PREFIXES,
      ...ENV_DENYLIST_SUFFIXES,
      ...ENV_TOOL_PREFIXES,
      ...ENV_CREDENTIAL_SUFFIXES,
    ]) {
      expect(entry, entry).toBe(entry.toUpperCase())
    }
  })

  it("X4: in a tool's namespace only these endings make a name a credential", () => {
    const endings = ["TOKEN", "TOKENS", "PASSWORD", "PASSWD", "SECRET", "KEY", "AUTH", "USER"]
    // One more would open every tool's options that end with it.
    expect([...ENV_CREDENTIAL_SUFFIXES].sort()).toEqual(
      [...endings, "USERNAME"].map((e) => `_${e}`).sort(),
    )
    for (const e of [...endings, "USERNAME"]) {
      expect(refused(`npm_config_${e.toLowerCase()}`), e).toBe(false)
      // Only as a word of its own, and never for the families refused outright.
      expect(refused(`DOCKER_X${e}`), e).toBe(true)
      expect(refused(`PYTHON_${e}`), e).toBe(true)
    }
  })

  it("X4: a credential on the list of exact names is allowed, and only that name of its family", () => {
    for (const n of ENV_CREDENTIAL_NAMES) {
      expect(refused(n), n).toBe(false)
      // Not a dead entry, and no name beside it passes.
      expect(ENV_DENYLIST.has(n), n).toBe(false)
      for (const other of [`${n}_FILE`, `MY_${n}_PATH`]) expect(refused(other), other).toBe(true)
    }
    for (const n of ["GIT_PASSWORDS", "GIT_TOKEN_", "RUBYGEMS_HOST", "RUBYGEMS_API_KEYS"]) {
      expect(refused(n), n).toBe(true)
    }
    for (const n of ["GIT_HOOK", "WEBHOOK", "MY_SLACK_WEBHOOK", "MAVEN_GPG_PASSPHRASES"]) {
      expect(refused(n), n).toBe(true)
    }
  })

  it("X4 S7: a refusal says which rule it is, and a name chosen as it says is allowed", () => {
    // Harmless names, each caught by its family.
    for (const [name, rule, instead] of [
      ["GIT_PAT", "starts with GIT_", "APP_GIT_PAT"],
      ["RUSTDESK_KEY", "starts with RUST", "APP_RUSTDESK_KEY"],
      ["LESSON_API_KEY", "starts with LESS", "APP_LESSON_API_KEY"],
      ["PYTHONANYWHERE_API_TOKEN", "starts with PYTHON", "APP_PYTHONANYWHERE_API_TOKEN"],
      ["TEAMS_WEBHOOK", "ends with HOOK", "TEAMS_WEBHOOK_URL"],
      ["FIREBASE_CONFIG", "ends with CONFIG", "FIREBASE_CONFIG_VALUE"],
      ["DOCKER_PASS", "starts with DOCKER_", "DOCKER_PASSWORD"],
      ["SSH_PASSPHRASE", "starts with SSH_", "APP_SSH_PASSPHRASE"],
    ] as const) {
      const why = envVarNameRefusal(name)
      expect(why, name).toContain(rule)
      expect(why, name).toContain("harmless ones too")
      expect(why, name).not.toContain(name)
      expect(refused(instead), instead).toBe(false)
    }
    const exact = envVarNameRefusal("KUBECONFIG")
    expect(exact).toContain("use another name")
    expect(exact).not.toContain("harmless")
    expect(exact).not.toContain("KUBECONFIG")
  })

  it("X4: ordinary credential and URL names stay allowed", () => {
    for (const n of ["GITHUB_TOKEN", "DATABASE_URL", "DB_HOST", "STRIPE_KEY", "GOOGLE_API_KEY"]) {
      expect(refused(n), n).toBe(false)
    }
  })
})
