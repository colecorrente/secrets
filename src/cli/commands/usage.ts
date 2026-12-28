/**
 * The options `effect/cli` gives every command, without its `--wizard`; and
 * T9: how a wrong invocation of `secrets` is reported. `effect/cli` quotes
 * the offending argument ("Unexpected positional argument: \"...\"",
 * "Unknown subcommand \"...\"", "Invalid value for flag --completions:
 * \"...\""), and someone who types `secrets add NAME <value>`, pastes a
 * value at the root or after `secrets mcp`, or as a global flag's value,
 * would see the value printed back. So for every command the help is shown
 * as usual and each problem as fixed text by kind only. A store command
 * (`add`, `list`, `remove`) then exits 64; the root and `secrets mcp` keep
 * `effect/cli`'s exit code (1). `--help` and `--version` are not invalid
 * invocations and print as `effect/cli` does.
 */
import { Console, Effect, Layer } from "effect"
import { CliConfig, CliError, CliOutput, GlobalFlag } from "effect/cli"
import { CommandFailed } from "./shared.ts"
import { EXIT_USAGE } from "./text.ts"

/**
 * The options every command has. Not `effect/cli`'s `--wizard`: it chooses a
 * command after `startup.ts` has read the command line, so the lock would not
 * be open for `list` (X6), nor stdout taken over for `mcp`.
 */
export const cliConfigLayer: Layer.Layer<never> = CliConfig.layer({
  builtIns: [GlobalFlag.Help, GlobalFlag.Version, GlobalFlag.Completions, GlobalFlag.LogLevel],
})

const STORE_COMMANDS = ["add", "list", "remove"]

/** Whether `path` (`["secrets", "add"]`) is one of the store commands. */
export const isStoreCommandPath = (path: ReadonlyArray<string>): boolean =>
  path.length === 2 && STORE_COMMANDS.includes(path[1] as string)

/** Fixed text per kind of problem: never the argument or option as typed. */
export const usageProblemText = (tag: string): string => {
  switch (tag) {
    case "UnknownSubcommand":
      return "unknown command"
    case "MissingArgument":
      return "a required argument is missing"
    case "UnexpectedArgument":
      return "unexpected argument (values are never taken from the command line; secrets add asks for them at a hidden prompt)"
    case "UnrecognizedOption":
      return "unknown option"
    case "DuplicateOption":
      return "an option is given more than once"
    case "MissingOption":
      return "a required option is missing"
    case "InvalidValue":
      return "an option or argument has an invalid value"
    default:
      return "invalid arguments"
  }
}

/** The presenter: `CliOutput.defaultPresenter`, but never quoting an argument of a wrong invocation. */
export const presenter: CliOutput.Presenter = {
  present: (event) => {
    if (event._tag !== "InvalidInvocation") return CliOutput.defaultPresenter.present(event)
    return CliOutput.defaultPresenter
      .present({
        _tag: "Help",
        reason: "Implicit",
        commandPath: event.commandPath,
        helpDoc: event.helpDoc,
      })
      .pipe(
        Effect.andThen(
          Effect.forEach(
            [...new Set(event.errors.map((e) => usageProblemText(e._tag)))],
            (text) => Console.error(`secrets: ${text}; see the usage above`),
            { discard: true },
          ),
        ),
      )
  },
}

export const presenterLayer: Layer.Layer<never> = CliOutput.layerPresenter(presenter)

/**
 * A wrong invocation of a store command, already reported by `presenter`,
 * ends with exit 64 instead of the runtime's 1, and nothing more is printed.
 */
export const usageExitCode = <A, E, R>(
  program: Effect.Effect<A, E, R>,
): Effect.Effect<A, E | CommandFailed, R> =>
  Effect.mapError(program, (error) =>
    CliError.isCliError(error) &&
    error._tag === "ShowHelp" &&
    error.errors.length > 0 &&
    isStoreCommandPath(error.commandPath)
      ? new CommandFailed({ text: "invalid arguments", code: EXIT_USAGE })
      : error,
  )
