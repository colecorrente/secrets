/**
 * Runner errors. Every message is a fixed string plus, at most, a validated
 * label. None carries a secret value, an env dump, argv, or a platform error
 * (whose message can quote the command line).
 */
import { Schema } from "effect"

const INVALID_REQUEST_REASONS = {
  "empty-command": "The command must be a non-empty list of arguments",
  "invalid-argument": "Every argument must be a string without NUL characters",
  "invalid-cwd": "The working directory must be an absolute path without NUL characters",
  "invalid-timeout": "The timeout must be a positive number of seconds (at most one day)",
  "invalid-max-output": "The output cap must be a positive whole number of bytes",
  "invalid-env-name": "An injected environment variable name is not allowed (X4)",
  "denied-env-name": "An injected environment variable name is reserved for the provider (X3)",
  "duplicate-env-name": "The same environment variable is injected twice",
  "invalid-label": "A secret label must match ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$",
  "nul-in-value": "A secret value contains a NUL character and cannot be passed in the environment",
} as const

export type InvalidRunRequestReason = keyof typeof INVALID_REQUEST_REASONS

export class InvalidRunRequest extends Schema.TaggedError<InvalidRunRequest>()(
  "InvalidRunRequest",
  {
    reason: Schema.Literals(
      Object.keys(INVALID_REQUEST_REASONS) as [
        InvalidRunRequestReason,
        ...InvalidRunRequestReason[],
      ],
    ),
  },
) {
  override get message(): string {
    return INVALID_REQUEST_REASONS[this.reason]
  }
}

/**
 * S5: the run is refused because a value cannot be masked: a sensitive value
 * shorter than 8 characters, or a value that collides with the mask token.
 */
export class UnmaskableSecret extends Schema.TaggedError<UnmaskableSecret>()("UnmaskableSecret", {
  label: Schema.String,
  reason: Schema.Literals(["too-short", "collides-with-mask-token"]),
}) {
  override get message(): string {
    return this.reason === "too-short"
      ? `${this.label} is a sensitive value shorter than 8 characters; it cannot be masked, so the command was not run`
      : `${this.label} cannot be masked safely (its value collides with the mask token), so the command was not run`
  }
}

export class CommandNotFound extends Schema.TaggedError<CommandNotFound>()("CommandNotFound", {}) {
  override get message(): string {
    return "The command was not found (check the executable name and PATH)"
  }
}

export class CommandPermissionDenied extends Schema.TaggedError<CommandPermissionDenied>()(
  "CommandPermissionDenied",
  {},
) {
  override get message(): string {
    return "Permission denied while starting the command (the executable or the working directory)"
  }
}

export class InvalidWorkingDirectory extends Schema.TaggedError<InvalidWorkingDirectory>()(
  "InvalidWorkingDirectory",
  { reason: Schema.Literals(["not-found", "not-a-directory", "not-accessible"]) },
) {
  override get message(): string {
    switch (this.reason) {
      case "not-found":
        return "The working directory does not exist"
      case "not-a-directory":
        return "The working directory is not a directory"
      default:
        return "The working directory cannot be accessed"
    }
  }
}

/** Any other failure to start the command. Deliberately carries no cause. */
export class SpawnFailed extends Schema.TaggedError<SpawnFailed>()("SpawnFailed", {}) {
  override get message(): string {
    return "The command could not be started"
  }
}

export type RunError =
  | InvalidRunRequest
  | UnmaskableSecret
  | CommandNotFound
  | CommandPermissionDenied
  | InvalidWorkingDirectory
  | SpawnFailed
