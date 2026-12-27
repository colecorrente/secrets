/**
 * Numeric limits and defaults that more than one module enforces or states.
 * One definition each, so the server, the browser form, the tool
 * descriptions and the messages cannot drift apart. Plain numbers with the
 * unit in the name (no Effect import), so the browser bundles can use them.
 *
 * Each comment names the invariant in `docs/security.md` that states the
 * value. Changing one changes documented behaviour: update the doc with it.
 */

// --- Secret values (S5) -------------------------------------------------------

/** S5: a sensitive value shorter than this many code points is refused (it cannot be masked safely). */
export const MIN_SENSITIVE_LENGTH = 8

/** S5: the largest value a masker accepts, in UTF-8 bytes (16 KiB); a larger one refuses the run. */
export const MAX_MASKABLE_VALUE_BYTES = 16 * 1024

/** S5: the largest sum of value sizes one masker (one run) accepts, in UTF-8 bytes (32 KiB). */
export const MAX_MASKABLE_TOTAL_BYTES = 32 * 1024

// --- Intake (I1, I3, I6) ------------------------------------------------------

/** I1 (value not stated in the doc): the most fields one intake session may ask for. */
export const MAX_FIELDS = 16

/** I6 (value not stated in the doc): the most removed fields an overwrite session lists. */
export const MAX_REMOVED_FIELDS = 64

/** I9 (value not stated in the doc): longest agent-supplied reason, in UTF-16 code units. */
export const MAX_REASON_LENGTH = 1_000

/** I2 (value not stated in the doc): longest submitted value, in UTF-16 code units. */
export const MAX_VALUE_LENGTH = 16_384

/** I3: the largest localhost request body, in bytes (1 MiB). */
export const MAX_INTAKE_BODY_BYTES = 1024 * 1024

/** I12: what the in-chat form encrypts is padded to a multiple of this, in bytes (4 KiB). */
export const SEALED_BLOCK_BYTES = 4096

/**
 * I12: the most the in-chat form may encrypt in one submit, padding included,
 * in bytes (2 MiB). Room for the largest form: `MAX_FIELDS` values of
 * `MAX_VALUE_LENGTH` characters that JSON writes as six bytes each are 1.5 MiB.
 */
export const MAX_SEALED_BYTES = 2 * 1024 * 1024

/** I3: the largest localhost request line plus header block, in bytes (16 KiB). */
export const MAX_INTAKE_HEADER_BYTES = 16 * 1024

/** I1: intake session lifetime when none is configured, in seconds (10 minutes). */
export const INTAKE_TTL_DEFAULT_SECONDS = 600

/** I1: shortest intake session lifetime, in seconds. */
export const INTAKE_TTL_MIN_SECONDS = 1

/** I1: longest intake session lifetime, in seconds (30 minutes). */
export const INTAKE_TTL_MAX_SECONDS = 1800

/** I1: the most intake sessions pending at once, per process. */
export const MAX_PENDING_INTAKES = 8

/** (No invariant ID; URL mode) how long `secret_request` waits for the form before returning `pending`, in seconds. */
export const INTAKE_WAIT_DEFAULT_SECONDS = 45

/** (No invariant ID) shortest configurable intake wait, in seconds (0: return `pending` at once). */
export const INTAKE_WAIT_MIN_SECONDS = 0

/** (No invariant ID) longest configurable intake wait, in seconds: ends before common 60 s tool-call timeouts. */
export const INTAKE_WAIT_MAX_SECONDS = 50

// --- How long one tool call may take before the user is asked (C6, X6) ---------

/**
 * C6, X6: the time a tool call has until it asks the user or is refused, all
 * its waits together (`callBudget.ts`), in seconds; after an answer, until the
 * command starts. The official MCP clients give up on a call after 60 seconds
 * by default. The rest is for stopping what the call was waiting for: ending
 * `op` takes up to 1 second and the sweep after it up to 3.
 */
export const CALL_BUDGET_SECONDS = 45

// --- Approval (C1) ------------------------------------------------------------

/** C1: how long an approval prompt waits for the user when none is configured, in seconds (10 minutes). */
export const APPROVAL_TIMEOUT_DEFAULT_SECONDS = 600

/** C1: shortest configurable approval timeout, in seconds. */
export const APPROVAL_TIMEOUT_MIN_SECONDS = 1

/** C1: longest configurable approval timeout, in seconds (1 hour). */
export const APPROVAL_TIMEOUT_MAX_SECONDS = 3600

// --- Run, as the agent sees it (X5) -------------------------------------------

/** X5: `run` timeout when the agent gives none, in whole seconds. */
export const RUN_TIMEOUT_DEFAULT_SECONDS = 120

/** X5: shortest `run` timeout the agent may ask for, in whole seconds. */
export const RUN_TIMEOUT_MIN_SECONDS = 1

/** X5: longest `run` timeout the agent may ask for, in whole seconds (30 minutes). */
export const RUN_TIMEOUT_MAX_SECONDS = 1800

/** X5: `run` output kept per stream (stdout, stderr) after masking, in bytes (16 KiB). */
export const RUN_OUTPUT_MAX_BYTES = 16 * 1024

/** X7 (value not stated in the doc): the most extra names `SECRETS_PASS_ENV` may list (each is named in every prompt). */
export const MAX_PASS_ENV = 32

// --- The provider/run lock (X6) -----------------------------------------------

/**
 * X6: how long a provider call or run waits for the per-user lock before it is
 * refused, in seconds. In a tool call, less when its budget is used up first.
 */
export const USER_LOCK_WAIT_SECONDS = CALL_BUDGET_SECONDS

/**
 * C6: how long a request waits for its turn to ask the user, while another
 * approval is open or a command runs in this server, before it is refused, in
 * seconds. Shorter than the call's budget, so that a request whose turn comes
 * late still has time to read what its prompt shows.
 */
export const APPROVAL_GATE_WAIT_SECONDS = 35

/**
 * C6: in MCP 2026-07-28, how long a prompt is kept for the user before a
 * request that has waited its whole turn may take its place, in seconds.
 */
export const APPROVAL_KEPT_SECONDS = 30

/** C6: how much longer that request then waits for the work behind the prompt to end, in seconds. */
export const APPROVAL_TAKEOVER_SECONDS = 5

/** C7: the most questions open at once in MCP 2026-07-28, per process. */
export const MAX_OPEN_QUESTIONS = 16

// --- Runner sanity bounds (X5) ------------------------------------------------
// The runner's own input check, far above the agent-facing limits: it rejects
// nonsense from a caller, it is not the policy. The policy is `RUN_*` above.

/** X5: the largest timeout the runner accepts from any caller, in seconds (1 day). */
export const RUNNER_TIMEOUT_CEILING_SECONDS = 86_400

/** X5: the largest per-stream output cap the runner accepts from any caller, in bytes (64 MiB). */
export const RUNNER_OUTPUT_CEILING_BYTES = 64 * 1024 * 1024

// --- Links (L3, L4) ----------------------------------------------------------

/** L3: the longest reference a link may hold, in UTF-16 code units. */
export const MAX_REFERENCE_LENGTH = 200

/** L4: the most vaults `SECRETS_LINK_VAULTS` may list. */
export const MAX_LINK_VAULTS = 16

// --- The local store (T4, T6) -------------------------------------------------

/** T4: how long a local entry lives when nothing is configured or chosen, in seconds (24 hours). */
export const LOCAL_TTL_DEFAULT_SECONDS = 86_400

/** T4: the shortest life of a local entry, in seconds. */
export const LOCAL_TTL_MIN_SECONDS = 60

/** T4: the longest life of a local entry, in seconds (7 days). */
export const LOCAL_TTL_MAX_SECONDS = 604_800

/** I11: the lifetimes the form offers (1 hour, 24 hours, 7 days), plus the configured default. */
export const LOCAL_TTL_PRESETS_SECONDS: ReadonlyArray<number> = [3600, 86_400, 604_800]

/** T6: the most entries the local store holds. */
export const LOCAL_MAX_ENTRIES = 256

/** T6: the largest local entry file, in bytes (1 MiB). */
export const LOCAL_MAX_ENTRY_BYTES = 1024 * 1024

/** T6: the largest header of a local entry file, in bytes (16 KiB). */
export const LOCAL_MAX_HEADER_BYTES = 16 * 1024

/** T4: how far a local entry's clock may disagree with ours before it counts as expired or unusable, in seconds (5 minutes). */
export const LOCAL_CLOCK_SKEW_SECONDS = 300

/** T4: how often expired local entries are swept, in seconds (10 minutes). */
export const LOCAL_SWEEP_INTERVAL_SECONDS = 600
