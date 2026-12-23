/**
 * Helpers for the MCP red-team suite. Everything goes through the real
 * `secrets mcp` (source or `SECRETS_BIN`) via the e2e harness, so the
 * harness's automatic canary scan runs after every test.
 *
 * The helpers themselves are shared with the e2e suites and live in
 * `test/support/e2e/` (run-helpers.ts, prompt.ts); this module re-exports
 * them so the red-team tests import from one place.
 */
export {
  APPROVE,
  DECLINE,
  elicitationIds,
  frames,
  js,
  NODE,
  ok,
  output,
  type RunOutput,
  ranCount,
  seedOf,
  sleep,
  settle,
  touch,
} from "../../support/e2e/run-helpers.ts"
export {
  LOCAL_STORE_NOTICE,
  PROMPT_ALPHABET,
  parsePrompt,
  promptKind,
  type ShownPrompt,
  shortParts,
  shownPrompt,
  unquote,
} from "../../support/e2e/prompt.ts"
