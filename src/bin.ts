#!/usr/bin/env bun
// startup.ts must run first: it hardens the process and reserves stdout for
// MCP before the CLI (or anything that might write to stdout) is loaded.
// oxlint-disable-next-line import/no-unassigned-import -- loaded for its side effects, first
import "./cli/startup.ts"
// oxlint-disable-next-line import/no-unassigned-import -- runs the CLI on import
import "./cli/main.ts"
