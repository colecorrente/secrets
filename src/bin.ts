#!/usr/bin/env bun
// startup.ts must run first: it hardens the process and reserves stdout for
// MCP before the CLI (or anything that might write to stdout) is loaded.
import "./cli/startup.ts"
import "./cli/main.ts"
