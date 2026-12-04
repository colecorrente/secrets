/**
 * The few libc calls process hardening needs, through `bun:ffi`.
 *
 * Loaded lazily and only under Bun (the shipped runtime); under Node (tests)
 * `libc()` returns `undefined` and callers fall back or fail closed. Every
 * binding is declared with fixed arguments. On Linux (x86_64, aarch64) the
 * variadic `fcntl` and `prctl` take integer arguments in the same registers
 * as a fixed-argument call; on Apple arm64 variadic arguments go on the
 * stack, so no variadic function is bound on macOS.
 */
import type { Library } from "bun:ffi"

type Ffi = typeof import("bun:ffi")

const loadFfi = (): Ffi | undefined => {
  if (typeof Bun === "undefined") return undefined
  // A static import would make this module unloadable under Node.
  return require("bun:ffi") as Ffi
}

const linuxSymbols = (T: Ffi["FFIType"]) =>
  ({
    prctl: { args: [T.i32, T.u64, T.u64, T.u64, T.u64], returns: T.i32 },
    fcntl: { args: [T.i32, T.i32, T.i32], returns: T.i32 },
    dup2: { args: [T.i32, T.i32], returns: T.i32 },
  }) as const

const darwinSymbols = (T: Ffi["FFIType"]) =>
  ({
    ptrace: { args: [T.i32, T.i32, T.ptr, T.i32], returns: T.i32 },
    _NSGetEnviron: { args: [], returns: T.ptr },
    dup2: { args: [T.i32, T.i32], returns: T.i32 },
  }) as const

export type LinuxLibc = Library<ReturnType<typeof linuxSymbols>>["symbols"]
export type DarwinLibc = Library<ReturnType<typeof darwinSymbols>>["symbols"]

export type Native =
  | { readonly platform: "linux"; readonly ffi: Ffi; readonly libc: LinuxLibc }
  | { readonly platform: "darwin"; readonly ffi: Ffi; readonly libc: DarwinLibc }

const LINUX_LIBC = [
  "libc.so.6",
  "libc.musl-x86_64.so.1",
  "libc.musl-aarch64.so.1",
  "libc.so",
] as const

let cached: Native | undefined | null = null

/**
 * libc for this platform, or `undefined` when not running under Bun on Linux
 * or macOS, or when libc cannot be loaded.
 */
export const native = (): Native | undefined => {
  if (cached !== null) return cached
  cached = undefined
  const ffi = loadFfi()
  if (ffi === undefined) return cached
  if (process.platform === "linux") {
    for (const name of LINUX_LIBC) {
      try {
        cached = {
          platform: "linux",
          ffi,
          libc: ffi.dlopen(name, linuxSymbols(ffi.FFIType)).symbols,
        }
        break
      } catch {
        // try the next name
      }
    }
  } else if (process.platform === "darwin") {
    try {
      cached = {
        platform: "darwin",
        ffi,
        libc: ffi.dlopen("/usr/lib/libSystem.B.dylib", darwinSymbols(ffi.FFIType)).symbols,
      }
    } catch {
      // stays undefined
    }
  }
  return cached
}

// Linux constants (include/uapi/linux/prctl.h, fcntl.h).
export const PR_GET_DUMPABLE = 3
export const PR_SET_DUMPABLE = 4
export const F_GETFD = 1
export const FD_CLOEXEC = 1
export const F_DUPFD_CLOEXEC = 1030
// macOS (sys/ptrace.h, sys/fcntl.h).
export const PT_DENY_ATTACH = 31
export const DARWIN_O_CLOEXEC = 0x1000000
