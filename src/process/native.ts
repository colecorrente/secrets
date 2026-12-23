/**
 * The few libc calls process hardening needs, through `bun:ffi`.
 *
 * Loaded lazily and only under Bun (the shipped runtime); under Node (tests)
 * `libc()` returns `undefined` and callers fall back or fail closed. Every
 * binding is declared with fixed arguments. On Linux (x86_64, aarch64) the
 * variadic `fcntl` and `prctl` take integer arguments in the same registers
 * as a fixed-argument call; on Apple arm64 variadic arguments go on the
 * stack, so on macOS a variadic function (`fcntl`, `ioctl`) is bound only
 * with its fixed arguments and called only for operations that take no
 * variadic argument.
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
    flock: { args: [T.i32, T.i32], returns: T.i32 },
    waitpid: { args: [T.i32, T.ptr, T.i32], returns: T.i32 },
    waitid: { args: [T.i32, T.u32, T.ptr, T.i32], returns: T.i32 },
    signal: { args: [T.i32, T.ptr], returns: T.ptr },
    getpwuid: { args: [T.u32], returns: T.ptr },
    tcgetattr: { args: [T.i32, T.ptr], returns: T.i32 },
    tcsetattr: { args: [T.i32, T.i32, T.ptr], returns: T.i32 },
    tcflush: { args: [T.i32, T.i32], returns: T.i32 },
    __errno_location: { args: [], returns: T.ptr },
  }) as const

const darwinSymbols = (T: Ffi["FFIType"]) =>
  ({
    ptrace: { args: [T.i32, T.i32, T.ptr, T.i32], returns: T.i32 },
    _NSGetEnviron: { args: [], returns: T.ptr },
    dup2: { args: [T.i32, T.i32], returns: T.i32 },
    flock: { args: [T.i32, T.i32], returns: T.i32 },
    waitpid: { args: [T.i32, T.ptr, T.i32], returns: T.i32 },
    getpwuid: { args: [T.u32], returns: T.ptr },
    tcgetattr: { args: [T.i32, T.ptr], returns: T.i32 },
    tcsetattr: { args: [T.i32, T.i32, T.ptr], returns: T.i32 },
    tcflush: { args: [T.i32, T.i32], returns: T.i32 },
    __error: { args: [], returns: T.ptr },
    // Variadic in C; bound only for calls that pass no variadic argument
    // (F_GETFD, FIOCLEX), which is correct on every ABI.
    fcntl: { args: [T.i32, T.i32], returns: T.i32 },
    ioctl: { args: [T.i32, T.u64], returns: T.i32 },
    // int sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen)
    sysctl: { args: [T.ptr, T.u32, T.ptr, T.ptr, T.ptr, T.u64], returns: T.i32 },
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
export const PR_SET_CHILD_SUBREAPER = 36
export const PR_GET_CHILD_SUBREAPER = 37
export const F_GETFD = 1
export const F_SETFD = 2
export const FD_CLOEXEC = 1
export const F_DUPFD_CLOEXEC = 1030
// Both platforms (sys/file.h, sys/wait.h).
export const LOCK_EX = 2
export const LOCK_NB = 4
export const LOCK_UN = 8
export const WNOHANG = 1
export const EINTR = 4
export const ECHILD = 10
// Linux, for waitid (include/uapi/linux/wait.h).
export const P_ALL = 0
export const WEXITED = 4
/** Leave the child as it is: its status can still be read. */
export const WNOWAIT = 0x01000000
/** Every child, whatever signal it sends when it exits. */
export const WALL = 0x40000000
/** Linux (17); macOS has another number. */
export const SIGCHLD = 17
/** EWOULDBLOCK/EAGAIN: 11 on Linux, 35 on macOS. */
export const EWOULDBLOCK = process.platform === "darwin" ? 35 : 11
// Terminals (termios.h): `TCSANOW`, `TCSAFLUSH` the same on both; `TCIFLUSH` and `ISIG` differ.
export const TCSANOW = 0
/** Apply after output drains, discarding unread input (2 on Linux and macOS). */
export const TCSAFLUSH = 2
export const TCIFLUSH = process.platform === "darwin" ? 1 : 0
export const ISIG = process.platform === "darwin" ? 0x80 : 0x1
/**
 * `c_lflag` in `struct termios`: the fourth `tcflag_t`, a 32-bit field at
 * offset 12 on Linux (glibc and musl), a 64-bit `unsigned long` at offset 24
 * on macOS. The whole struct is 60 bytes on Linux and 72 on macOS.
 */
export const TERMIOS_LFLAG_OFFSET = process.platform === "darwin" ? 24 : 12
export const TERMIOS_SIZE = 128
// macOS (sys/ptrace.h, sys/fcntl.h, sys/filio.h, sys/sysctl.h).
export const PT_DENY_ATTACH = 31
export const DARWIN_O_CLOEXEC = 0x1000000
/** _IO('f', 1) */
export const FIOCLEX = 0x20006601
export const CTL_KERN = 1
export const KERN_ARGMAX = 8
export const KERN_PROCARGS2 = 49

/** errno after the last failed libc call (read right after the call). */
export const errno = (n: Native): number => {
  try {
    const p = n.platform === "linux" ? n.libc.__errno_location() : n.libc.__error()
    return p === null ? 0 : n.ffi.read.i32(p, 0)
  } catch {
    return 0
  }
}

/**
 * Make `fd` close-on-exec and check that it is. Linux: `fcntl(F_SETFD)`;
 * macOS: `ioctl(FIOCLEX)` (no variadic argument), checked with `F_GETFD`.
 */
export const setCloexec = (n: Native, fd: number): boolean => {
  if (n.platform === "linux") {
    n.libc.fcntl(fd, F_SETFD, FD_CLOEXEC)
    const flags = n.libc.fcntl(fd, F_GETFD, 0)
    return flags >= 0 && (flags & FD_CLOEXEC) !== 0
  }
  n.libc.ioctl(fd, FIOCLEX)
  const flags = n.libc.fcntl(fd, F_GETFD)
  return flags >= 0 && (flags & FD_CLOEXEC) !== 0
}

/**
 * The home directory from the user database (`getpwuid(getuid())`), not
 * `$HOME`: every server of one user must agree on it whatever its
 * environment. `pw_dir` is at offset 32 in glibc/musl's `struct passwd`
 * (LP64) and at 48 on macOS (after `pw_change` and `pw_class`).
 */
export const passwdHome = (n: Native): string | undefined => {
  try {
    const uid = process.getuid?.()
    if (uid === undefined) return undefined
    const pw = n.libc.getpwuid(uid)
    if (pw === null) return undefined
    const dir = n.ffi.read.ptr(pw, n.platform === "linux" ? 32 : 48)
    if (dir === 0) return undefined
    const text = new n.ffi.CString(dir as never).toString()
    return text.startsWith("/") ? text : undefined
  } catch {
    return undefined
  }
}
