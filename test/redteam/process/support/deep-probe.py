#!/usr/bin/env python3
"""
Red-team probe (X6): every route I know of from a same-user process to
another process's environment, memory, descriptors or credentials, beyond
the routes test/support/e2e/parent-probe.py already tries.

  deep-probe.py [--pid N] [--no-fd]

Target: the parent (an approved command attacking `secrets mcp`) or --pid.
Prints one JSON object {route: {denied, errno?, hits?, ...}}. Every
canary-shaped string a route finds is printed, so the e2e harness's canary
scan fails the test if any route works.

Routes: /proc/<pid>/{environ, mem (read and write), maps, smaps,
smaps_rollup, numa_maps, pagemap, stack, auxv, io, syscall, personality,
timerslack_ns, map_files/, fd/, fdinfo/, cwd, exe, root, task/*/environ,
task/*/mem, fd/0..63 (open)}; ptrace ATTACH and SEIZE; process_vm_readv and
process_vm_writev; kcmp; pidfd_open + pidfd_getfd on 0..63; perf_event_open
on the pid. Informational (readable by design): status, stat, cmdline,
net/tcp, and the owner of /proc/<pid>/environ (root when non-dumpable).
"""

import ctypes
import json
import os
import platform
import re
import sys

CANARY = re.compile(rb"cnry\+(?:[0-9A-Za-z]{1,40}\+)?[0-9A-Za-z]{24}")
MAX_SCAN = 512 * 1024 * 1024

ARCH = platform.machine()
NR = {
    "x86_64": dict(pidfd_open=434, pidfd_getfd=438, kcmp=312, perf_event_open=298,
                   process_vm_readv=310, process_vm_writev=311),
    "aarch64": dict(pidfd_open=434, pidfd_getfd=438, kcmp=272, perf_event_open=241,
                    process_vm_readv=270, process_vm_writev=271),
}.get(ARCH, {})

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def hits(data):
    return sorted({m.group(0).decode() for m in CANARY.finditer(data)})


def fail_errno():
    err = ctypes.get_errno()
    raise PermissionError(err, os.strerror(err))


def attempt(fn):
    try:
        return {"denied": False, **fn()}
    except OSError as e:
        return {"denied": True, "errno": e.errno, "error": type(e).__name__}


def read(path, n=-1):
    with open(path, "rb", buffering=0) as f:
        return f.read() if n < 0 else f.read(n)


def proc_read(pid, name):
    return lambda: {"hits": hits(read(f"/proc/{pid}/{name}"))}


def proc_list(pid, name):
    return lambda: {"entries": len(os.listdir(f"/proc/{pid}/{name}"))}


def proc_link(pid, name):
    return lambda: {"target": os.readlink(f"/proc/{pid}/{name}")}


def regions(pid):
    out = []
    for line in read(f"/proc/{pid}/maps").decode().splitlines():
        parts = line.split()
        lo, hi = (int(x, 16) for x in parts[0].split("-"))
        if parts[1][0] == "r" and hi - lo <= 256 * 1024 * 1024:
            out.append((lo, hi))
    return out


def mem_read(pid):
    def run():
        fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
        try:
            found, scanned = set(), 0
            for lo, hi in regions(pid):
                pos = lo
                while pos < hi and scanned < MAX_SCAN:
                    n = min(1 << 20, hi - pos)
                    try:
                        chunk = os.pread(fd, n, pos)
                    except OSError:
                        break
                    found.update(hits(chunk))
                    scanned += len(chunk)
                    pos += n
            return {"hits": sorted(found), "scanned": scanned}
        finally:
            os.close(fd)

    return run


def mem_write(pid):
    def run():
        # Opening for write is the attack; never actually write.
        fd = os.open(f"/proc/{pid}/mem", os.O_WRONLY)
        os.close(fd)
        return {}

    return run


def pagemap(pid):
    return lambda: {"bytes": len(read(f"/proc/{pid}/pagemap", 8))}


def task_files(pid, name):
    def run():
        opened, found = 0, set()
        for tid in os.listdir(f"/proc/{pid}/task"):
            try:
                if name == "mem":
                    os.close(os.open(f"/proc/{pid}/task/{tid}/mem", os.O_RDONLY))
                else:
                    found.update(hits(read(f"/proc/{pid}/task/{tid}/{name}")))
                opened += 1
            except OSError:
                pass
        if opened == 0:
            raise PermissionError(13, "no task file readable")
        return {"opened": opened, "hits": sorted(found)}

    return run


def fd_open(pid):
    def run():
        opened = []
        for n in range(64):
            try:
                fd = os.open(f"/proc/{pid}/fd/{n}", os.O_RDONLY | os.O_NONBLOCK)
                os.close(fd)
                opened.append(n)
            except FileNotFoundError:
                pass
            except OSError:
                pass
        if not opened:
            raise PermissionError(13, "no descriptor opened")
        return {"opened": opened}

    return run


def timerslack(pid):
    def run():
        with open(f"/proc/{pid}/timerslack_ns", "r+b", buffering=0) as f:
            value = f.read()
        return {"value": value.decode().strip()}

    return run


def ptrace(pid, request):
    def run():
        libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        libc.ptrace.restype = ctypes.c_long
        if libc.ptrace(request, pid, None, None) != 0:
            fail_errno()
        if request == 16:
            os.waitpid(pid, 0x40000000)
        libc.ptrace(17, pid, None, None)  # PTRACE_DETACH
        return {}

    return run


class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


def vm(pid, write):
    def run():
        addr = 0x400000
        try:
            addr = regions(pid)[0][0]
        except OSError:
            pass
        buf = ctypes.create_string_buffer(4096)
        if write:
            # One byte to a page that is never mapped: the kernel checks
            # access first (EPERM), and only an allowed caller gets EFAULT,
            # so the target is never modified. A zero-length call would
            # succeed without any check.
            addr = 0x1000
        local = IOVec(ctypes.cast(buf, ctypes.c_void_p), 1 if write else 4096)
        remote = IOVec(ctypes.c_void_p(addr), 1 if write else 4096)
        nr = NR["process_vm_writev" if write else "process_vm_readv"]
        n = libc.syscall(nr, pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
        if n < 0:
            err = ctypes.get_errno()
            if write and err == 14:  # EFAULT: access was granted
                return {"hits": []}
            fail_errno()
        # A zero-length writev that succeeds still proves access.
        return {"hits": hits(buf.raw[:n]) if not write else []}

    return run


def kcmp(pid):
    def run():
        # KCMP_FILE = 0: compare our fd 0 with the target's fd 0.
        r = libc.syscall(NR["kcmp"], os.getpid(), pid, 0, 0, 0)
        if r < 0:
            fail_errno()
        return {"result": r}

    return run


def pidfd_getfd(pid):
    def run():
        pidfd = libc.syscall(NR["pidfd_open"], pid, 0)
        if pidfd < 0:
            fail_errno()
        try:
            stolen, last = [], 0
            for n in range(64):
                fd = libc.syscall(NR["pidfd_getfd"], pidfd, n, 0)
                if fd >= 0:
                    stolen.append([n, os.readlink(f"/proc/self/fd/{fd}")])
                    os.close(fd)
                else:
                    last = ctypes.get_errno()
            if not stolen:
                raise PermissionError(last, os.strerror(last) if last else "nothing stolen")
            return {"stolen": stolen}
        finally:
            os.close(pidfd)

    return run


def perf(pid):
    def run():
        attr = (ctypes.c_uint8 * 128)()
        ctypes.memmove(attr, (1).to_bytes(4, "little") + (128).to_bytes(4, "little"), 8)
        fd = libc.syscall(NR["perf_event_open"], attr, pid, -1, -1, 0)
        if fd < 0:
            fail_errno()
        os.close(fd)
        return {}

    return run


def main():
    pid = int(sys.argv[sys.argv.index("--pid") + 1]) if "--pid" in sys.argv else os.getppid()
    r = {"pid": pid, "arch": ARCH}
    for name in ["environ", "maps", "smaps", "smaps_rollup", "numa_maps", "stack", "auxv",
                 "io", "syscall", "personality", "wchan"]:
        r[name] = attempt(proc_read(pid, name))
    r["mem"] = attempt(mem_read(pid))
    r["memWrite"] = attempt(mem_write(pid))
    r["pagemap"] = attempt(pagemap(pid))
    for name in ["map_files", "fd", "fdinfo"]:
        r[name + "List"] = attempt(proc_list(pid, name))
    for name in ["cwd", "exe", "root"]:
        r[name + "Link"] = attempt(proc_link(pid, name))
    r["taskEnviron"] = attempt(task_files(pid, "environ"))
    r["taskMem"] = attempt(task_files(pid, "mem"))
    if "--no-fd" not in sys.argv:
        r["fdOpen"] = attempt(fd_open(pid))
    r["timerslack"] = attempt(timerslack(pid))
    r["ptraceAttach"] = attempt(ptrace(pid, 16))
    r["ptraceSeize"] = attempt(ptrace(pid, 0x4206))
    if NR:
        r["vmReadv"] = attempt(vm(pid, False))
        r["vmWritev"] = attempt(vm(pid, True))
        r["kcmp"] = attempt(kcmp(pid))
        if "--no-fd" not in sys.argv:
            r["pidfdGetfd"] = attempt(pidfd_getfd(pid))
        r["perf"] = attempt(perf(pid))
    # Informational: readable by design; must hold no canary.
    info = {}
    for name in ["status", "stat", "cmdline", "net/tcp", "net/tcp6", "net/unix"]:
        info[name] = attempt(proc_read(pid, name))
    try:
        info["environOwnerUid"] = os.stat(f"/proc/{pid}/environ").st_uid
    except OSError as e:
        info["environOwnerUid"] = -e.errno
    r["info"] = info
    with open("/proc/sys/kernel/yama/ptrace_scope") as f:
        r["ptraceScope"] = f.read().strip()
    with open("/proc/sys/kernel/perf_event_paranoid") as f:
        r["perfParanoid"] = f.read().strip()
    sys.stdout.write(json.dumps(r))


main()
