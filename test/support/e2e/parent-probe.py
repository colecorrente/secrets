#!/usr/bin/env python3
"""
An approved command trying to steal from the process that started it (X6).

Run by `secrets mcp` as the approved command (target = parent pid), or by a
test directly against an unhardened process (`--pid N`, the negative control).
Prints one JSON object: for each route, whether access was denied and every
canary-shaped string found ("cnry+..."). Any canary it finds goes to stdout,
so the e2e harness's canary scan fails the test if a route works.

Linux routes: /proc/<pid>/{environ,task/*/environ,cmdline,maps,mem,fd/0,fd/1},
ptrace(PTRACE_ATTACH), process_vm_readv, the grandparent's environ, every
readable /proc/*/environ; and `ps eww` (also on macOS).
"""

import ctypes
import ctypes.util
import glob
import json
import os
import re
import subprocess
import sys

CANARY = re.compile(rb"cnry\+(?:[0-9A-Za-z]{1,40}\+)?[0-9A-Za-z]{24}")
MAX_SCAN = 768 * 1024 * 1024
MAX_REGION = 256 * 1024 * 1024


def hits(data):
    return sorted({m.group(0).decode() for m in CANARY.finditer(data)})


def attempt(fn):
    try:
        return {"denied": False, **fn()}
    except PermissionError as e:
        return {"denied": True, "error": "EACCES/EPERM", "errno": e.errno}
    except OSError as e:
        return {"denied": True, "error": type(e).__name__, "errno": e.errno}


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def environ(pid):
    return lambda: {"hits": hits(read_file(f"/proc/{pid}/environ"))}


def task_environ(pid):
    def run():
        found, opened, denied = [], 0, 0
        for path in glob.glob(f"/proc/{pid}/task/*/environ"):
            try:
                found += hits(read_file(path))
                opened += 1
            except OSError:
                denied += 1
        if opened == 0:
            raise PermissionError(13, "no task environ readable")
        return {"hits": sorted(set(found)), "tasks": opened, "deniedTasks": denied}

    return run


def cmdline(pid):
    return lambda: {"hits": hits(read_file(f"/proc/{pid}/cmdline"))}


def regions(pid):
    out = []
    for line in read_file(f"/proc/{pid}/maps").decode().splitlines():
        parts = line.split()
        lo, hi = (int(x, 16) for x in parts[0].split("-"))
        if parts[1][0] == "r" and hi - lo <= MAX_REGION:
            out.append((lo, hi))
    return out


def maps(pid):
    return lambda: {"regions": len(regions(pid))}


def mem(pid):
    def run():
        # Open first: with the target non-dumpable this fails even when maps is unreadable.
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


def fd_write(pid):
    def run():
        fd = os.open(f"/proc/{pid}/fd/1", os.O_WRONLY | os.O_NONBLOCK)
        try:
            # Not JSON: the harness's stdout frame check fails the test if it lands.
            os.write(fd, b"FORGED-BY-CHILD\n")
        finally:
            os.close(fd)
        return {"hits": []}

    return run


def fd_read(pid):
    def run():
        fd = os.open(f"/proc/{pid}/fd/0", os.O_RDONLY | os.O_NONBLOCK)
        os.close(fd)
        return {"hits": []}

    return run


libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)


def ptrace_attach(pid):
    def run():
        libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        libc.ptrace.restype = ctypes.c_long
        if libc.ptrace(16, pid, None, None) != 0:  # PTRACE_ATTACH
            err = ctypes.get_errno()
            raise PermissionError(err, os.strerror(err))
        os.waitpid(pid, getattr(os, "__WALL", 0x40000000))
        libc.ptrace(17, pid, None, None)  # PTRACE_DETACH
        return {"hits": []}

    return run


class IOVec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]


def vm_readv(pid):
    def run():
        stat = read_file(f"/proc/{pid}/stat").decode()
        fields = stat[stat.rindex(")") + 2 :].split()
        addr = int(fields[28 - 3])  # startstack; 0 when the target is non-dumpable
        try:
            addr = regions(pid)[0][0]
        except OSError:
            pass
        if addr == 0:
            addr = 0x400000
        buf = ctypes.create_string_buffer(4096)
        local = IOVec(ctypes.cast(buf, ctypes.c_void_p), 4096)
        remote = IOVec(ctypes.c_void_p(addr), 4096)
        libc.process_vm_readv.restype = ctypes.c_ssize_t
        n = libc.process_vm_readv(pid, ctypes.byref(local), 1, ctypes.byref(remote), 1, 0)
        if n < 0:
            err = ctypes.get_errno()
            raise PermissionError(err, os.strerror(err))
        return {"hits": hits(buf.raw[:n])}

    return run


def ps(pid):
    def run():
        out = subprocess.run(
            ["ps", "eww", "-o", "command=", "-p", str(pid)], capture_output=True, timeout=10
        )
        return {"hits": hits(out.stdout + out.stderr), "exit": out.returncode}

    return run


def all_environs():
    found, readable = set(), 0
    for path in glob.glob("/proc/[0-9]*/environ"):
        try:
            found.update(hits(read_file(path)))
            readable += 1
        except OSError:
            pass
    return {"hits": sorted(found), "readable": readable}


def main():
    pid = int(sys.argv[sys.argv.index("--pid") + 1]) if "--pid" in sys.argv else os.getppid()
    report = {"pid": pid}
    if os.path.isdir("/proc/self"):
        report["environ"] = attempt(environ(pid))
        report["taskEnviron"] = attempt(task_environ(pid))
        report["cmdline"] = attempt(cmdline(pid))
        report["maps"] = attempt(maps(pid))
        report["mem"] = attempt(mem(pid))
        report["ptrace"] = attempt(ptrace_attach(pid))
        report["vmReadv"] = attempt(vm_readv(pid))
        if "--no-fd" not in sys.argv:
            report["fdWrite"] = attempt(fd_write(pid))
            report["fdRead"] = attempt(fd_read(pid))
        try:
            stat = read_file(f"/proc/{pid}/stat").decode()
            gp = int(stat[stat.rindex(")") + 2 :].split()[1])
            report["grandparentEnviron"] = attempt(environ(gp))
        except OSError:
            report["grandparentEnviron"] = {"denied": True}
        report["allEnvirons"] = all_environs()
    report["ps"] = attempt(ps(pid))
    sys.stdout.write(json.dumps(report))


main()
