#!/usr/bin/env python3
"""
Drive a command on a pseudo-terminal, as a user at a terminal would (T9).

Usage: python3 -I pty-driver.py '<json spec>'. The spec:

  argv      the command
  env       its whole environment
  cwd       its working directory
  stdin     "pty" (default) or "pipe" (then `input` is written to it and closed)
  stdout    "pty" (default) or "pipe"
  input     text for a piped stdin
  steps     in order, each one of:
              {"expect": "<regex>", "timeout": s}  wait until the terminal output
                                                   after the previous match matches
                                                   (with "stream": "stderr", stderr
                                                   after its previous match)
              {"send": "<text>"}                   type it (UTF-8)
              {"signal": "SIGTERM"}                signal the command
              {"probe": true}                      record the terminal's ECHO/ICANON now
              {"untilNoEcho": s}                   wait (polling every 2 ms) until the
                                                   command has turned the terminal's
                                                   echo off
              {"sleep": s}
              {"touch": "<path>"}                  create that file (a signal to
                                                   another process of the test)
  timeout   seconds for the whole run (default 30); then the command is killed
  pending   seconds: after the command exits, wait this long, then read the
            input still queued on the terminal, unread by the command: what
            the user's shell would read next (reported as `pending`)

stderr is always a pipe, recorded on its own. The command runs in its own
session with the pseudo-terminal as its controlling terminal. The driver
keeps the terminal's other end open, so after the command exits it can read
the terminal's final mode: whether echo and canonical input were restored.

Prints one JSON object: `output` (everything written to the terminal, or to
the stdout pipe, base64), `stderr` (base64), `status` (exit code, or null),
`signal` (or null), `failed_step` (index of a step that timed out, or null),
`echo` and `icanon` after exit, `probes` (one {echo, icanon} per probe step),
`pending` (base64, with the `pending` option; otherwise empty).
"""

import base64
import fcntl
import json
import os
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time


def mode(fd):
    lflag = termios.tcgetattr(fd)[3]
    return {"echo": bool(lflag & termios.ECHO), "icanon": bool(lflag & termios.ICANON)}


def main():
    spec = json.loads(sys.argv[1])
    master, slave = os.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 120, 0, 0))
    use_pty_in = spec.get("stdin", "pty") == "pty"
    use_pty_out = spec.get("stdout", "pty") == "pty"
    ctty = 0 if use_pty_in else (1 if use_pty_out else None)

    def preexec():
        if ctty is not None:
            fcntl.ioctl(ctty, termios.TIOCSCTTY, 0)

    proc = subprocess.Popen(
        spec["argv"],
        stdin=slave if use_pty_in else subprocess.PIPE,
        stdout=slave if use_pty_out else subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=spec["env"],
        cwd=spec.get("cwd"),
        start_new_session=True,
        preexec_fn=preexec,
    )
    if not use_pty_in:
        proc.stdin.write(spec.get("input", "").encode())
        proc.stdin.close()

    out_fd = master if use_pty_out else proc.stdout.fileno()
    err_fd = proc.stderr.fileno()
    output, errout = bytearray(), bytearray()
    open_fds = {out_fd, err_fd}

    def pump(wait):
        ready, _, _ = select.select(list(open_fds), [], [], wait)
        for fd in ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError:
                chunk = b""
            if not chunk:
                open_fds.discard(fd)
            elif fd == err_fd:
                errout.extend(chunk)
            else:
                output.extend(chunk)

    deadline = time.monotonic() + spec.get("timeout", 30)
    failed_step, cursors, probes = None, {"output": 0, "stderr": 0}, []
    for index, step in enumerate(spec.get("steps", [])):
        if "expect" in step:
            pattern = re.compile(step["expect"].encode())
            until = min(deadline, time.monotonic() + step.get("timeout", 15))
            stream = "stderr" if step.get("stream") == "stderr" else "output"
            buffer, fd = (errout, err_fd) if stream == "stderr" else (output, out_fd)
            while True:
                match = pattern.search(bytes(buffer), cursors[stream])
                if match:
                    cursors[stream] = match.end()
                    break
                if time.monotonic() > until or (proc.poll() is not None and fd not in open_fds):
                    failed_step = index
                    break
                pump(0.05)
            if failed_step is not None:
                break
        elif "send" in step:
            os.write(master, step["send"].encode())
        elif "signal" in step:
            proc.send_signal(getattr(signal, step["signal"]))
        elif "probe" in step:
            probes.append(mode(slave))
        elif "untilNoEcho" in step:
            until = min(deadline, time.monotonic() + step["untilNoEcho"])
            while mode(slave)["echo"]:
                if time.monotonic() > until or proc.poll() is not None:
                    failed_step = index
                    break
                pump(0.002)
            if failed_step is not None:
                break
        elif "touch" in step:
            with open(step["touch"], "w"):
                pass
        elif "sleep" in step:
            until = time.monotonic() + step["sleep"]
            while time.monotonic() < until:
                pump(0.05)

    while proc.poll() is None and time.monotonic() < deadline:
        pump(0.05)
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    # Drain what is left (the terminal never reports EOF: this end keeps it open).
    end = time.monotonic() + 0.5
    while open_fds and time.monotonic() < end:
        pump(0.05)

    code = proc.returncode
    after = mode(slave)
    pending = bytearray()
    if "pending" in spec:
        time.sleep(spec["pending"])
        # Non-canonical, non-blocking: every queued byte is readable, not only whole lines.
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~termios.ICANON
        attrs[6][termios.VMIN], attrs[6][termios.VTIME] = 0, 0
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        while True:
            ready, _, _ = select.select([slave], [], [], 0)
            if not ready:
                break
            chunk = os.read(slave, 65536)
            if not chunk:
                break
            pending.extend(chunk)
    print(
        json.dumps(
            {
                "output": base64.b64encode(bytes(output)).decode(),
                "stderr": base64.b64encode(bytes(errout)).decode(),
                "status": code if code is not None and code >= 0 else None,
                "signal": -code if code is not None and code < 0 else None,
                "failed_step": failed_step,
                "echo": after["echo"],
                "icanon": after["icanon"],
                "probes": probes,
                "pending": base64.b64encode(bytes(pending)).decode(),
            }
        )
    )


main()
