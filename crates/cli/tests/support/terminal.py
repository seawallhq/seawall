"""Runs a command under a pseudo-terminal for a test, and types at its prompts.

usage: terminal.py <spec>, a JSON object:

  command   the program and its arguments
  stdin     "terminal": the pseudo-terminal, which is the controlling terminal
            "pipe": a pipe that holds "input", with the pseudo-terminal as controlling terminal
            "foreign": the pseudo-terminal, which is not the controlling terminal
  input     the text of the pipe
  steps     pairs of a text to wait for on the terminal and the text to type then

It prints a JSON object: "code" (negative for a signal), "stdout", "stderr" and "terminal", what
the command wrote to the terminal. After LIMIT seconds, or when it fails itself, it kills the
process group of the command and exits with an error.
"""

import fcntl
import json
import os
import select
import signal
import subprocess
import sys
import termios
import time

LIMIT = 120


def main():
    spec = json.loads(sys.argv[1])
    master, slave = os.openpty()
    foreign = spec["stdin"] == "foreign"

    def take_terminal():
        # A shell that runs the tests in the background ignores this signal, and a child inherits it.
        signal.signal(signal.SIGINT, signal.SIG_DFL)
        # The child leads a new session here, so the ioctl makes the terminal its own.
        if not foreign:
            fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    child = subprocess.Popen(
        spec["command"],
        stdin=subprocess.PIPE if spec["stdin"] == "pipe" else slave,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        preexec_fn=take_terminal,
    )
    try:
        if child.stdin:
            try:
                child.stdin.write(spec["input"].encode())
                child.stdin.close()
            except BrokenPipeError:
                pass
        result = follow(child, master, spec["steps"])
    except BaseException:
        # The group holds the command and the programs that it started.
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()
        raise
    print(json.dumps(result))


def follow(child, master, steps):
    deadline = time.monotonic() + LIMIT
    names = {child.stdout.fileno(): "stdout", child.stderr.fileno(): "stderr", master: "terminal"}
    seen = {name: b"" for name in names.values()}
    open_fds = set(names)
    steps = list(steps)
    from_here = 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError(f"no end after {LIMIT} seconds: {seen}, still to type: {steps}")
        ready, _, _ = select.select(list(open_fds), [], [], 0.05)
        for fd in ready:
            data = os.read(fd, 65536)
            if not data:
                open_fds.discard(fd)
            seen[names[fd]] += data
        if steps:
            at = seen["terminal"].find(steps[0][0].encode(), from_here)
            if at >= 0:
                from_here = at + len(steps[0][0].encode())
                os.write(master, steps.pop(0)[1].encode())
        # This process keeps the terminal open, so only the two pipes come to their end.
        if not ready and open_fds <= {master} and child.poll() is not None:
            break
    if steps:
        raise RuntimeError(f"the command ended before these prompts: {steps}, {seen}")
    texts = {name: data.decode(errors="replace") for name, data in seen.items()}
    return {"code": child.returncode, **texts}


main()
