"""Runs one part of reload.py for a unit test, with no command, process or file of the machine.

python3 -c <this file> <text of reload.py> <part>

It takes the place of the commands, the processes and the files that the script uses, and of what each
failure case does. It prints the lines of the result file with `said ` before each. What it saw itself comes
with `saw `: for each phase the commands, the processes beside them and the address of the connections, and the
name of each failure case. So the test finds a script that reports something else than it does.
"""

import subprocess
import sys
import time
import types

text, part = sys.argv[1:]
script = types.ModuleType("reload")
script.__file__ = "reload.py"
exec(compile(text, "reload.py", "exec"), script.__dict__)

CPUS = 2
files = {path: "text" for path in (script.RULESET_DROP_IN, script.LOAD_DROP_IN, script.CONFIG)}
source = []
beside = []
commands = []
saw = []


def run(*command):
    if command[:4] == ("ip", "-n", script.SPACE, "addr"):
        address = command[5].split("/")[0]
        if command[4] == "add":
            source.append(address)
        else:
            source.remove(address)
    if command in ((script.HELPER, "load-tables"), ("systemctl", command[1], script.SERVICE)):
        if command[1] != "reset-failed":
            commands.append(command[1])
    return subprocess.CompletedProcess(command, 0, "")


class Process:
    """A process beside a phase. It runs until the file `stop` is there, and then leaves its result."""

    returncode = 0

    def __init__(self, command):
        if not beside:
            commands.clear()
        at = command.index("--beside")
        self.kind, self.stop, self.result, _ = command[at + 1 :]
        beside.append(self)

    def poll(self):
        return 0 if self.stop in files else None

    def wait(self, timeout=None):
        return 0


def phase_ended():
    kinds = [process.kind for process in beside]
    burns = kinds.count("burn")
    burning = "yes" if burns > CPUS else burns or "no"
    verbs = "+".join(sorted(set(commands)))
    saw.append(
        f"rounds={len(commands)} verb={verbs} connecting={kinds.count('connect')} "
        f"readers={kinds.count('listen')} burning={burning} from={','.join(source)}"
    )
    # A connection gets through only without the drop-in of the ruleset.
    through = 0 if script.RULESET_DROP_IN in files else 3
    for process in beside:
        if process.kind == "connect":
            files[process.result] = f"9000 {through} {','.join(source)}"
        elif process.kind == "listen":
            files[process.result] = "9000 0 0 0"
    beside.clear()


def write(path, content, mode=0o644):
    files[path] = content
    if path == f"{script.WORK}/stop":
        phase_ended()


script.run = run
script.write = write
script.read = files.__getitem__
script.subprocess = types.SimpleNamespace(Popen=Process)
script.time = types.SimpleNamespace(sleep=lambda _: None, monotonic=time.monotonic)
script.os = types.SimpleNamespace(
    path=types.SimpleNamespace(lexists=files.__contains__, abspath=lambda path: path),
    remove=files.pop,
    replace=lambda old, new: files.__setitem__(new, files.pop(old)),
    sched_getaffinity=lambda _: set(range(CPUS)),
)
for fault in script.FAULTS:
    name = fault.replace("_", " ")
    setattr(script.Case, fault, lambda self, name=name: saw.append(f"{name} ok"))
for check in ("both", "unit_is"):
    setattr(script.Case, check, lambda self, *_: None)

case = script.Case(part, "seawall-reload", "result")
case.all()
print("\n".join([f"said {line}" for line in case.lines] + [f"saw {line}" for line in saw]))
