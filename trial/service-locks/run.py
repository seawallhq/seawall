"""The trial of the service locks on the range machines of one release.

Usage: run.py <debian-13|ubuntu-24.04|debian-12|ubuntu-22.04>

It runs on GitHub's machine only, after range/up.sh, with SEAWALL_RANGE_DIR in the environment. It starts the steps of
machine.sh on the clean and the planted machine through the guest agent, and prints their lines. The reboots and the
power cuts are on the clean machine only. The full output of a step stays on the machine of the range.

Exit 0: every step gave its answer, whatever the answer is. Exit 1: a step gave none, so the measurement has a gap.
"""

import base64
import json
import os
import pathlib
import re
import secrets
import socket
import sys
import threading
import time

MACHINES = {
    "debian-13": ("debian-clean", "debian-planted"),
    "ubuntu-24.04": ("ubuntu-clean", "ubuntu-planted"),
    "debian-12": ("debian12-clean", "debian12-planted"),
    "ubuntu-22.04": ("ubuntu2204-clean", "ubuntu2204-planted"),
}
PHP = {"debian-13": "8.4", "ubuntu-24.04": "8.3", "debian-12": "8.2", "ubuntu-22.04": "8.1"}
POSTGRESQL = {"debian-13": "17", "ubuntu-24.04": "16", "debian-12": "15", "ubuntu-22.04": "14"}
HERE = pathlib.Path(__file__).resolve().parent
FILES = ["machine.sh", "inventory.py", "expand-calls.py", "open-terminal.py", "allowed.json"]
FOLDER = "/root/seawall-trial"
# How long a restarted machine may take until systemd has ended its start.
BOOT = 300

UPLOAD = 'umask 077; mkdir -p "$(dirname "$1")"; base64 -d >"$1"'
# The step runs as a unit of its own, so that it is no child of the guest agent and systemd ends it at its limit.
START = """folder=$1; limit=$2; shift 2
cd "$folder"
rm -f out log code
systemd-run --quiet --collect --unit="seawall-trial-step-$(date +%s%N)" -p RuntimeMaxSec="$limit" \\
  /bin/bash "$folder/machine.sh" run "$@"
"""
READ = 'cd "$1"; cat code 2>/dev/null || echo running'
OUTPUT = 'cd "$1"; cat out'
ERRORS = 'cd "$1"; grep -E "^(E:|W:|dpkg:|Traceback|[A-Za-z]*Error|.*machine.sh: line)" log | tail -n 6'
BOOT_ID = "cat /proc/sys/kernel/random/boot_id; systemctl show -p UserspaceTimestamp --value"
STATE = "systemctl is-system-running || true"
REBOOT = "systemctl --no-block reboot"

printing = threading.Lock()


class Failed(Exception):
    """A step gave no answer. The text is a fixed word."""


def clean(line):
    """The line for the public log: printable, short, with no address, long number or random text."""
    line = "".join(c if " " <= c <= "~" else " " for c in line)
    line = re.sub(r"\b(?!127\.)(\d{1,3}\.){3}\d{1,3}\b", "ADDRESS", line)
    line = re.sub(r"\b([0-9a-fA-F]{1,4}:){3,}[0-9a-fA-F:]*", "ADDRESS", line)
    line = re.sub(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{20,}|\b[0-9a-f]{12,}\b", "ID", line)
    return line[:220]


def say(machine, line):
    with printing:
        print(f"trial: {machine} {clean(line)}", flush=True)


class Lines:
    """A connection to a Unix socket on which each message is one line of JSON."""

    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(15)
        try:
            self.socket.connect(path)
        except OSError:
            self.socket.close()
            raise
        self.lines = self.socket.makefile("rb")

    def send(self, command, arguments=None):
        message = {"execute": command}
        if arguments is not None:
            message["arguments"] = arguments
        self.socket.sendall(json.dumps(message).encode() + b"\n")

    def read(self):
        line = self.lines.readline()
        if not line:
            raise Failed("connection-closed")
        try:
            return json.loads(line)
        except ValueError:
            return {}

    def call(self, command, arguments=None):
        self.send(command, arguments)
        while True:
            answer = self.read()
            if "return" in answer:
                return answer["return"]
            if "error" in answer:
                raise Failed("refused-" + command)

    def close(self):
        self.lines.close()
        self.socket.close()


class Machine:
    def __init__(self, name, folder):
        self.name = name
        self.path = str(folder / "run" / name)
        self.gaps = []
        self.results = {}

    def root(self, script, *arguments, stdin=b""):
        """Runs one short script as root on the machine, through the guest agent, and returns its output."""
        agent = None
        try:
            agent = Lines(self.path + ".qga")
            number = secrets.randbits(32)
            agent.send("guest-sync", {"id": number})
            while agent.read().get("return") != number:
                pass
            options = {
                "path": "/bin/sh",
                "arg": ["-c", script, "sh", *arguments],
                "env": ["PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8"],
                "capture-output": True,
            }
            if stdin:
                options["input-data"] = base64.b64encode(stdin).decode()
            pid = agent.call("guest-exec", options)["pid"]
            end = time.monotonic() + 50
            while time.monotonic() < end:
                status = agent.call("guest-exec-status", {"pid": pid})
                if status["exited"]:
                    if status.get("exitcode") != 0:
                        raise Failed("script-failed")
                    return base64.b64decode(status.get("out-data", "")).decode(errors="replace")
                time.sleep(0.1)
            raise Failed("script-timeout")
        except OSError:
            raise Failed("no-agent") from None
        finally:
            if agent:
                agent.close()

    def upload(self):
        files = [HERE / name for name in FILES] + sorted((HERE / "locks").glob("*.conf"))
        for path in files:
            # base64 a second time, because the script reads text.
            data = base64.encodebytes(path.read_bytes())
            self.root(UPLOAD, f"{FOLDER}/{path.relative_to(HERE)}", stdin=data)

    def step(self, name, *arguments, limit=300):
        """Runs one step of machine.sh and prints its lines. A step without an answer is a gap."""
        title = "-".join([name, *arguments])
        begin = time.monotonic()
        try:
            self.root(START, FOLDER, str(limit), name, *arguments)
            while True:
                time.sleep(1)
                code = self.root(READ, FOLDER).strip()
                if code != "running":
                    break
                if time.monotonic() > begin + limit + 20:
                    raise Failed("step-timeout")
        except Failed as error:
            code = str(error)
        try:
            lines = self.root(OUTPUT, FOLDER).splitlines()
        except Failed:
            lines = []
        for line in lines:
            say(self.name, line)
            self.keep(line)
        if code != "0":
            self.gaps.append(title)
            say(self.name, f"step {title} gave no full answer: {code}")
            try:
                for line in self.root(ERRORS, FOLDER).splitlines():
                    say(self.name, "  " + line)
            except Failed:
                pass
        say(self.name, f"time {title} seconds={time.monotonic() - begin:.1f}")
        return code == "0"

    def keep(self, line):
        """Keeps the lines of the table at the end."""
        found = re.match(r"life ([^ :]+) (free|locked): (.*)", line)
        if found:
            self.results.setdefault(found[1], {})["life-" + found[2]] = found[3]
        found = re.match(r"inventory ([^ ]+) (all|after-stop): (.*?) seconds", line)
        if found:
            self.results.setdefault(found[1], {})["inventory-" + found[2]] = found[3].replace(" ", ",")
        found = re.match(r"boot ([^ :]+) ([^ :]+): (.*)", line)
        if found:
            self.results.setdefault(found[2], {})["boot-" + found[1]] = found[3]
        found = re.match(r"nginx (free|locked)-\d+ stop-with-open-request: exit=\d+ result=(\S+)", line)
        if found:
            stops = self.results.setdefault("nginx", {}).setdefault("stops-" + found[1], {})
            stops[found[2]] = stops.get(found[2], 0) + 1

    def power_cut(self):
        """Resets the machine at once, as a power cut does: the system gets no message and its memory is lost."""
        qemu = None
        try:
            qemu = Lines(self.path + ".qmp")
            if "QMP" not in qemu.read():
                raise Failed("no-greeting")
            qemu.call("qmp_capabilities")
            qemu.call("system_reset")
        except OSError:
            raise Failed("no-qmp") from None
        finally:
            if qemu:
                qemu.close()

    def boot(self, name, units, cut):
        """Restarts the machine and looks at these units. Their locks must be in force."""
        try:
            before = self.root(BOOT_ID)
            begin = time.monotonic()
            if cut:
                self.power_cut()
            else:
                try:
                    self.root(REBOOT)
                except Failed:
                    # The agent can stop before it answers. The boot id tells whether the machine restarted.
                    pass
            while True:
                if time.monotonic() > begin + BOOT:
                    raise Failed("no-start")
                time.sleep(1)
                try:
                    if self.root(BOOT_ID) != before and self.root(STATE).strip() not in ("initializing", "starting"):
                        break
                except Failed:
                    continue
            say(self.name, f"time restart-{name} seconds={time.monotonic() - begin:.1f}")
        except Failed as error:
            self.gaps.append("restart-" + name)
            say(self.name, f"restart {name}: {error}")
            return False
        return self.step("boot", name, *units)


def measure(machine, units, restarts):
    try:
        machine.upload()
    except Failed as error:
        machine.gaps.append("upload")
        say(machine.name, f"upload: {error}")
        return
    machine.step("facts", limit=60)
    if not machine.step("install", limit=900):
        return
    # The same steps in the same order, first without the locks and then with them.
    for unit in units:
        machine.step("life", unit, "free", limit=900)
    if not machine.step("lock", limit=60):
        return
    for unit in units:
        machine.step("life", unit, "locked", limit=900)
    machine.step("inventory", limit=600)
    machine.step("terminal", limit=60)
    machine.step("inventory_after", limit=600)
    if not restarts:
        return
    machine.step("apparmor", limit=300)
    machine.step("kernel", limit=300)
    # Two restarts with the lock of nginx only, because in the first run the socket of a haproxy without a lock came into
    # view of nginx. Then two with both locks.
    for word, locked in (("nginx", ["nginx"]), ("both", ["nginx", "haproxy"])):
        if not machine.step("put_etc", *locked):
            return
        if not machine.boot("reboot-" + word, locked, False) or not machine.boot("power-cut-" + word, locked, True):
            return


def guarded(machine, units, restarts):
    try:
        measure(machine, units, restarts)
    except Exception as error:  # noqa: BLE001 - a fault of this program must not look like a full measurement
        machine.gaps.append("program")
        say(machine.name, f"the program stopped: {type(error).__name__}")


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or sys.argv[1:] not in [[r] for r in MACHINES]:
        sys.exit("run.py: it runs on GitHub's machine only, with one release")
    release = sys.argv[1]
    folder = pathlib.Path(os.environ["SEAWALL_RANGE_DIR"])
    units = ["nginx", "haproxy", f"php{PHP[release]}-fpm", f"postgresql@{POSTGRESQL[release]}-main"]
    # On Ubuntu, MariaDB does not start with its lock.
    if release.startswith("debian"):
        units.append("mariadb")
    machines = [Machine(name, folder) for name in MACHINES[release]]
    threads = [
        threading.Thread(target=guarded, args=(machine, units, machine is machines[0])) for machine in machines
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    for machine in machines:
        for unit in units:
            for what, result in sorted(machine.results.get(unit, {"life": "not measured"}).items()):
                if isinstance(result, dict):
                    result = " ".join(f"{word}={count}" for word, count in sorted(result.items()))
                say(machine.name, f"result {unit} {what} {result}")
        say(machine.name, "result gaps " + (",".join(machine.gaps) or "none"))
    sys.exit(1 if any(machine.gaps for machine in machines) else 0)


if __name__ == "__main__":
    main()
