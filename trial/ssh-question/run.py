"""The trial of the SSH question on the planted machine of one release.

Usage: run.py <debian-13|ubuntu-24.04|debian-12|ubuntu-22.04>

It runs on GitHub's machine only, after range/up.sh, with SEAWALL_RANGE_DIR in the environment. It prints fixed
words, method names, counts and seconds. The SSH log stays on the machine of the range, and the output of the
range test stays in a file on GitHub's machine, which nothing uploads.
"""

import base64
import json
import os
import pathlib
import re
import secrets
import socket
import subprocess
import sys
import time

MACHINES = {
    "debian-13": "debian-planted",
    "ubuntu-24.04": "ubuntu-planted",
    "debian-12": "debian12-planted",
    "ubuntu-22.04": "ubuntu2204-planted",
}
HERE = pathlib.Path(__file__).resolve().parent
REPOSITORY = HERE.parent.parent
CLIENT = HERE / "client/target/release/trial-client"
# The least time between two questions, and between a question and the next login.
PAUSE = 60

# The scripts that run as root on the machine, through the guest agent. Each one is fixed.
HEAD = """set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
log=/etc/ssh/sshd_config.d/00-seawall-trial-log.conf
login=/etc/ssh/sshd_config.d/00-seawall-trial-login.conf
linked=/run/seawall-trial-dev-log
"""
# On the planted machine of Debian 12, the package inetutils-inetd brings a syslog server that puts its own socket at
# /dev/log. The plant of rsyslog then removes that server, and /dev/log is gone until the next restart, so sshd logs
# nothing. The link of systemd comes back for the time of the questions, only when nothing is there.
LOG_ON = """devlog=present
if [ ! -e /dev/log ] && [ ! -L /dev/log ]; then
  devlog=missing
  : >"$linked"
  ln -s /run/systemd/journal/dev-log /dev/log
fi
umask 077
printf 'LogLevel DEBUG2\\n' >"$log"
sshd -t
systemctl try-reload-or-restart ssh.service
sshd -T | awk '
  tolower($0) == "loglevel debug2" { level = 1 }
  tolower($0) == "permitemptypasswords yes" { empty = 1 }
  END { print level + 0, empty + 0 }'
echo "$devlog"
"""
FILES_OFF = """umask 077
printf 'PasswordAuthentication no\\nKbdInteractiveAuthentication no\\n' >"$login"
sshd -t
"""
RELOAD = "systemctl try-reload-or-restart ssh.service\n"
FILES_ON = 'rm -f "$login"\n'
CLEAN_UP = """rm -f "$login" "$log"
if [ -e "$linked" ]; then
  rm -f /dev/log "$linked"
fi
""" + RELOAD
MARK = "sleep 2\ndate +%s\n"
# The filter leaves out the journal lines of the guest agent, which hold this script. The three numbers are the
# requests of the question, the login functions of any method, and those of a key login.
COUNT = """sleep 1
journalctl --sync
journalctl -q -o cat --since "@$1" -t sshd -t sshd-session -t sshd-auth | awk '
  /userauth-request for user seawall-question service ssh-connection method seawall-question@invalid/ { asked++ }
  /input_userauth_request: try method / { tried++ }
  /input_userauth_request: try method publickey/ { key++ }
  END { print asked + 0, tried + 0, key + 0 }'
"""
BOOT_ID = "cat /proc/sys/kernel/random/boot_id\n"
REBOOT = "systemctl --no-block reboot\n"


class Failed(Exception):
    """A step failed. The text is a fixed word."""


def say(line):
    print("trial: " + line, flush=True)


class Agent:
    """One connection to the guest agent of the machine, as crates/range-test/src/agent.rs makes it."""

    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(15)
        self.socket.connect(path)
        self.lines = self.socket.makefile("rb")
        number = secrets.randbits(32)
        self.send("guest-sync", {"id": number})
        while self.answer().get("return") != number:
            pass

    def send(self, command, arguments):
        line = json.dumps({"execute": command, "arguments": arguments}) + "\n"
        self.socket.sendall(line.encode())

    def answer(self):
        line = self.lines.readline()
        if not line:
            raise Failed("agent-closed")
        try:
            return json.loads(line)
        except ValueError:
            return {}

    def call(self, command, arguments):
        self.send(command, arguments)
        answer = self.answer()
        if "return" not in answer:
            raise Failed("agent-error")
        return answer["return"]

    def close(self):
        self.lines.close()
        self.socket.close()


class Machine:
    def __init__(self, release, folder):
        self.release = release
        self.agent_path = str(folder / "run" / (MACHINES[release] + ".qga"))

    def root(self, script, *arguments):
        """Runs one of the fixed scripts as root on the machine and returns its output."""
        try:
            agent = Agent(self.agent_path)
        except OSError:
            raise Failed("no-agent") from None
        try:
            arg = ["-c", HEAD + script, "sh", *arguments]
            options = {"path": "/bin/sh", "arg": arg, "capture-output": True}
            pid = agent.call("guest-exec", options)["pid"]
            end = time.monotonic() + 50
            while time.monotonic() < end:
                status = agent.call("guest-exec-status", {"pid": pid})
                if status["exited"]:
                    if status.get("exitcode") != 0:
                        raise Failed("script-failed")
                    return base64.b64decode(status.get("out-data", "")).decode()
                time.sleep(0.2)
            raise Failed("script-timeout")
        except OSError:
            raise Failed("agent-lost") from None
        finally:
            agent.close()

    def client(self, *arguments):
        """Runs the client and returns the values of its one line."""
        try:
            run = subprocess.run(
                [CLIENT, *arguments], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60
            )
        except subprocess.TimeoutExpired:
            return {"error": "timeout"}
        words = run.stdout.decode().split()
        values = dict(word.split("=", 1) for word in words if "=" in word)
        if run.returncode != 0 and "error" not in values:
            values["error"] = "ended"
        return values


class Trial:
    def __init__(self, machine):
        self.machine = machine
        self.asked_at = None
        self.way = "patched"

    def pause(self):
        """Waits until the last question is PAUSE seconds ago."""
        if self.asked_at is not None:
            time.sleep(max(0, self.asked_at + PAUSE - time.monotonic()))

    def counts(self, mark):
        return tuple(int(word) for word in self.machine.root(COUNT, mark).split())

    def question(self, phase, way=None):
        """Asks once. It returns the method names, or None when there is no answer or the log of the machine
        does not show the question or shows a call of a login function."""
        way = way or self.way
        self.pause()
        mark = self.machine.root(MARK).strip()
        result = self.machine.client("ask", self.machine.release, way)
        self.asked_at = time.monotonic()
        asked, tried, _ = self.counts(mark)
        seen = "yes" if asked == 1 else "no"
        if "error" in result:
            say(f"question {phase} way={way} error={result['error']} seen={seen} try-method={tried}")
            return None, tried
        say(
            f"question {phase} way={way} methods={result['methods']} other={result['other']} "
            f"seen={seen} try-method={tried} milliseconds={result['ms']}"
        )
        names = result["methods"].split(",")
        return (names if asked == 1 and tried == 0 else None), tried

    def login(self, phase):
        """Signs in with the read key of the range, as Seawall does. It returns the fact and the number of
        `try method publickey` lines."""
        mark = self.machine.root(MARK).strip()
        result = self.machine.client("login", self.machine.release)
        _, _, key = self.counts(mark)
        fact = result.get("fact", "none")
        say(f"login {phase} fact={fact} error={result.get('error', 'none')} try-method-publickey={key}")
        return fact, key

    def questions(self, points):
        level, empty, devlog = self.machine.root(LOG_ON).split()
        say(f"settings loglevel-debug2={level} permitemptypasswords-yes={empty} dev-log-before={devlog}")

        on, tried = self.question("password-on")
        if on is None and tried == 0:
            # The other way is tried only when no login function was called.
            self.way = "own"
            on, tried = self.question("password-on")
        self.pause()
        fact_on, key = self.login("60-seconds-after")
        points["seawall-connects-after-60-seconds"] = fact_on == "enabled"
        points["control-key-login-in-log"] = key > 0
        if tried:
            say("stop: the question called a login function")
            points["no-login-function"] = False
            return

        self.machine.root(FILES_OFF)
        fact_off, _ = self.login("files-off")
        gap, tried_gap = self.question("files-off-no-reload")
        points["gap-files-and-server"] = (
            fact_on == "enabled" and fact_off == "disabled" and gap is not None and "password" in gap
        )
        self.machine.root(RELOAD)
        off, tried_off = self.question("password-off")
        self.machine.root(FILES_ON + RELOAD)

        first = self.way
        second = "own" if first == "patched" else "patched"
        test = self.machine.client("selftest", second)
        ways = {first: on is not None and gap is not None and off is not None}
        if "error" in test:
            say(f"selftest way={second} error={test['error']}")
            ways[second] = False
            tried_second = 0
        else:
            again, tried_second = self.question("password-on-again", second)
            ways[second] = again is not None and "password" in again
        for way, works in sorted(ways.items()):
            say(f"way {way} works={'yes' if works else 'no'}")
        say("way russh-0.66.2-unchanged works=no reason=fixed-names-in-its-source")

        points["no-login-function"] = (
            None not in (on, gap, off) and tried + tried_gap + tried_off + tried_second == 0
        )
        points["permit-empty-passwords"] = (
            level == "1" and empty == "1" and points["no-login-function"] and key > 0
        )
        points["list-follows-password-login"] = (
            on is not None
            and off is not None
            and "password" in on
            and "publickey" in off
            and "password" not in off
        )
        points["a-way-works"] = any(ways.values())

    def fixes(self, folder):
        """Times the case `reverse` of the range test, which first closes the three fixes of the machine."""
        self.pause()
        command = "cargo run --locked --release -p range-test -- --run".split()
        command += [str(folder / "run"), "--distribution", self.machine.release, "--case", "reverse"]
        seen = {}
        with open(folder / "trial-range-test.log", "wb") as log:
            run = subprocess.Popen(command, cwd=REPOSITORY, stdout=subprocess.PIPE, stderr=log)
            for line in run.stdout:
                log.write(line)
                found = re.fullmatch(rb"ok (build|check|fix-closes|reverse)\n", line)
                if found:
                    seen[found[1].decode()] = time.monotonic()
            code = run.wait()
        if code != 0 or len(seen) != 4:
            say("range-test failed, cases passed: " + (",".join(seen) or "-"))
            return False
        fix, undo = seen["fix-closes"] - seen["check"], seen["reverse"] - seen["fix-closes"]
        say(f"time one-fix seconds={fix / 3:.1f} (3 fixes with a check after each: {fix:.1f})")
        say(f"time one-undo seconds={undo / 3:.1f} (3 undos: {undo:.1f})")
        return True

    def restart(self):
        before = self.machine.root(BOOT_ID)
        start = time.monotonic()
        try:
            self.machine.root(REBOOT)
        except Failed:
            # The agent can stop before it answers. The boot id below tells whether the machine restarted.
            pass
        while time.monotonic() < start + 300:
            time.sleep(2)
            if self.machine.client("login", self.machine.release).get("fact") != "enabled":
                continue
            took = time.monotonic() - start
            try:
                if self.machine.root(BOOT_ID) == before:
                    continue
            except Failed:
                continue
            say(f"time one-restart seconds={took:.1f} (until a login reads the fact)")
            return True
        say("restart: no login within 300 seconds")
        return False


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or sys.argv[1:] not in [[r] for r in MACHINES]:
        sys.exit("run.py: it runs on GitHub's machine only, with one release")
    release = sys.argv[1]
    folder = pathlib.Path(os.environ["SEAWALL_RANGE_DIR"])
    trial = Trial(Machine(release, folder))
    points = dict.fromkeys(
        [
            "no-login-function",
            "control-key-login-in-log",
            "permit-empty-passwords",
            "list-follows-password-login",
            "gap-files-and-server",
            "seawall-connects-after-60-seconds",
            "a-way-works",
            "times",
        ],
        False,
    )
    try:
        trial.questions(points)
    except Failed as error:
        say(f"questions failed: {error}")
    try:
        trial.machine.root(CLEAN_UP)
        fixed = trial.fixes(folder)
        points["times"] = trial.restart() and fixed
    except Failed as error:
        say(f"times failed: {error}")
    for point, passed in points.items():
        say(f"result {release} {point} {'PASS' if passed else 'FAIL'}")
    sys.exit(0 if all(points.values()) else 1)


if __name__ == "__main__":
    main()
