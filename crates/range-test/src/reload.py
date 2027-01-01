"""The script of the range cases firewall-reload-idle, firewall-reload-busy and firewall-load-tables,
which run it as root on a planted machine.

reload.py <part> <table> <result file>
reload.py --plan <part>

Each case runs one part of PARTS. It opens connections to port 8080 without a pause from a network namespace, whose address the table
does not allow, while it reloads and restarts nftables.service. It also reads `listening 8080` the
whole time. A connection that gets through, a read of `allowed` and a command that fails each end the
script. No step is tried again. The part load-tables then goes through the failure cases. In some of them
the table cannot load, and the port must be open and seawall-firewall.service failed.

With --plan, it only prints what a run of the part must report: one line for each phase with its rounds, its
command and the processes beside it, and one for each failure case. A run reports what it counted: the
commands that ended well, the processes that ran until the end and the address of the connections. The range
test compares both with a list of its own.

Each phase writes its counts to the result file, also while it runs. The last line of a run that
passed is `end`. A run that failed has a last line that starts with `fail`.
"""

import collections
import fcntl
import os
import resource
import select
import shutil
import socket
import subprocess
import sys
import time

PORT = 8080
SPACE = "seawall-range-out"
# Each part has 8 addresses of its own below this prefix, see Case.
PREFIX = "198.51.100"
WORK = "/run/seawall-range-reload"
HELPER = "/usr/local/sbin/seawall-helper"
SERVICE = "nftables.service"
FIREWALL = "seawall-firewall.service"
NFT = "/usr/sbin/nft"
NFT_ASIDE = "/usr/sbin/nft.seawall-range"
TABLES = "/etc/seawall-target/nftables"
CONFIG = "/etc/nftables.conf"
UNIT = "/etc/systemd/system/nftables.service"
DROP_INS = "/etc/systemd/system/nftables.service.d"
RULESET_DROP_IN = f"{DROP_INS}/00-seawall.conf"
LOAD_DROP_IN = f"{DROP_INS}/seawall.conf"
PATH_DROP_IN = f"{DROP_INS}/seawall-path.conf"
OPERATOR_DROP_IN = f"{DROP_INS}/override.conf"
LOCK = "/etc/seawall-target/.lock"
OTHER = "/etc/seawall-range-other.nft"
INCLUDED = "/etc/seawall-range-included.nft"
OUTSIDE_ETC = "/etc/seawall-range-fw"

# The drop-in from before a failed load restarted the boot unit. With it, nothing shows the failure.
SILENT_DROP_IN = f"""[Service]
ExecStartPost=-{HELPER} load-tables
ExecReload=-{HELPER} load-tables
ExecStopPost=-{HELPER} load-tables
"""

# Stands in for nft. Before each of the first calls of `nft list table` for the table of the plan, as
# many as {left} says, it deletes the table, as another program that changes the rules. It notes each
# delete that worked in {deleted}.
NFT_WRAPPER = """#!/bin/sh
if [ "$*" = "list table inet {table}" ]; then
  left=$(cat {left})
  if [ "$left" -gt 0 ]; then
    echo $((left - 1)) >{left}
    {real} delete table inet {table} && echo deleted >>{deleted}
  fi
fi
exec {real} "$@"
"""

RELOADS = 300
RESTARTS = 40
CONTROL_RELOADS = 20
LOADS = 2000
READERS = 4
REPORT_EVERY = 20

# The phases of each part. Each round is one command: `verb` goes to nftables.service, or is load-tables of
# the helper. With `burning`, more busy loops than processors run beside the phase. Every part starts with
# the control, so each one shows by itself that it can see a gap.
Phase = collections.namedtuple("Phase", "name rounds verb readers burning")
PARTS = {
    "idle": (
        Phase("idle reload", RELOADS, "reload", 1, False),
        Phase("idle restart", RESTARTS, "restart", 1, False),
    ),
    "busy": (
        Phase("load reload", RELOADS, "reload", 1, True),
        Phase("load restart", RESTARTS, "restart", 1, True),
    ),
    "load-tables": (Phase("load-tables", LOADS, "load-tables", READERS, False),),
}

# The failure cases, by the names of their methods, and the part that goes through them.
FAULTS_PART = "load-tables"
FAULTS = (
    "bad_file",
    "include",
    "missing_helper",
    "held_lock",
    "operator_drop_in",
    "old_drop_in_alone",
    "second_command",
    "operator_path",
    "relative_include",
    "wrong_rights",
    "changed_rules",
)


def addresses(part):
    """The address of the machine for the connections, and the two that they come from: in the control and
    after it. The kernel remembers the connections that got through, see all(). So a part never uses the
    addresses of another part that ran on this machine before."""
    first = 8 * list(PARTS).index(part)
    return tuple(f"{PREFIX}.{first + host}" for host in (1, 2, 3))


def phase_line(name, rounds, verb, connecting, readers, burning, source):
    """The start of the line of a phase."""
    return (
        f"{name} rounds={rounds} verb={verb} connecting={connecting} readers={readers} "
        f"burning={burning} from={source}"
    )


def plan(part):
    """The start of each line that a run of the part reports for a phase, and the line of each failure case."""
    _, control, outside = addresses(part)
    lines = [phase_line("control", CONTROL_RELOADS, "reload", 1, 0, "no", control)]
    for phase in PARTS[part]:
        burning = "yes" if phase.burning else "no"
        lines.append(phase_line(phase.name, phase.rounds, phase.verb, 1, phase.readers, burning, outside))
    if part == FAULTS_PART:
        lines += [f"{name.replace('_', ' ')} ok" for name in FAULTS]
    return lines


class Failed(Exception):
    """A step that did not do what it must."""


def run(*command):
    return subprocess.run(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    )


def must(*command):
    done = run(*command)
    if done.returncode != 0:
        raise Failed(f"{' '.join(command)} exited {done.returncode}: {done.stdout.strip()[-300:]}")
    return done.stdout


def write(path, text, mode=0o644):
    with open(path, "w", encoding="utf-8") as file:
        file.write(text)
    os.chmod(path, mode)


def read(path):
    with open(path, encoding="utf-8") as file:
        return file.read()


def remove(path):
    if os.path.lexists(path):
        os.remove(path)


# --- The processes beside the reloads. Each one runs until the file `stop` is there. ---


def connect(stop, result, inside):
    """New connections without a pause. A connection that is not there after 100 ms was dropped."""
    # A dropped connection keeps its socket for 100 ms, so there can be more than the soft limit.
    _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
    poll = select.epoll()
    live = {}
    sources = set()
    tried = through = 0
    while not os.path.exists(stop):
        client = socket.socket()
        client.setblocking(False)
        # A reset at the close, so that no port of the client stays in use.
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
        try:
            client.connect((inside, PORT))
        except BlockingIOError:
            pass
        except OSError:
            client.close()
            continue
        tried += 1
        sources.add(client.getsockname()[0])
        live[client.fileno()] = (client, time.monotonic())
        poll.register(client.fileno(), select.EPOLLOUT)
        for number, _ in poll.poll(0):
            done, _ = live.pop(number)
            poll.unregister(number)
            if done.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0:
                through += 1
            done.close()
        for number, (old, since) in list(live.items()):
            if time.monotonic() - since < 0.1:
                break
            del live[number]
            poll.unregister(number)
            old.close()
        time.sleep(0.00005)
    write(result, f"{tried} {through} {','.join(sorted(sources)) or 'none'}")


def listen(stop, result, _):
    """Reads of the fact, one after the other. `nft` sometimes cannot list a ruleset that changes. When
    the last try of the helper fails too, it exits 1 and gives no value: the read counts as `no_value`."""
    reads = allowed = other = no_value = 0
    while not os.path.exists(stop):
        done = run(HELPER, "inspect", "listening", str(PORT))
        value = done.stdout.strip()
        if done.returncode == 1:
            no_value += 1
            continue
        reads += 1
        if value == "non-local firewall=allowed":
            allowed += 1
        elif value != "non-local firewall=restricted":
            other += 1
            write(f"{result}.other", value)
    write(result, f"{reads} {allowed} {other} {no_value}")


def burn(stop, _result, _inside):
    while not os.path.exists(stop):
        for _ in range(100000):
            pass


BESIDE = {"connect": connect, "listen": listen, "burn": burn}


class Beside:
    """The processes beside one phase, and what they counted."""

    def __init__(self, inside, connecting, readers, burning):
        self.stop = f"{WORK}/stop"
        remove(self.stop)
        self.jobs = []
        me = os.path.abspath(__file__)
        kinds = ["connect"] * connecting + ["listen"] * readers + ["burn"] * burning
        for number, kind in enumerate(kinds):
            result = f"{WORK}/{kind}.{number}"
            remove(result)
            command = [sys.executable, me, "--beside", kind, self.stop, result, inside]
            if kind == "connect":
                command = ["ip", "netns", "exec", SPACE] + command
            self.jobs.append((kind, result, subprocess.Popen(command)))
        time.sleep(1)

    def end(self):
        """The processes of each kind that still run, the addresses that the connections came from, and the
        counts of the phase. A process that exited with an error is a failure."""
        time.sleep(0.3)
        running = collections.Counter(kind for kind, _, process in self.jobs if process.poll() is None)
        sources = []
        write(self.stop, "")
        counts = {"connections": 0, "through": 0, "reads": 0, "allowed": 0, "no_value": 0}
        for kind, result, process in self.jobs:
            if process.wait(timeout=60) != 0:
                raise Failed(f"the process {kind} exited {process.returncode}")
            if kind == "connect":
                tried, through, source = read(result).split()
                counts["connections"] += int(tried)
                counts["through"] += int(through)
                sources.append(source)
            elif kind == "listen":
                reads, allowed, other, no_value = map(int, read(result).split())
                counts["reads"] += reads
                counts["allowed"] += allowed
                counts["no_value"] += no_value
                if other:
                    raise Failed(f"{other} reads gave another value: {read(result + '.other')}")
        return running, ",".join(sources) or "none", counts

    def kill(self):
        for _, _, process in self.jobs:
            if process.poll() is None:
                process.kill()
                process.wait()


class Case:
    def __init__(self, part, table, result):
        self.part = part
        self.inside, self.outside_control, self.outside = addresses(part)
        # How often each command of a phase ended well.
        self.ran = collections.Counter()
        self.table = table
        self.result = result
        self.file = f"{TABLES}/{table}.nft"
        self.lines = []
        self.saved = {}
        self.modes = {}

    def report(self, line, last=True):
        """Writes the result file anew, with `line` behind the lines that are kept."""
        text = "".join(f"{kept}\n" for kept in self.lines + [line])
        write(f"{self.result}.new", text)
        os.replace(f"{self.result}.new", self.result)
        if last:
            self.lines.append(line)

    def service(self, verb):
        # Without the reset, the start limit of systemd refuses a quick series of restarts.
        run("systemctl", "reset-failed", SERVICE)
        must("systemctl", verb, SERVICE)
        self.ran[verb] += 1

    def step(self, verb):
        if verb == "load-tables":
            must(HELPER, "load-tables")
            self.ran[verb] += 1
        else:
            self.service(verb)

    def phase(self, name, rounds, step, connecting=1, readers=0, burning=0, open_gap=False):
        """`rounds` times `step` with the processes beside it. With `open_gap`, a connection must get
        through. Else none may, and no read may give `allowed`. The line of the phase has what ran, not
        what the arguments ask for, so the range test sees a difference from its plan."""
        before = self.ran.copy()
        beside = Beside(self.inside, connecting, readers, burning)
        start = time.monotonic()
        try:
            for done in range(1, rounds + 1):
                step()
                if done % REPORT_EVERY == 0:
                    self.report(f"{name} rounds={done} of {rounds}", last=False)
            running, source, counts = beside.end()
        finally:
            beside.kill()
        shown = " ".join(f"{key}={value}" for key, value in counts.items())
        ran = self.ran - before
        burns = running["burn"]
        line = phase_line(
            name,
            sum(ran.values()),
            "+".join(sorted(ran)) or "none",
            running["connect"],
            running["listen"],
            "yes" if burns > len(os.sched_getaffinity(0)) else burns or "no",
            source,
        )
        self.report(f"{line} {shown} seconds={time.monotonic() - start:.0f}")
        # Fewer tries than rounds would prove nothing.
        if connecting and counts["connections"] < rounds:
            raise Failed(f"{name}: too few connections to see a gap")
        if readers and counts["reads"] < rounds // 20:
            raise Failed(f"{name}: too few reads")
        if open_gap:
            if counts["through"] == 0:
                raise Failed(f"{name}: no connection got through, so the test cannot see a gap")
        elif counts["through"] or counts["allowed"]:
            raise Failed(f"{name}: the port was open")

    # --- The files that the failure cases change. ---

    def save(self, *paths):
        """Keeps the text and the mode of each file, or `None` for a file that is not there."""
        for path in paths:
            there = os.path.exists(path)
            self.saved[path] = (read(path), os.stat(path).st_mode & 0o7777) if there else None

    def put_nft_back(self):
        if os.path.lexists(NFT_ASIDE):
            os.replace(NFT_ASIDE, NFT)
            # A rename between two names of one file does nothing.
            remove(NFT_ASIDE)

    def put_back(self):
        """Every saved file and mode as it was. The caller then restarts the service and the unit."""
        self.put_nft_back()
        for path, mode in self.modes.items():
            os.chmod(path, mode)
        for path, saved in self.saved.items():
            if saved is None:
                remove(path)
            else:
                write(path, *saved)
        shutil.rmtree(OUTSIDE_ETC, ignore_errors=True)
        must("systemctl", "daemon-reload")

    def tables(self):
        return must("nft", "list", "tables").splitlines()

    def has(self, name, *tables, state="active"):
        """The service has this state, with the table of the plan and these tables of the operator."""
        now = self.tables()
        for table in (self.table,) + tables:
            if f"table inet {table}" not in now:
                raise Failed(f"{name}: the table {table} is not loaded: {now}")
        self.unit_is(name, SERVICE, state)
        value = must(HELPER, "inspect", "listening", str(PORT)).strip()
        if value != "non-local firewall=restricted":
            raise Failed(f"{name}: the port is {value!r}")

    def unit_is(self, name, unit, state):
        now = run("systemctl", "is-active", unit).stdout.strip()
        if now != state:
            raise Failed(f"{name}: {unit} is {now}, not {state}")

    def settle(self):
        """Waits for the load that systemd starts in the boot unit after a reload of the service, and
        after a load of the drop-in that failed. Both are queued before the action of the service ends."""
        end = time.monotonic() + 60
        while FIREWALL in must("systemctl", "list-jobs", "--no-legend"):
            if time.monotonic() > end:
                raise Failed(f"a job of {FIREWALL} did not end")
            time.sleep(0.1)

    def is_open(self, name, state="active", unit="failed"):
        """The table of the plan is not loaded and the port is open. The service has this state, with
        the operator's table while it is active, and the boot unit has the state `unit`."""
        tables = self.tables()
        states = [run("systemctl", "is-active", each).stdout.strip() for each in (SERVICE, FIREWALL)]
        port = must(HELPER, "inspect", "listening", str(PORT)).strip()
        listed = FIREWALL in must("systemctl", "--failed", "--no-legend", "--plain")
        self.report(f"{name}: {SERVICE}={states[0]} {FIREWALL}={states[1]} failed-list={listed} port={port}")
        if f"table inet {self.table}" in tables:
            raise Failed(f"{name}: the table of the plan is loaded")
        if state == "active" and "table inet operator" not in tables:
            raise Failed(f"{name}: the operator's table is not loaded: {tables}")
        if states != [state, unit] or listed != (unit == "failed"):
            raise Failed(f"{name}: the states must be {state} and {unit}")
        if port != "non-local firewall=allowed":
            raise Failed(f"{name}: the port is {port!r}")

    def cursor(self):
        """The place in the journal behind every line so far."""
        must("journalctl", "--sync")
        for line in must("journalctl", "-n", "0", "--show-cursor", "--no-pager").splitlines():
            if line.startswith("-- cursor: "):
                return line.removeprefix("-- cursor: ")
        raise Failed("the journal gives no cursor")

    def messages(self, cursor):
        """The lines of failed loads since `cursor`. They are found by their text, because their
        identifier is that of the shell when the drop-in runs the helper."""
        must("journalctl", "--sync")
        units = ("-u", SERVICE, "-u", FIREWALL)
        lines = must("journalctl", "--after-cursor", cursor, *units, "-o", "cat", "--no-pager")
        return [line for line in lines.splitlines() if line.startswith("seawall-helper: ")]

    def names(self, name, cursor, message):
        """The journal has this line of the helper since `cursor`."""
        found = self.messages(cursor)
        if message not in found:
            raise Failed(f"{name}: the journal lacks {message!r}: {found}")
        self.report(f"{name}: journal={message}")

    def repaired(self, name):
        """With the cause gone, a restart of the boot unit is enough. Nothing restarts the machine."""
        must("systemctl", "restart", FIREWALL)
        self.unit_is(name, FIREWALL, "active")
        self.has(name, "operator")
        self.report(f"{name}: {FIREWALL}=active port=restricted")

    def both(self, name, *tables):
        for verb in ("reload", "restart"):
            must("nft", "flush", "ruleset")
            self.service(verb)
            self.settle()
            self.has(f"{name}, {verb}", *tables)
            self.unit_is(f"{name}, {verb}", FIREWALL, "active")

    # --- The failure cases. ---

    def bad_file(self):
        good = read(CONFIG)
        write(CONFIG, good + "nonsense here\n")
        before = must("nft", "list", "ruleset")
        if run("systemctl", "reload", SERVICE).returncode == 0:
            raise Failed("bad file: the reload exited 0")
        self.settle()
        self.has("bad file, reload", "operator")
        if must("nft", "list", "ruleset") != before:
            raise Failed("bad file: the reload changed the ruleset")
        # A start fails as with the stock unit, and the table of the plan stays.
        if run("systemctl", "restart", SERVICE).returncode == 0:
            raise Failed("bad file: the restart exited 0")
        if f"table inet {self.table}" not in self.tables():
            raise Failed("bad file: the failed restart removed the table of the plan")
        write(CONFIG, good)
        self.service("start")
        self.has("bad file, start with the good file", "operator")

    def include(self):
        good = read(CONFIG)
        write(INCLUDED, "table inet included { }")
        write(CONFIG, f'{good}include "{INCLUDED}"\n')
        self.both("include", "operator", "included")
        write(CONFIG, good)

    def missing_helper(self):
        """The operator's rules load without the helper. Nothing can load the table of the plan, so the
        boot unit is failed. The table is there again after the helper is back."""
        aside = f"{HELPER}.aside"
        os.rename(HELPER, aside)
        try:
            for verb in ("reload", "restart"):
                must("nft", "flush", "ruleset")
                self.service(verb)
                self.settle()
                if "table inet operator" not in self.tables():
                    raise Failed(f"missing helper, {verb}: the operator's table is not loaded")
                self.unit_is(f"missing helper, {verb}", SERVICE, "active")
                self.unit_is(f"missing helper, {verb}", FIREWALL, "failed")
        finally:
            os.rename(aside, HELPER)
        self.repaired("the helper is back")
        self.both("the helper is back", "operator")

    def held_lock(self):
        """A lock that is held for longer than load-ruleset waits. The tables stay during the wait,
        then the stock command runs, and load-tables waits until the lock is free."""
        held = os.open(LOCK, os.O_RDONLY)
        fcntl.flock(held, fcntl.LOCK_EX)
        try:
            reload = subprocess.Popen(["systemctl", "reload", SERVICE])
            time.sleep(5)
            self.has("held lock, during the wait", "operator", state="reloading")
            if reload.poll() is not None:
                raise Failed("held lock: the reload did not wait")
            time.sleep(8)
        finally:
            os.close(held)
        if reload.wait(timeout=60) != 0:
            raise Failed(f"held lock: the reload exited {reload.returncode}")
        self.settle()
        self.has("held lock, reload", "operator")

    def operator_drop_in(self):
        """A drop-in of the operator sorts after 00-seawall.conf, so its command runs."""
        write(
            OPERATOR_DROP_IN,
            f"[Service]\nExecStart=\nExecStart=/usr/sbin/nft -f {OTHER}\n"
            f"ExecReload=\nExecReload=/usr/sbin/nft -f {OTHER}\n",
        )
        must("systemctl", "daemon-reload")
        self.both("drop-in of the operator", "other")
        remove(OPERATOR_DROP_IN)
        must("systemctl", "daemon-reload")

    def old_drop_in_alone(self):
        text = read(RULESET_DROP_IN)
        remove(RULESET_DROP_IN)
        must("systemctl", "daemon-reload")
        self.both("without 00-seawall.conf", "operator")
        write(RULESET_DROP_IN, text)
        must("systemctl", "daemon-reload")

    def second_command(self):
        """A drop-in of the operator that adds a command. The install steps leave 00-seawall.conf out
        then, because it replaces every command with one file."""
        text = read(RULESET_DROP_IN)
        remove(RULESET_DROP_IN)
        write(INCLUDED, "table inet included { }\n")
        write(
            OPERATOR_DROP_IN,
            f"[Service]\nExecStart=/usr/sbin/nft -f {INCLUDED}\nExecReload=/usr/sbin/nft -f {INCLUDED}\n",
        )
        must("systemctl", "daemon-reload")
        self.both("second command", "operator", "included")
        remove(OPERATOR_DROP_IN)
        write(RULESET_DROP_IN, text)
        must("systemctl", "daemon-reload")

    def operator_path(self):
        """A full unit file of the operator that loads another file, before and after an upgrade."""
        stock = must("systemctl", "show", "-p", "FragmentPath", "--value", SERVICE).strip()
        write(UNIT, read(stock).replace(CONFIG, OTHER))
        write(PATH_DROP_IN, f"[Service]\nEnvironment=SEAWALL_RULESET={OTHER}\n")
        must("systemctl", "daemon-reload")
        self.both("path of the operator", "other")
        for path in (RULESET_DROP_IN, LOAD_DROP_IN):
            source = f"{WORK}/{os.path.basename(path)}"
            write(source, *self.saved[path])
            must("install", "-o", "root", "-g", "root", "-m", "0644", source, path)
        must("systemctl", "daemon-reload")
        self.both("path of the operator after an upgrade", "other")
        shown = must("systemctl", "cat", SERVICE)
        if f"ExecStart=/usr/sbin/nft -f {OTHER}" not in shown.splitlines():
            raise Failed("path of the operator: systemctl cat does not show the unit's command")
        remove(PATH_DROP_IN)
        remove(UNIT)
        must("systemctl", "daemon-reload")

    def relative_include(self):
        """A file outside /etc with a relative include. On some releases, nft finds the included file only
        through the stock command, so load-ruleset refuses the file. The same tables load as with nft -f."""
        main = f"{OUTSIDE_ETC}/main.nft"
        os.makedirs(f"{OUTSIDE_ETC}/rules.d", exist_ok=True)
        write(f"{OUTSIDE_ETC}/rules.d/a.nft", "table inet included { }\n")
        write(main, 'flush ruleset\ntable inet other { }\ninclude "rules.d/*.nft"\n')
        must("nft", "-f", main)
        stock = [line.removeprefix("table inet ") for line in self.tables()]
        if "other" not in stock:
            raise Failed(f"relative include: nft -f loaded only {stock}")
        if run(HELPER, "load-ruleset", main).returncode != 1:
            raise Failed("relative include: load-ruleset did not refuse the file")
        write(PATH_DROP_IN, f"[Service]\nEnvironment=SEAWALL_RULESET={main}\n")
        must("systemctl", "daemon-reload")
        self.both("relative include", *stock)
        remove(PATH_DROP_IN)
        must("systemctl", "daemon-reload")

    def wrong_rights(self):
        """A table file that its group can write, and then such a folder. No load can succeed."""
        name = "wrong rights"
        good = os.stat(self.file).st_mode & 0o7777
        # The control: with the earlier drop-in, the same fault shows nowhere.
        text = read(LOAD_DROP_IN)
        write(LOAD_DROP_IN, SILENT_DROP_IN)
        must("systemctl", "daemon-reload")
        os.chmod(self.file, 0o664)
        self.service("restart")
        self.settle()
        self.is_open(f"{name}, control with the earlier drop-in", unit="active")
        os.chmod(self.file, good)
        write(LOAD_DROP_IN, text)
        must("systemctl", "daemon-reload")
        self.repaired(f"{name}, after the control")

        message = (
            f"seawall-helper: cannot load the tables {self.table} "
            f"(port {PORT}, the file is writable by its group or by others)"
        )
        for verb in ("reload", "restart", "stop", "start"):
            now = f"{name}, {verb}"
            os.chmod(self.file, 0o664)
            cursor = self.cursor()
            self.service(verb)
            self.settle()
            self.is_open(now, state="inactive" if verb == "stop" else "active")
            self.names(now, cursor, message)
            if verb == "stop":
                # The start must bring the failed state itself.
                must("systemctl", "reset-failed", FIREWALL)
            else:
                os.chmod(self.file, good)
                self.repaired(f"{now}, repaired")

        now = f"{name} of the folder, restart"
        good = os.stat(TABLES).st_mode & 0o7777
        os.chmod(TABLES, 0o775)
        cursor = self.cursor()
        self.service("restart")
        self.settle()
        self.is_open(now)
        self.names(
            now,
            cursor,
            f"seawall-helper: {TABLES} is writable by its group or by others, so no table is loaded: "
            f"{self.table} (port {PORT})",
        )
        os.chmod(TABLES, good)
        self.repaired(f"{now}, repaired")

    def changed_rules(self):
        """Another program deletes the table right after a load, a number of times. A few times, the new
        tries of one load are enough. When they are used up, the restart of the boot unit loads it."""
        left = f"{WORK}/nft.left"
        deleted = f"{WORK}/nft.deleted"
        message = f"seawall-helper: cannot load the tables {self.table} (port {PORT}, nft did not load it)"
        for times, messages in ((1, []), (5, [message])):
            name = f"changed rules, {times} times"
            write(left, f"{times}\n")
            write(deleted, "")
            wrapper = f"{NFT_ASIDE}.new"
            text = NFT_WRAPPER.format(table=self.table, left=left, deleted=deleted, real=NFT_ASIDE)
            write(wrapper, text, 0o755)
            os.link(NFT, NFT_ASIDE)
            os.replace(wrapper, NFT)
            cursor = self.cursor()
            self.service("reload")
            self.settle()
            counts = (read(left).strip(), len(read(deleted).splitlines()))
            self.put_nft_back()
            if counts != ("0", times):
                raise Failed(f"{name}: the counter and the deletes are {counts}")
            found = self.messages(cursor)
            if found != messages:
                raise Failed(f"{name}: the journal has {found}")
            self.has(name, "operator")
            self.unit_is(name, FIREWALL, "active")
            self.report(f"{name}: {FIREWALL}=active port=restricted messages={len(found)}")

    def failure_cases(self):
        write(CONFIG, "flush ruleset\ntable inet operator { }\n")
        write(OTHER, "flush ruleset\ntable inet other { }\n")
        # The unit can be failed from the boot, because of the planted table file that is set aside now.
        must("systemctl", "restart", FIREWALL)
        self.unit_is("before the failure cases", FIREWALL, "active")
        self.both("the operator's file", "operator")
        for method in FAULTS:
            name = method.replace("_", " ")
            self.report(f"{name} started", last=False)
            getattr(self, method)()
            self.both(f"after {name}", "operator")
            self.report(f"{name} ok")

    # --- The run. ---

    def without_ruleset_drop_in(self):
        text = read(RULESET_DROP_IN)
        remove(RULESET_DROP_IN)
        must("systemctl", "daemon-reload")
        try:
            self.phase(
                "control", CONTROL_RELOADS, lambda: self.service("reload"), open_gap=True
            )
        finally:
            write(RULESET_DROP_IN, text)
            must("systemctl", "daemon-reload")

    def all(self):
        must("ip", "netns", "add", SPACE)
        must("ip", "link", "add", "swr0", "type", "veth", "peer", "name", "swr1", "netns", SPACE)
        must("ip", "addr", "add", f"{self.inside}/29", "dev", "swr0")
        must("ip", "link", "set", "swr0", "up")
        inside = ("ip", "-n", SPACE)
        must(*inside, "addr", "add", f"{self.outside_control}/29", "dev", "swr1")
        must(*inside, "link", "set", "swr1", "up")
        self.service("restart")
        self.without_ruleset_drop_in()
        # The kernel remembers each connection that got through, and the table accepts a packet of a
        # connection that it knows. A new connection from the same port would then get through with no
        # gap. So the phases after the control come from an address that never got through.
        must(*inside, "addr", "del", f"{self.outside_control}/29", "dev", "swr1")
        must(*inside, "addr", "add", f"{self.outside}/29", "dev", "swr1")
        busy = len(os.sched_getaffinity(0)) + 3
        for phase in PARTS[self.part]:
            self.phase(
                phase.name,
                phase.rounds,
                lambda verb=phase.verb: self.step(verb),
                readers=phase.readers,
                burning=busy if phase.burning else 0,
            )
        if self.part == FAULTS_PART:
            self.failure_cases()

    def main(self):
        os.makedirs(WORK, exist_ok=True)
        self.save(
            CONFIG, UNIT, RULESET_DROP_IN, LOAD_DROP_IN, PATH_DROP_IN, OPERATOR_DROP_IN, OTHER, INCLUDED
        )
        self.modes = {path: os.stat(path).st_mode & 0o7777 for path in (self.file, TABLES)}
        failure = None
        try:
            self.report("setup", last=False)
            self.all()
        except (Failed, OSError, subprocess.SubprocessError, ValueError) as error:
            failure = f"fail {error}".replace("\n", " ")
        try:
            self.put_back()
            self.service("restart")
            must("systemctl", "restart", FIREWALL)
            run("ip", "netns", "del", SPACE)
            run("ip", "link", "del", "swr0")
            shutil.rmtree(WORK)
        except (Failed, OSError) as error:
            failure = failure or f"fail the cleanup: {error}".replace("\n", " ")
        self.report(failure or "end")
        return 1 if failure else 0


if __name__ == "__main__":
    if sys.argv[1] == "--plan":
        print("\n".join(plan(sys.argv[2])))
        sys.exit(0)
    if sys.argv[1] == "--beside":
        BESIDE[sys.argv[2]](*sys.argv[3:])
        sys.exit(0)
    sys.exit(Case(*sys.argv[1:]).main())
