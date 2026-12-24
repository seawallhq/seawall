"""The script of the range case firewall-reload, which runs it as root on a planted machine.

reload.py <table> <result file>

It opens connections to port 8080 without a pause from a network namespace, whose address the table
does not allow, while it reloads and restarts nftables.service. It also reads `listening 8080` the
whole time. A connection that gets through, a read of `allowed` and a command that fails each end the
script. No step is tried again.

Each phase writes its counts to the result file, also while it runs. The last line of a run that
passed is `end`. A run that failed has a last line that starts with `fail`.
"""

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
INSIDE = "198.51.100.1"
OUTSIDE_CONTROL = "198.51.100.2"
OUTSIDE = "198.51.100.3"
WORK = "/run/seawall-range-reload"
HELPER = "/usr/local/sbin/seawall-helper"
SERVICE = "nftables.service"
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

RELOADS = 300
RESTARTS = 40
CONTROL_RELOADS = 20
LOADS = 2000
READERS = 4
REPORT_EVERY = 20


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


def connect(stop, result):
    """New connections without a pause. A connection that is not there after 100 ms was dropped."""
    # A dropped connection keeps its socket for 100 ms, so there can be more than the soft limit.
    _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
    poll = select.epoll()
    live = {}
    tried = through = 0
    while not os.path.exists(stop):
        client = socket.socket()
        client.setblocking(False)
        # A reset at the close, so that no port of the client stays in use.
        client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
        try:
            client.connect((INSIDE, PORT))
        except BlockingIOError:
            pass
        except OSError:
            client.close()
            continue
        tried += 1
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
    write(result, f"{tried} {through}")


def listen(stop, result):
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


def burn(stop, _):
    while not os.path.exists(stop):
        for _ in range(100000):
            pass


BESIDE = {"connect": connect, "listen": listen, "burn": burn}


class Beside:
    """The processes beside one phase, and what they counted."""

    def __init__(self, connecting, readers, burning):
        self.stop = f"{WORK}/stop"
        remove(self.stop)
        self.jobs = []
        me = os.path.abspath(__file__)
        kinds = ["connect"] * connecting + ["listen"] * readers + ["burn"] * burning
        for number, kind in enumerate(kinds):
            result = f"{WORK}/{kind}.{number}"
            remove(result)
            command = [sys.executable, me, "--beside", kind, self.stop, result]
            if kind == "connect":
                command = ["ip", "netns", "exec", SPACE] + command
            self.jobs.append((kind, result, subprocess.Popen(command)))
        time.sleep(1)

    def end(self):
        """The counts of the phase, or a failure when a process ended early."""
        time.sleep(0.3)
        write(self.stop, "")
        counts = {"connections": 0, "through": 0, "reads": 0, "allowed": 0, "no_value": 0}
        for kind, result, process in self.jobs:
            if process.wait(timeout=60) != 0:
                raise Failed(f"the process {kind} exited {process.returncode}")
            if kind == "connect":
                tried, through = map(int, read(result).split())
                counts["connections"] += tried
                counts["through"] += through
            elif kind == "listen":
                reads, allowed, other, no_value = map(int, read(result).split())
                counts["reads"] += reads
                counts["allowed"] += allowed
                counts["no_value"] += no_value
                if other:
                    raise Failed(f"{other} reads gave another value: {read(result + '.other')}")
        return counts

    def kill(self):
        for _, _, process in self.jobs:
            if process.poll() is None:
                process.kill()
                process.wait()


class Case:
    def __init__(self, table, result):
        self.table = table
        self.result = result
        self.lines = []
        self.saved = {}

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

    def phase(self, name, rounds, step, connecting=1, readers=0, burning=0, open_gap=False):
        """`rounds` times `step` with the processes beside it. With `open_gap`, a connection must get
        through. Else none may, and no read may give `allowed`."""
        beside = Beside(connecting, readers, burning)
        start = time.monotonic()
        try:
            for done in range(1, rounds + 1):
                step()
                if done % REPORT_EVERY == 0:
                    self.report(f"{name} rounds={done} of {rounds}", last=False)
            counts = beside.end()
        finally:
            beside.kill()
        shown = " ".join(f"{key}={value}" for key, value in counts.items())
        self.report(f"{name} rounds={rounds} {shown} seconds={time.monotonic() - start:.0f}")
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

    def put_back(self):
        """Every saved file as it was. The caller then restarts the service."""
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
        now = run("systemctl", "is-active", SERVICE).stdout.strip()
        if now != state:
            raise Failed(f"{name}: {SERVICE} is {now}")
        value = must(HELPER, "inspect", "listening", str(PORT)).strip()
        if value != "non-local firewall=restricted":
            raise Failed(f"{name}: the port is {value!r}")

    def settle(self):
        """Waits for the load that systemd starts in the boot unit after a reload of the service."""
        end = time.monotonic() + 60
        while "seawall-firewall.service" in must("systemctl", "list-jobs", "--no-legend"):
            if time.monotonic() > end:
                raise Failed("a job of seawall-firewall.service did not end")
            time.sleep(0.1)

    def both(self, name, *tables):
        for verb in ("reload", "restart"):
            must("nft", "flush", "ruleset")
            self.service(verb)
            self.settle()
            self.has(f"{name}, {verb}", *tables)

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
        """The operator's rules load without the helper. Nothing can load the table of the plan, so it
        is there again after the helper is back."""
        aside = f"{HELPER}.aside"
        os.rename(HELPER, aside)
        try:
            for verb in ("reload", "restart"):
                must("nft", "flush", "ruleset")
                self.service(verb)
                if "table inet operator" not in self.tables():
                    raise Failed(f"missing helper, {verb}: the operator's table is not loaded")
        finally:
            os.rename(aside, HELPER)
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

    def failure_cases(self):
        write(CONFIG, "flush ruleset\ntable inet operator { }\n")
        write(OTHER, "flush ruleset\ntable inet other { }\n")
        self.both("the operator's file", "operator")
        for case in (
            self.bad_file,
            self.include,
            self.missing_helper,
            self.held_lock,
            self.operator_drop_in,
            self.old_drop_in_alone,
            self.second_command,
            self.operator_path,
            self.relative_include,
        ):
            name = case.__name__.replace("_", " ")
            self.report(f"{name} started", last=False)
            case()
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
        must("ip", "addr", "add", f"{INSIDE}/29", "dev", "swr0")
        must("ip", "link", "set", "swr0", "up")
        inside = ("ip", "-n", SPACE)
        must(*inside, "addr", "add", f"{OUTSIDE_CONTROL}/29", "dev", "swr1")
        must(*inside, "link", "set", "swr1", "up")
        self.service("restart")
        self.without_ruleset_drop_in()
        # The kernel remembers each connection that got through, and the table accepts a packet of a
        # connection that it knows. A new connection from the same port would then get through with no
        # gap. So the phases after the control come from an address that never got through.
        must(*inside, "addr", "del", f"{OUTSIDE_CONTROL}/29", "dev", "swr1")
        must(*inside, "addr", "add", f"{OUTSIDE}/29", "dev", "swr1")
        busy = len(os.sched_getaffinity(0)) + 3
        for name, burning in (("idle", 0), ("load", busy)):
            for verb, rounds in (("reload", RELOADS), ("restart", RESTARTS)):
                self.phase(
                    f"{name} {verb}",
                    rounds,
                    lambda verb=verb: self.service(verb),
                    readers=1,
                    burning=burning,
                )
        self.phase("load-tables", LOADS, lambda: must(HELPER, "load-tables"), readers=READERS)
        self.failure_cases()

    def main(self):
        os.makedirs(WORK, exist_ok=True)
        self.save(
            CONFIG, UNIT, RULESET_DROP_IN, LOAD_DROP_IN, PATH_DROP_IN, OPERATOR_DROP_IN, OTHER, INCLUDED
        )
        failure = None
        try:
            self.report("setup", last=False)
            self.all()
        except (Failed, OSError, subprocess.SubprocessError, ValueError) as error:
            failure = f"fail {error}".replace("\n", " ")
        try:
            self.put_back()
            self.service("restart")
            run("ip", "netns", "del", SPACE)
            run("ip", "link", "del", "swr0")
            shutil.rmtree(WORK)
        except (Failed, OSError) as error:
            failure = failure or f"fail the cleanup: {error}".replace("\n", " ")
        self.report(failure or "end")
        return 1 if failure else 0


if __name__ == "__main__":
    if sys.argv[1] == "--beside":
        BESIDE[sys.argv[2]](sys.argv[3], sys.argv[4])
        sys.exit(0)
    sys.exit(Case(sys.argv[1], sys.argv[2]).main())
