"""Experiment B of .github/workflows/ci-experiments.yml, inside a range machine: does "nft monitor" show each moment
without the table of a firewall fix, and only those?

monitor.py [<rounds> [<burst>]]

It runs as root on a machine that nobody else uses, because it flushes the ruleset. It needs Python 3.10 and nothing
but the standard library. It prints one JSON record for each phase, which table.py judges.

The kernel gives each transaction of nftables a number, the generation. "nft monitor" prints the changes of one
transaction, and then a line with this number. So the state behind each number is a state that a packet can meet. A
reload in one step has the table in every state. A reload in two steps, first the flush and then the load, has one state
without it.
"""

import collections
import json
import os
import re
import signal
import subprocess
import sys
import time

TABLE = "seawall-p1"
MARK = "seawall-mark"
LOG = "/run/seawall-monitor.log"
OPERATOR = "flush ruleset\ntable inet operator { }\n"
# The rules of firewall_restrict_port for port 8080, as firewall_rules of crates/protocol/src/recipe.rs writes them.
RULES = f"""table inet {TABLE} {{
	chain input {{
		type filter hook input priority -10; policy drop;
		iif "lo" accept
		ct state established,related accept
		meta l4proto {{ 0-5, 7-255 }} accept
		tcp dport {{ 0-8079, 8081-65535 }} accept
		tcp dport 8080 ip saddr {{ 10.0.0.0/8 }} accept
	}}
}}
"""
RULE_COUNT = 5
# The text of the table file, and the form that load-tables of the helper gives nft.
FILE = f"table inet {TABLE}\ndelete table inet {TABLE}\n{RULES}"
IN_PLACE = f"table inet {TABLE}\nflush table inet {TABLE}\n{RULES}"

# The transactions of a reload, each with the state that it must leave: is the table whole? With both drop-ins,
# load-ruleset loads everything in one step, and load-tables then loads the table again in place. The planted fault is a
# reload without 00-seawall.conf: the file of the operator flushes the table, and load-tables brings it back.
KINDS = {
    "one": ((OPERATOR + FILE, True), (IN_PLACE, True)),
    "two": ((OPERATOR, False), (FILE, True)),
}
GENERATION = re.compile(r"# new generation (\d+)(?: by process \d+ \(.*\))?$")
CHANGE = re.compile(r"(add|delete|insert|replace|destroy) (table|chain|rule|set|element|map|flowtable) (\S+) (\S+)(.*)$")
# What nft says when the kernel dropped events, because nobody read them in time.
LOST = "# ERROR: We lost some netlink events!"


class Reader:
    """Reads the lines of nft monitor and keeps the state of the table."""

    def __init__(self):
        self.chain = False
        self.rules = 0
        # Of each transaction: its number, is the table whole after it, and its lines without those of a mark.
        self.done = []
        self.lines = 0
        self.lost = 0
        self.unknown = []
        self.marks = set()
        self.names = set()

    def read(self, line):
        number = GENERATION.match(line)
        change = CHANGE.match(line)
        if number:
            self.done.append((int(number[1]), self.chain and self.rules == RULE_COUNT, self.lines))
            self.lines = 0
            self.marks |= self.names
            self.names = set()
        elif line.startswith(LOST):
            self.lost += 1
        elif not change:
            if line:
                self.unknown.append(line)
        elif change[4].startswith(MARK):
            if change[1] == "add":
                self.names.add(change[4])
        else:
            self.lines += 1
            if (change[3], change[4]) == ("inet", TABLE):
                self.change(change[1], change[2], change[5])

    def change(self, verb, what, rest):
        if what == "table" and verb == "delete":
            self.chain, self.rules = False, 0
        elif what == "chain":
            self.chain = verb == "add" and "hook input" in rest and "policy drop" in rest
        elif what == "rule":
            self.rules += 1 if verb == "add" else -1


def jumps(numbers):
    """How many numbers are missing between the first and the last one."""
    return sum(after - before - 1 for before, after in zip(numbers, numbers[1:]))


def judge(kinds, done, lines):
    """Compares the transactions of a series of reloads with what they must be. `lines` is how many lines each
    transaction of a kind has in a quiet series. Only a whole series can be compared one by one."""
    want = [(kind, whole, lines[kind][n]) for kind in kinds for n, (_, whole) in enumerate(KINDS[kind])]
    result = {
        "transactions": len(want),
        "seen": len(done),
        "missing_numbers": jumps([number for number, _, _ in done]),
        "lines": sum(count for _, _, count in want),
        "lines_seen": sum(count for _, _, count in done),
        "one": kinds.count("one"),
        "two": kinds.count("two"),
        "false": None,
        "missed": None,
    }
    if len(want) == len(done) and not result["missing_numbers"]:
        result["false"] = result["missed"] = 0
        rest = iter(done)
        for kind in kinds:
            gap = not all([next(rest)[1] for _ in KINDS[kind]])
            result["false"] += kind == "one" and gap
            result["missed"] += kind == "two" and not gap
    return result


class Watch:
    """nft monitor, which writes to a file. So a slow reader never makes it wait."""

    def __init__(self):
        self.reader = Reader()
        self.count = 0
        self.rest = ""
        with open(LOG, "w", encoding="utf-8") as out:
            self.process = subprocess.Popen(["stdbuf", "-oL", "nft", "monitor"], stdout=out, stderr=out)
        self.file = open(LOG, encoding="utf-8", errors="replace")
        for _ in range(50):
            if self.mark(0.2):
                return
        raise SystemExit("monitor.py: nft monitor shows no change")

    def read(self):
        *lines, self.rest = (self.rest + self.file.read()).split("\n")
        for line in lines:
            self.reader.read(line.strip("\0 \r"))

    def mark(self, seconds):
        """Adds a table and waits until the monitor shows it. Then it has shown everything before it too."""
        self.count += 1
        name = f"{MARK}-{self.count}"
        nft(f"table inet {name} {{ }}\n")
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            self.read()
            if name in self.reader.marks:
                return True
            if self.process.poll() is not None:
                raise SystemExit("monitor.py: nft monitor ended")
            time.sleep(0.002)
        return False

    def series(self, kinds, seconds):
        """The transactions of these reloads, one after the other, without the one of the mark at the end."""
        first = len(self.reader.done)
        for kind in kinds:
            for text, _ in KINDS[kind]:
                nft(text)
        marked = self.mark(seconds)
        done = self.reader.done[first:]
        return done[:-1] if marked else done


def nft(text):
    done = subprocess.run(["nft", "-f", "-"], input=text, text=True, stderr=subprocess.PIPE)
    if done.returncode != 0:
        raise SystemExit(f"monitor.py: nft exited with {done.returncode}: {done.stderr[:300]}")


def say(phase, **values):
    print(json.dumps({"experiment": "monitor", "phase": phase, **values}), flush=True)


def phase(watch, name, series, lines):
    """Each entry of `series` is a list of reloads with a mark behind it."""
    before = (watch.reader.lost, len(watch.reader.unknown))
    start = time.monotonic()
    total = collections.Counter()
    unclear = 0
    for kinds in series:
        result = judge(kinds, watch.series(kinds, 60), lines)
        if result["false"] is None:
            unclear += len(kinds)
        total.update({key: value or 0 for key, value in result.items()})
    unknown = watch.reader.unknown[before[1] :]
    say(
        name,
        **total,
        unclear=unclear,
        lost=watch.reader.lost - before[0],
        unknown=len(unknown),
        example=(unknown or [""])[0][:200],
        seconds=round(time.monotonic() - start, 1),
    )


def planted_loss(watch):
    """Stops the monitor until the kernel must drop events. The monitor must say so, or a number must be missing."""
    rules = "\t\tcounter accept\n" * 4000
    big = f"table inet big\ndelete table inet big\ntable inet big {{\n\tchain c {{\n{rules}\t}}\n}}\n"
    before = (watch.reader.lost, len(watch.reader.done))
    reloads = 60
    watch.process.send_signal(signal.SIGSTOP)
    try:
        for _ in range(reloads):
            nft(big)
    finally:
        watch.process.send_signal(signal.SIGCONT)
    # The first marks can be lost too.
    for _ in range(30):
        if watch.mark(2):
            break
    done = watch.reader.done[before[1] :]
    # Each reload deletes and adds 4,000 rules. The first one deletes none.
    lines = sum(count for _, _, count in done)
    say(
        "planted-loss",
        reloads=reloads,
        lost=watch.reader.lost - before[0],
        missing_numbers=jumps([number for number, _, _ in done]),
        lines=(2 * reloads - 1) * 4000,
        lines_seen=lines,
    )


def main(rounds=100, burst=2000):
    version = subprocess.run(["nft", "--version"], capture_output=True, text=True, check=True).stdout.strip()
    watch = Watch()
    burning = []
    try:
        nft(FILE)
        # What each transaction prints when nothing else runs. The first reloads bring the ruleset into its cycle.
        watch.series(["one", "two"], 10)
        lines = {}
        for kind in KINDS:
            lines[kind] = [count for _, _, count in watch.series([kind], 10)]
            if len(lines[kind]) != len(KINDS[kind]) or not all(lines[kind]):
                raise SystemExit(f"monitor.py: a quiet reload in {kind} step(s) shows the lines {lines[kind]}")
        say("start", nft=version, kernel=os.uname().release, lines=lines, rounds=rounds, burst=burst)
        pairs = [[kind] for _ in range(rounds) for kind in ("one", "two")]
        phase(watch, "idle", pairs, lines)
        loop = [sys.executable, "-c", "while True: pass"]
        burning = [subprocess.Popen(loop) for _ in range(len(os.sched_getaffinity(0)) + 3)]
        phase(watch, "busy", pairs, lines)
        # No wait between the reloads. Every tenth one is the planted fault.
        phase(watch, "burst", [["two" if n % 10 == 9 else "one" for n in range(burst)]], lines)
        for process in burning:
            process.kill()
        planted_loss(watch)
        say("end")
    finally:
        for process in burning:
            process.kill()
        watch.process.kill()


if __name__ == "__main__":
    main(*map(int, sys.argv[1:]))
