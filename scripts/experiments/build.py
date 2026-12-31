"""Experiment C of .github/workflows/ci-experiments.yml: how long do all test programs take to build after a small change of
crates/protocol?

build.py <folder> [<branch>]

It runs in the root of a clone without changes. It builds the checked-out commit, and with <branch> also
origin/<branch>, in which each crate has one test program. Both use the same folder, because sccache takes the path of
the folder into its key. Each build starts with an empty target folder and the shared cache, like a job of ci.yml. The
time is that of the test programs alone: helper-build comes before it.

Of each tree, the first build has no change. It shows whether the cache is warm, and its test programs give the number
of tests. Then the trees take turns with the change, ROUNDS times. The records go to <folder>/records.jsonl, and
table.py judges them. The clone ends as it began, without its target folder.
"""

import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

ROUNDS = 2
CHANGE = "\n/// A change of the experiment.\npub fn experiment_marker() -> u8 {\n    1\n}\n"
CHANGED = pathlib.Path("crates/protocol/src/lib.rs")


def run(*command, **more):
    return subprocess.run(command, check=True, **more)


def output(*command):
    return run(*command, stdout=subprocess.PIPE, text=True).stdout.strip()


def cache():
    """The hits, the misses and the errors of sccache for Rust since the last reset, or nothing without sccache."""
    if os.environ.get("RUSTC_WRAPPER") != "sccache":
        return {}
    text = output("sccache", "--show-stats", "--stats-format=json")
    try:
        stats = json.loads(text)["stats"]
        count = lambda name: sum(n for kind, n in stats[name]["counts"].items() if kind.startswith("Rust"))
        return {"hits": count("cache_hits"), "misses": count("cache_misses"), "cache_errors": count("cache_errors")}
    except (ValueError, KeyError, TypeError, AttributeError):
        # The time still counts, and table.py passes nothing without these numbers.
        print(f"build.py: the statistics of sccache have another form: {text[:2000]}", flush=True)
        return {}


def build():
    """Builds every test program, and gives the seconds, the seconds until the first one, and their paths."""
    start = time.monotonic()
    first = None
    programs = []
    command = ["cargo", "test", "--workspace", "--locked", "--no-run", "--message-format=json-render-diagnostics"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        for line in process.stdout:
            message = json.loads(line) if line.startswith("{") else {}
            if message.get("executable") and message["profile"]["test"]:
                first = first or time.monotonic() - start
                programs.append(message["executable"])
    if process.returncode != 0:
        raise SystemExit(f"build.py: cargo test --no-run exited with {process.returncode}")
    return round(time.monotonic() - start, 1), round(first or 0, 1), programs


def tests(programs):
    """How many tests the programs have. No test runs."""
    return sum(len(re.findall(r": test$", output(program, "--list"), re.MULTILINE)) for program in programs)


def measure(folder, tree, commit, change):
    run("git", "checkout", "-q", "--force", "--detach", commit)
    shutil.rmtree("target", ignore_errors=True)
    if change:
        with open(CHANGED, "a", encoding="utf-8") as source:
            source.write(CHANGE)
    run("cargo", "run", "--locked", "-q", "-p", "xtask", "--", "helper-build")
    if os.environ.get("RUSTC_WRAPPER") == "sccache":
        run("sccache", "--zero-stats", stdout=subprocess.DEVNULL)
    seconds, first, programs = build()
    values = {"experiment": "build", "tree": tree, "commit": commit, "change": change, "seconds": seconds}
    values |= {"first": first, "programs": len(programs), "processors": os.cpu_count(), **cache()}
    if not change:
        values["tests"] = tests(programs)
    line = json.dumps(values)
    print(line, flush=True)
    with open(folder / "records.jsonl", "a", encoding="utf-8") as out:
        out.write(line + "\n")


def main(folder, branch=""):
    folder = pathlib.Path(folder).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    if output("git", "status", "--porcelain"):
        raise SystemExit("build.py: the clone has changes")
    head = output("git", "rev-parse", "HEAD")
    trees = {"present": head}
    if branch:
        trees["one-program"] = output("git", "rev-parse", "--verify", f"refs/remotes/origin/{branch}^{{commit}}")
    try:
        run("cargo", "fetch", "--locked")
        for change in [False] + [True] * ROUNDS:
            for tree, commit in trees.items():
                measure(folder, tree, commit, change)
    finally:
        run("git", "checkout", "-q", "--force", "--detach", head)
        shutil.rmtree("target", ignore_errors=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
