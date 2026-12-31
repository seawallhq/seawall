"""Judges the records of the experiments of .github/workflows/ci-experiments.yml, and prints one Markdown table.

table.py machines <records> <release>   experiments A and B on one release
table.py build <records> [<branch>]     experiment C

Each row with a limit is "pass", "dropped" or "not measured". A row passes only with all of its measurements, so a run
that was cut off never gives a pass. The exit code is 1 when a row was not measured, and 0 for "dropped": that is a
result too. Without a branch, the rows of experiment C that compare two trees are left out on purpose.
"""

import json
import pathlib
import statistics
import sys

PASS, DROPPED, NOT_MEASURED = "pass", "dropped", "not measured"
# The limits of the experiments. A design that needs three machines at once dies above SSH_LIMIT.
SSH_LIMIT = 15
SSH_AIM = 10
ROUNDS = 10
AT_ONCE = (1, 3, 4)
PROCESSORS = 4
RELOADS = 50
BURST = 2000
BUILD_LIMIT = 90
SAVED_LIMIT = 25
BUILDS = 2
# A test build asks for about 270 crates and 24 of them are of the workspace, so a cache without those is not warm.
WARM = 0.95


def load(path):
    path = pathlib.Path(path)
    # A step that was cut off can leave half a line.
    records = []
    for line in path.read_text(encoding="utf-8").splitlines() if path.exists() else []:
        try:
            records.append(json.loads(line))
        except ValueError:
            pass
    return records


def verdict(whole, good):
    if not whole:
        return NOT_MEASURED
    return PASS if good else DROPPED


def spread(values):
    return f"{statistics.median(values):.1f} s, slowest {max(values):.1f} s" if values else "-"


def boot_rows(records):
    """Experiment A."""
    head = next((r for r in records if r["experiment"] == "boots"), {})
    boots = [r for r in records if r["experiment"] == "boot"]
    # Another number of processors or a machine without KVM says nothing about the design.
    right = head.get("processors") == PROCESSORS and head.get("accel") == "kvm"
    rows = []
    for at_once in AT_ONCE:
        some = [r for r in boots if r["at_once"] == at_once]
        want = ROUNDS * at_once
        ssh = [r["ssh"] for r in some if "ssh" in r]
        limit = result = "-"
        if at_once == 3:
            limit = f"slowest at most {SSH_LIMIT} s"
            result = verdict(right and len(some) == want, len(ssh) == want and max(ssh) <= SSH_LIMIT)
        late = sum(value > SSH_AIM for value in ssh)
        text = f"{spread(ssh)}, {late} over {SSH_AIM} s"
        rows.append((f"A: start to SSH, {at_once} at once", f"{len(ssh)} of {want}", text, limit, result))
        running = [r["running"] for r in some if "running" in r]
        states = sorted({r["state"] + (f" ({r['failed']})" if r.get("failed") else "") for r in some if "state" in r})
        text = f"{spread(running)}; {', '.join(states) or '-'}"
        rows.append((f"A: start to the end of the boot, {at_once} at once", f"{len(running)} of {want}", text, "-", "-"))
        again = [r["restart"] for r in some if "restart" in r]
        rows.append((f"A: restart to a login, {at_once} at once", f"{len(again)} of {want}", spread(again), "-", "-"))
    want = ROUNDS * sum(AT_ONCE)
    whole = right and len(boots) == want
    for name in ("starts", "restarts"):
        errors = [r["error"] for r in boots if r.get("error", "").startswith(name[:-1] + ":")]
        # A machine that did not start has no restart, and that must not look like a pass.
        tried = len(boots) if name == "starts" else sum("ssh" in r and "running" in r for r in boots)
        text = f"{len(errors)} without an answer" + (f": {errors[0][:80]}" if errors else "")
        result = verdict(whole and (tried == want or errors), not errors)
        rows.append((f"A: {name} that hang", f"{tried} of {want}", text, "0", result))
    return rows


def monitor_rows(records):
    """Experiment B."""
    phases = {r["phase"]: r for r in records if r["experiment"] == "monitor"}
    rows = []
    for name in ("idle", "busy", "burst"):
        r = phases.get(name, {})
        want = {"one": RELOADS, "two": RELOADS}
        if name == "burst":
            want = {"one": BURST * 9 // 10, "two": BURST // 10}
        for kind, fault, text in (("one", "false", "false gaps"), ("two", "missed", "missed gaps")):
            count = r.get(kind, 0)
            # A series that lost events was not compared, so its zero says nothing. A gap that was seen still counts.
            whole = count >= want[kind] and (not r["unclear"] or r[fault])
            step = "one step" if kind == "one" else "two steps"
            result = f"{r.get(fault, '-')} {text}" + (f", {r['unclear']} reloads not compared" if r.get("unclear") else "")
            # Without a pause between the reloads, a loss is a result of its own, in the row of the lines.
            lost = name == "burst" and count >= want[kind] and not whole
            now = "-" if lost else verdict(whole, not r.get(fault))
            rows.append((f"B: reloads in {step}, {name}", f"{count}", result, "0", now))
        enough = all(r.get(kind, 0) >= want[kind] for kind in want)
        if not r:
            rows.append((f"B: lines of the monitor, {name}", "0", "-", "no silent loss", NOT_MEASURED))
            continue
        dropped = r["lines"] - r["lines_seen"]
        told = r["lost"] or r["missing_numbers"]
        text = f"{dropped} dropped, {r['missing_numbers']} numbers missing, {r['lost']} errors, {r['unknown']} other lines"
        if r["unknown"]:
            text += f" such as {r['example']!r}"
        rows.append(
            (f"B: lines of the monitor, {name}", str(r["lines"]), text, "no silent loss", verdict(enough, not dropped or told))
        )
    r = phases.get("planted-loss")
    dropped = r["lines"] - r["lines_seen"] if r else 0
    text = f"{dropped} dropped, {r['missing_numbers']} numbers missing, {r['lost']} errors" if r else "-"
    # Without a loss, the control shows nothing.
    rows.append(
        (
            "B: control, a monitor that is stopped",
            str(r["lines"] if r else 0),
            text,
            "the loss shows",
            verdict(r and dropped > 0, r and (r["lost"] or r["missing_numbers"])),
        )
    )
    return rows


def build_rows(records, branch):
    """Experiment C."""
    rows = []
    trees = {}
    for tree in ("present", "one-program") if branch else ("present",):
        some = [r for r in records if r["experiment"] == "build" and r["tree"] == tree]
        still = next((r for r in some if not r["change"]), None)
        changed = [r for r in some if r["change"]]
        asked = still.get("hits", 0) + still.get("misses", 0) if still else 0
        warm = bool(asked) and still["hits"] / asked >= WARM
        right = all(r["processors"] == PROCESSORS for r in some)
        # The change must miss the cache each time. Else an earlier build of this job wrote to it.
        missed = all(r.get("misses", 0) > 0 for r in changed)
        trees[tree] = (warm and right and missed and len(changed) == BUILDS, changed, still)
        for name, each in (("no change", [still] if still else []), ("protocol changed", changed)):
            want = 1 if name == "no change" else BUILDS
            text = "; ".join(
                f"{r['seconds']:.0f} s for {r['programs']} programs, the first after {r['first']:.0f} s, "
                f"cache {r.get('hits', '-')} hits {r.get('misses', '-')} misses {r.get('cache_errors', '-')} errors"
                for r in each
            )
            rows.append((f"C: {tree}, {name}", f"{len(each)} of {want}", text or "-", "-", "-"))
        rows.append(
            (
                f"C: {tree}, the cache is warm",
                f"{asked} requests",
                f"{still['hits'] / asked:.0%} hits without a change" if asked else "-",
                f"at least {WARM:.0%}",
                PASS if warm and right else NOT_MEASURED,
            )
        )
    if not branch:
        return rows
    whole, new, still = trees["one-program"]
    text = spread([r["seconds"] for r in new])
    good = whole and max(r["seconds"] for r in new) <= BUILD_LIMIT
    rows.append(("C: one program for each crate", f"{len(new)} of {BUILDS}", text, f"at most {BUILD_LIMIT} s", verdict(whole, good)))
    whole = whole and trees["present"][0]
    saved = 0
    if whole:
        saved = statistics.mean(r["seconds"] for r in trees["present"][1]) - statistics.mean(r["seconds"] for r in new)
    text = f"{saved:.0f} s less" if whole else "-"
    rows.append(("C: gain", f"{len(new)} of {BUILDS}", text, f"at least {SAVED_LIMIT} s", verdict(whole, saved >= SAVED_LIMIT)))
    before = trees["present"][2]
    text = f"{before['tests']} before, {still['tests']} after" if before and still else "-"
    good = before and still and still["tests"] >= before["tests"] > 0
    rows.append(("C: no test is lost", "1 of 1" if still else "0 of 1", text, "not fewer", verdict(before and still, good)))
    return rows


def show(title, notes, rows):
    lines = [f"### {title}", "", "| Measured | Runs | Result | Limit | Verdict |", "| --- | --- | --- | --- | --- |"]
    for row in rows:
        cells = (str(cell).replace("|", "/").replace("\n", " ").replace("`", "'") for cell in row)
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines + [""] + [f"{note}  " for note in notes])


def main(kind, path, name=""):
    records = load(path)
    if kind == "machines":
        # A record of another release must never fill a gap.
        records = [r for r in records if r["release"] == name]
        rows = boot_rows(records) + monitor_rows(records)
        title = f"Experiments A and B, {name}"
        notes = [
            ", ".join(f"{key} {value}" for key, value in r.items() if key not in ("experiment", "release", "phase", "lines"))
            for r in records
            if r["experiment"] in ("prepare", "boots") or r.get("phase") == "start"
        ]
    else:
        rows = build_rows(records, name)
        title = "Experiment C, the build of the tests"
        notes = [f"Trees: present{', one-program ' + name if name else '. No branch was given, so nothing is compared'}"]
        notes += sorted({f"processors {r['processors']}, {r['tree']} {r['commit']}" for r in records})
    print(show(title, notes, rows))
    return 1 if any(row[-1] == NOT_MEASURED for row in rows) else 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
