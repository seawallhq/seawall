#!/usr/bin/env python3
"""Say which legs of the range the records of past runs would have left out. A person runs it.

Usage: scripts/range_records.py [--days N]

Each leg of the workflow integration leaves a record: an artifact whose name has the leg, the attempt and the
digest of everything that the leg used (AGENTS.md, "The record of a leg"). No leg was left out because of one. This
script asks what a rule would have done that leaves out a leg when a leg with the same digest passed on main before.
It prints, in this order:

*   Each leg that such a rule would have left out and that failed. A flaky failure is there as well as a real one: the
    line says how often the same digest passed and failed on main.
*   Each leg that failed and that the script cannot judge, because it has no digest or more than one.
*   How many other legs failed. Their digest had not passed on main before, in the days that the script read. An older
    pass does not show, so ask for more days to look further back.
*   What the rule would have saved, and the legs that it would have left out in each run.

It reads GitHub with gh, in the repository of the current clone, and changes nothing. The result and the times of a leg
come from the jobs of GitHub, not from the record. A proof is a leg that passed in a run of the merge queue, or in a
daily run, on a commit that is on origin/main, so run "git fetch origin main" first. A pull request can write any
record, so its legs are never a proof. The report calls the digest of each leg that is not from main "unverified".

The exit code is 0 when the report is whole, also when it lists failures, and 1 when GitHub or git gave no answer.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

# daily.yml calls integration.yml, so its runs have the undivided legs.
WORKFLOWS = ("integration.yml", "daily.yml")
JOB = re.compile(r"(?:integration / )?range \(([a-z0-9-]+)\)")
ARTIFACT = re.compile(r"range-record-([a-z0-9-]+)-([0-9]+)-([0-9a-f]{64})")
QUEUE = re.compile(r"gh-readonly-queue/main/pr-[0-9]+-[0-9a-f]{40}")
FAILED = ("failure", "timed_out", "startup_failure")
# GitHub shows a job at its time limit as cancelled. The shortest limit of a leg is 64 minutes.
LIMIT_MINUTES = 55
NOT_MAIN = "not a run on main"


class Stop(Exception):
    """GitHub or git gave no answer."""


@dataclass
class Leg:
    """One leg of one attempt of a run."""

    run: int
    event: str
    commit: str
    trusted: bool
    attempt: int
    name: str
    result: str
    created: dt.datetime
    started: dt.datetime
    ended: dt.datetime
    digests: list[str] = field(default_factory=list)
    proof: Leg | None = None

    @property
    def digest(self) -> str | None:
        return self.digests[0] if len(self.digests) == 1 else None

    @property
    def minutes(self) -> float:
        return max((self.ended - self.started).total_seconds() / 60, 0)

    @property
    def failed(self) -> bool:
        return self.result in FAILED or (self.result == "cancelled" and self.minutes >= LIMIT_MINUTES)


def time_of(text: str) -> dt.datetime:
    return dt.datetime.fromisoformat(text)


def gh(path: str, key: str) -> list[dict]:
    """Every entry of a list of GitHub, from all pages. A list that is not whole is an error."""
    done = subprocess.run(
        ["gh", "api", "--paginate", "--slurp", f"repos/{{owner}}/{{repo}}/actions/{path}"],
        capture_output=True,
        text=True,
    )
    if done.returncode != 0:
        raise Stop(f"gh api {path}: {done.stderr.strip()}")
    pages = json.loads(done.stdout)
    found = [entry for page in pages for entry in page[key]]
    if not pages or len(found) < pages[0]["total_count"]:
        raise Stop(f"gh api {path}: GitHub gave {len(found)} entries and not all of them")
    return found


def check_main() -> None:
    """Without origin/main, git cannot say which commit is on main, and no leg would be a proof."""
    done = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", "origin/main^{commit}"], capture_output=True, text=True
    )
    if done.returncode != 0:
        raise Stop(f"git finds no origin/main, run: git fetch origin main {done.stderr.strip()}".rstrip())


def why_no_proof(run: dict, workflow: str) -> str | None:
    """Why the legs of the run prove nothing, or None when they can."""
    if run["path"] != f".github/workflows/{workflow}":
        return "another workflow file"
    if run["head_repository"] is None or run["head_repository"]["full_name"] != run["repository"]["full_name"]:
        return "a fork"
    queue = run["event"] == "merge_group" and QUEUE.fullmatch(run["head_branch"] or "")
    main = run["event"] in ("push", "schedule", "workflow_dispatch") and run["head_branch"] == "main"
    if not queue and not main:
        return NOT_MAIN
    # An entry of the queue that did not merge ran code that main never had.
    done = subprocess.run(
        ["git", "merge-base", "--is-ancestor", run["head_sha"], "origin/main"], capture_output=True, text=True
    )
    if done.returncode == 0:
        return None
    if done.returncode == 1:
        return "the commit is not on origin/main"
    # An entry of the queue that did not merge is normally not in the clone. Neither is a merge after the last fetch.
    if done.returncode == 128:
        return "the commit is not in this clone"
    raise Stop(f"git merge-base: exit code {done.returncode}: {done.stderr.strip()}")


def legs_of(run: dict, workflow: str) -> tuple[list[Leg], str | None]:
    """The legs of every attempt of the run, and why they prove nothing."""
    reason = why_no_proof(run, workflow)
    jobs = gh(f"runs/{run['id']}/jobs?filter=all&per_page=100", "jobs")
    legs: dict[tuple[str, str], Leg] = {}
    # A rerun of the failed jobs lists the others again, with their old times. Only the first entry is a real one.
    for job in sorted(jobs, key=lambda job: job["run_attempt"]):
        name = JOB.fullmatch(job["name"])
        if not name or not job["started_at"] or not job["completed_at"] or job["conclusion"] == "skipped":
            continue
        legs.setdefault(
            (name[1], job["started_at"]),
            Leg(
                run=run["id"],
                event=run["event"],
                commit=run["head_sha"],
                trusted=reason is None,
                attempt=job["run_attempt"],
                name=name[1],
                result=job["conclusion"],
                created=time_of(job["created_at"]),
                started=time_of(job["started_at"]),
                ended=time_of(job["completed_at"]),
            ),
        )
    if legs:
        for artifact in gh(f"runs/{run['id']}/artifacts?per_page=100", "artifacts"):
            if match := ARTIFACT.fullmatch(artifact["name"]):
                for leg in legs.values():
                    if (leg.name, str(leg.attempt)) == (match[1], match[2]) and match[3] not in leg.digests:
                        leg.digests.append(match[3])
    return list(legs.values()), reason


def find_proofs(legs: list[Leg]) -> None:
    """Gives each leg the newest leg with the same digest that had passed on main when GitHub created it."""
    proofs = defaultdict(list)
    for leg in legs:
        if leg.trusted and leg.result == "success" and leg.digest:
            proofs[leg.digest].append(leg)
    for leg in legs:
        before = [proof for proof in proofs.get(leg.digest or "", []) if proof.ended <= leg.created]
        leg.proof = max(before, key=lambda proof: proof.ended, default=None)


def wall_saved(legs: list[Leg]) -> float:
    """The minutes by which the last leg of an attempt ends earlier without the legs that have a proof."""
    start = min(leg.created for leg in legs)
    left = max((leg.ended for leg in legs if not leg.proof), default=start)
    return (max(leg.ended for leg in legs) - left).total_seconds() / 60


def line_of(leg: Leg) -> str:
    end = leg.result if leg.result != "cancelled" else "cancelled, perhaps at its time limit"
    return (
        f"{leg.started:%Y-%m-%d %H:%M} {leg.event} run {leg.run} attempt {leg.attempt} "
        f"{leg.name}: {end} after {leg.minutes:.0f} min{'' if leg.trusted else ', unverified'}"
    )


def report(legs: list[Leg], notes: Counter[str]) -> list[str]:
    legs = sorted(legs, key=lambda leg: (leg.started, leg.name))
    out = []
    ends: dict[str, Counter[str]] = defaultdict(Counter)
    for leg in legs:
        # Anyone can give a leg of a pull request any digest, so it does not count.
        if leg.trusted and leg.digest:
            ends[leg.digest]["failed" if leg.failed else leg.result] += 1

    wrong = [leg for leg in legs if leg.proof and leg.failed]
    out.append(f"WOULD HAVE BEEN SKIPPED, BUT FAILED: {len(wrong)}")
    for leg in wrong:
        proof, count = leg.proof, ends[leg.digest]
        age = (leg.created - proof.ended).total_seconds() / 3600
        out += [
            f"  {line_of(leg)}",
            f"    proof: {proof.event} run {proof.run} on {proof.commit}, {age:.1f} hours older",
            f"    the same digest on main: {count['success']} passed, {count['failed']} failed",
            # A pull request writes what is in the artifact, so it goes to a new folder outside the clone.
            f"    record: gh run download {leg.run} -n range-record-{leg.name}-{leg.attempt}-{leg.digest}"
            ' -D "$(mktemp -d)"',
            f"    log: gh run view {leg.run} --attempt {leg.attempt} --log-failed",
        ]
    unknown = [leg for leg in legs if leg.failed and not leg.digest]
    out.append(f"FAILED, AND NOT JUDGED: {len(unknown)}")
    for leg in unknown:
        out.append(f"  {line_of(leg)}, {'more than one digest' if leg.digests else 'no record'}")
    others = sum(1 for leg in legs if leg.failed and leg.digest and not leg.proof)
    out.append(f"Failed legs with a digest that had not passed on main before, in the days that were read: {others}")
    cut = sum(1 for leg in legs if leg.result == "cancelled" and not leg.failed)
    out.append(f"Legs that GitHub cancelled, which leave no record: {cut}")

    out += ["", "WHAT IT WOULD HAVE SAVED"]
    runs = defaultdict(list)
    for leg in legs:
        runs[leg.run, leg.attempt].append(leg)
    for event in sorted({leg.event for leg in legs}):
        some = [group for group in runs.values() if group[0].event == event]
        skipped = [leg for group in some for leg in group if leg.proof]
        whole = sum(1 for group in some if all(leg.proof for leg in group))
        out.append(
            f"  {event}: {len(skipped)} of {sum(map(len, some))} legs, "
            f"{sum(leg.minutes for leg in skipped):.0f} of {sum(leg.minutes for g in some for leg in g):.0f} runner minutes, "
            f"{sum(map(wall_saved, some)):.0f} minutes of wall time in {len(some)} runs, no leg at all in {whole}"
        )
    out += ["", "THE LEGS BY NAME"]
    for name in sorted({leg.name for leg in legs}):
        some = [leg for leg in legs if leg.name == name]
        skipped = [leg for leg in some if leg.proof]
        out.append(f"  {name}: {len(skipped)} of {len(some)}, {sum(leg.minutes for leg in skipped):.0f} runner minutes")
    out += ["", "THE RUNS WITH A LEG THAT WOULD HAVE BEEN SKIPPED"]
    for (run, attempt), group in runs.items():
        skipped = [leg for leg in group if leg.proof]
        if skipped:
            out.append(
                f"  {group[0].event} run {run} attempt {attempt}: {', '.join(leg.name for leg in skipped)}: "
                f"{sum(leg.minutes for leg in skipped):.0f} runner minutes, {wall_saved(group):.0f} of wall time"
            )

    out += ["", "WHAT THE REPORT IS BUILT ON"]
    out.append(f"  {len(legs)} legs, {sum(1 for leg in legs if leg.digest)} with a digest")
    proving = {leg.run for leg in legs if leg.trusted and leg.result == "success" and leg.digest}
    out.append(f"  {len(proving)} runs on main with a leg that is a proof")
    out += [f"  runs, {note}: {count}" for note, count in sorted(notes.items())]
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Say which legs of the range the records would have left out.")
    parser.add_argument("--days", type=int, default=14, help="how many days back, 14 by default")
    days = parser.parse_args().days
    if days < 1:
        parser.error("--days needs a number above 0")
    check_main()
    today = dt.datetime.now(dt.timezone.utc).date()
    notes: Counter[str] = Counter()
    legs: list[Leg] = []
    with ThreadPoolExecutor(8) as pool:
        # GitHub gives at most 1,000 runs for one question, so the script asks for each day alone.
        asked = [(workflow, today - dt.timedelta(back)) for back in range(days + 1) for workflow in WORKFLOWS]
        lists = pool.map(
            lambda ask: gh(f"workflows/{ask[0]}/runs?created={ask[1]}..{ask[1]}&per_page=100", "workflow_runs"), asked
        )
        runs = []
        for (workflow, _), found in zip(asked, lists):
            for run in found:
                if run["status"] == "completed":
                    runs.append((run, workflow))
                else:
                    notes["not ended yet"] += 1
        for found, reason in pool.map(lambda pair: legs_of(*pair), runs):
            legs += found
            if found and reason and reason != NOT_MAIN:
                notes[f"their legs are no proof: {reason}"] += 1
    if not legs:
        print("no leg of the range ran in this time")
        return 0
    find_proofs(legs)
    print("\n".join(report(legs, notes)))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Stop, OSError, KeyError, ValueError) as error:
        print(f"range_records.py: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)
