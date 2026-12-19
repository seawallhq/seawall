# Code review of TEST-2354

Note: the `code-review` skill (`code-review medium 43`) ran forked and returned no text. The output below comes from its instructions, run again at level medium on pull request #43 and its head by the agent that runs the code review. The instructions forbid subagents for the finder angles, so all four angles ran in that one agent. The output held no local absolute paths, so no path was replaced and no backticks were added.

Reviewed head: 82d3544afb6d62c60e26c83139708167aadf432f

```json
[
  {
    "file": "README.md",
    "line": 57,
    "summary": "AGENTS.md still says the check library comes \"after M2 closes\", while this PR declares M2 complete and drops those words from README.md line 57 and llms.txt. The README sentence was edited, but the same sentence in AGENTS.md line 3 was left as it was. Fix: remove \", after M2 closes\" from AGENTS.md line 3 too.",
    "failure_scenario": "Rule broken: AGENTS.md line 285, \"A task that changes behavior updates, in the same pull request, every document that describes it. These documents include the design document, `README.md`, this file, runbooks and skills.\" After the merge, README.md and llms.txt say M2 is complete, while AGENTS.md, which every agent reads first, still describes M2 closing as a future event.",
    "severity": "nit"
  },
  {
    "file": "range/README.md",
    "line": 93,
    "summary": "The new paragraph on secrets lists `read_key`, `write_key`, `<name>.host_key` and \"the guest password\" as what `<dir>/run/` holds, but it does not name the files that carry copies of them. range/up.sh writes the password to `guest_password` (line 250) and `<name>.provision.env` (line 290), and embeds the private host key and the provision env in `<name>.user-data` (lines 305 and 310), which is copied into `<name>.seed.img`. Fix: name `guest_password`, `<name>.provision.env`, `<name>.user-data` and `<name>.seed.img` in the paragraph.",
    "failure_scenario": "A person copies or shares parts of `run/` to debug a failed provision and leaves out only the files the README names as secrets. `<name>.user-data` or `<name>.seed.img` then leaks the private host key of a machine, and `<name>.provision.env` the guest password.",
    "severity": "nit",
    "category": "security"
  }
]
```

## Triage

### Finding 1: README.md:57, AGENTS.md line 3 still says "after M2 closes" (nit): fix

Decision: fix. The finding is a nit, and the fix is trivial, so it is marked to fix and not in `followups.md`.

Evidence: the finding holds against the code at this head.

* README.md line 57 now reads "The check library comes first:", and llms.txt says M2 is complete. AGENTS.md line 3 still reads "The check library comes first, after M2 closes:".
* AGENTS.md line 285 names "this file" among the documents that a change updates in the same pull request. The purpose of this pull request is to close M2 documentation drift, so the stale phrase is in scope.

Fix to make: delete ", after M2 closes" from AGENTS.md line 3, so that it matches README.md line 57.

### Finding 2: range/README.md:93, the list of secrets in `<dir>/run/` is incomplete (nit, security): fix

Decision: fix. The finding is a nit, and the fix is one sentence, so it is marked to fix. The same gap is already in `followups.md` as a P3 item from diff review round 1; fixing it here closes that item, and the item is removed from `followups.md` with the fix.

Evidence: the finding holds against the code at this head.

* range/up.sh line 250 writes the guest password to `$run/guest_password`, and lines 278 to 293 write it as `SEAWALL_GUEST_PASSWORD` to `$run/<name>.provision.env`.
* range/up.sh line 305 copies the private host key into `$run/<name>.user-data`, and line 310 embeds `provision.env` in it as base64. Line 326 copies `user-data` into `$run/<name>.seed.img`.
* The paragraph names only `read_key`, `write_key`, `<name>.host_key` and "the guest password", with no file for the password.

Fix to make: name `guest_password`, `<name>.provision.env`, `<name>.user-data` and `<name>.seed.img` in the paragraph on secrets in range/README.md.

Blocking issues: none
