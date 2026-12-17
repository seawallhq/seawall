# Code review: TEST-2334

```json
[
  {
    "file": "docs/tasks/test-2334/egm_lite_checklist.md",
    "line": 90,
    "summary": "The business text the owner wanted removed completely is now public, and the cleanup plan in the Handoff cannot remove it. seawallhq/seawall is a PUBLIC repository, and PR 16 already includes commits 847efa7 (the full Text for Macro quote) and e14573b. GitHub keeps PR commits under refs/pull/16/head even after a squash merge and a later `git filter-repo` plus force push, so the planned rewrite after the merge does not remove them. Fix: tell the owner now that the text is already exposed. Removing it needs the branch rewritten and force-pushed before merge, the PR closed and opened again, and a GitHub Support request to purge the cached PR refs.",
    "failure_scenario": "PR 16 is pushed with 847efa7. The owner runs filter-repo on main after merge. Anyone can still fetch refs/pull/16/head, or open https://github.com/seawallhq/seawall/pull/16/commits/847efa7e45e45f189ed62a5e593f90042c7bece7, and read the demand-gate, closed-source sale and paid-feed text.",
    "severity": "important",
    "category": "security"
  },
  {
    "file": "docs/designs/seawall.md",
    "line": 45,
    "summary": "\"## Goals\" now comes right after the last paragraph of \"The Problem\" with no blank line. The hunk deleted the demand sentence and the blank lines on both sides of it. Many Markdown linters and some renderers want a blank line before an ATX heading (MD022), and the rest of the document always has one. Fix: put one blank line back between \"It does not address gap 2.\" and \"## Goals\".",
    "failure_scenario": "seawall.md at head: line 45 \"The first slice addresses gaps 1 and 3 ... It does not address gap 2.\" is followed directly by \"## Goals\". The heading breaks the document's formatting and fails markdownlint MD022, and some non-CommonMark renderers show it as paragraph text.",
    "severity": "nit"
  },
  {
    "file": "docs/tasks/test-2334/egm_lite_checklist.md",
    "line": 41,
    "summary": "The records disagree about where the removed text went. A change target says the deleted files' content is in the Macro documents \"Seawall: roadmap\" and \"Seawall: managed service\". \"Text for Macro\" says all removed text went to \"Seawall: roadmap\" only. Fix: name both Macro documents in \"Text for Macro\", or say which text went to which document.",
    "failure_scenario": "The coordinator follows \"Text for Macro\", copies everything into \"Seawall: roadmap\", and never checks \"Seawall: managed service\". The managed-service stub content (key custody, liability, plan signing) may then not be in Macro once the file is deleted.",
    "severity": "nit"
  },
  {
    "file": "docs/designs/seawall.md",
    "line": 364,
    "summary": "\"Additional Resources\" now holds no resource, only a copy of the Overview sentence \"Later slices are planned outside this repository.\" The same sentence also appears in the Alternatives entry and in AGENTS.md and README.md. Fix: list real resources here, such as docs/evidence-schema.md, docs/dagger-pilot.md and range/README.md, or write \"None.\" so the template heading stays meaningful.",
    "failure_scenario": "A reader who opens Additional Resources for related documents finds no link, only a sentence repeated from the Overview.",
    "severity": "nit"
  }
]
```

## Triage

*   [important] `docs/tasks/test-2334/egm_lite_checklist.md` line 90, business text public in the pull request commits: fix. Evidence: `gh repo view seawallhq/seawall --json visibility` gives `PUBLIC`, and `git show 847efa7:docs/tasks/test-2334/egm_lite_checklist.md` holds the "Text for Macro" section with the demand-gate, Q1 and "No demand" text quoted word for word. A `git filter-repo` of `main` after the merge does not reach `refs/pull/16/head`. The same sentences are also in `docs/designs/seawall.md` on `main` at cd5f2f2 (line 47 has the demand sentence), so the history of `main` exposes them already. The fix is a coordinator or owner decision on the history plan in "## Handoff", not a code change.
*   [nit] `docs/designs/seawall.md` line 45, no blank line before `## Goals`: follow-up. Evidence: line 45 is the last paragraph line and line 46 is `## Goals`. CommonMark lets an ATX heading interrupt a paragraph, so it still renders as a heading.
*   [nit] `docs/tasks/test-2334/egm_lite_checklist.md` line 41, records name two Macro documents in one place and one in "Text for Macro": follow-up. Evidence: change target line 29 names "Seawall: roadmap" and "Seawall: managed service", and line 45 names only "Seawall: roadmap".
*   [nit] `docs/designs/seawall.md` line 364, "Additional Resources" holds no resource: follow-up. Evidence: the section has only "Later slices are planned outside this repository.", as change target line 37 asked.

Coordinator decision on [1]: contested, accepted. The owner decided on 2026-12-17 to rewrite the history of the repository with git filter-repo after this merge, and the owner asks GitHub Support to purge the pull request refs and cached commits, refs/pull/16 included. A rewrite of this branch before the merge would not remove the text from main's history either, so it adds a review round and changes nothing that the purge does not cover. Nits [2] to [4] go to followups.md in a later task. Accepted by: coordinator

Blocking issues: none
