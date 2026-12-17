# Spec review: TEST-2314

## Round 1

[✅ LGTM]

[P2] SECURITY.md and the "Deferred empirical tests" item disagree on the interim channel. The deferred test says that until private vulnerability reporting is enabled "an agent in this repository reports a flaw to the owner directly, as rule 19 says". But this checklist changes rule 19 to "Report it to the owner as SECURITY.md says", and the planned SECURITY.md names only the "Report a vulnerability" button (absent today, because the repository is private and the endpoint returns 404) plus the edge-case fallback of a public issue that asks for a private contact. So after this change, no document holds "report to the owner directly". Today every reader sees no button, so the fallback is the real path. Fix: in SECURITY.md, say that the button is not available yet and arrives when the repository becomes public, and that until then the reporter uses the fallback (an issue with no detail that asks for a private contact). Then reword the deferred-test sentence to "as SECURITY.md says" so the checklist, rule 19 and SECURITY.md name the same interim path.

[P2] CONTRIBUTING.md: "Every change follows the process in AGENTS.md: it starts from a task, goes through the reviews, and merges only with scripts/merge.sh". An outside contributor cannot create a Macro task or run scripts/merge.sh, which is the owner's merge step. As planned, the file gives the license terms but no first step for a person outside the owner's workflow. Fix: add one sentence that says how an outside contributor starts, for example by opening an issue that describes the change, after which the owner creates the task and merges the result. Alternatively, state that the repository does not take outside pull requests yet.

[P3] README.md "State of the project": "nothing runs yet". The baseline already has a Cargo workspace with crates/evidence from M0-A, and that code builds and its tests run. Fix: say "the tool does nothing yet" or "no part of the tool works yet", so the sentence does not contradict the workspace that check.sh builds and tests.

### Triage

*   [1] [P2] PROPOSE FIX: the interim reporting channel differed between the checklist, rule 19 and the planned `SECURITY.md`. The fix is trivial and clearly right, so it goes into the checklist instead of `followups.md`: the `SECURITY.md` change target now says that the "Report a vulnerability" button is not available yet and arrives when the repository becomes public, and that until then the reporter opens a public issue that asks for a private contact and holds no detail of the flaw. The deferred empirical test now says "as `SECURITY.md` says".
*   [2] [P2] PROPOSE FIX: the planned `CONTRIBUTING.md` gave no first step to an outside contributor, who cannot create a Macro task or run `scripts/merge.sh`. The fix is trivial and clearly right, so it goes into the checklist: the `CONTRIBUTING.md` change target now says that an outside contributor starts by opening an issue that describes the change, after which the owner creates the task and merges the result.
*   [3] [P3] PROPOSE FIX: "nothing runs yet" contradicts the Cargo workspace from M0-A, which builds and runs its tests. The fix is trivial and clearly right, so it goes into the checklist: the README.md "State of the project" item now says "the tool does nothing yet".

Final verdict: LGTM
