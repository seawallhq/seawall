# Diff review: TEST-2314

## Round 1

Reviewed head: ad6a5cc99944a068ca03412a325bf6b4f8284772

[✅ LGTM]

Checked: README.md "What the tool claims" reproduces the Claim and Limit columns of the design's Goals table for G1 to G5 word for word, the design size, and the "What the tool claims" sentence. "What the tool does not claim" lists all nine Non-Goals (with "in this slice" made "in the first slice") and the gap 2 sentence from "The Problem". "State of the project" matches Milestones (M0 Foundations, demand gate before M1). Every link resolves. AGENTS.md rule 19 now links [SECURITY.md](SECURITY.md) and changes nothing else. SECURITY.md and CONTRIBUTING.md hold the content that the checklist asks for, and they are consistent with AGENTS.md rules 1, 8, 11 and 19 and with section 5 of LICENSE. scripts/check_docs.py passes on the five files, and scripts/check.sh ends with PASS at ad6a5cc99944a068ca03412a325bf6b4f8284772. The one [⏳ ACK] (the private-reporting setting) is under "Deferred empirical tests" with its test, and SECURITY.md covers the fallback for it.

[P3] SECURITY.md lines 5-9: the section "Report a flaw privately" first tells the reader to use the "Report a vulnerability" button. The next paragraph then says that the button is not available yet. A reporter who acts on the first paragraph looks for a button that is not there. Fix: put the current path first ("Until the repository is public, open a public issue that asks for a private contact, with no detail of the flaw"), then the button as the path once the repository is public.

[P3] SECURITY.md line 9: while the repository is private, only collaborators can open an issue. So until it becomes public, the fallback works only for people who already have access. Fix: none needed now. Optionally add "while the repository is private, tell the owner directly".

### Triage

*   [1] [P3] PROPOSE FIX: `SECURITY.md` lines 7-9 name the "Report a vulnerability" button first, and only the next paragraph says that the button is not available yet. Putting the current path (a public issue that asks for a private contact, with no detail of the flaw) first is a wording change. The round passed and rule 5 forbids a change after the reviewed head in this step, so the fix goes to `followups.md`.
*   [2] [P3] PROPOSE FIX: while the repository is private, only collaborators can open an issue, so the fallback in `SECURITY.md` line 9 reaches only people who already have access. The reviewer marks the fix optional. It goes to `followups.md`: add "while the repository is private, tell the owner directly".

Final verdict: LGTM
