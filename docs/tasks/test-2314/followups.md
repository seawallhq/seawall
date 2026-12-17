# Follow-ups: TEST-2314

*   [P3] From diff review round 1: `SECURITY.md` "Report a flaw privately" names the "Report a vulnerability" button first, and the next paragraph says that the button is not available yet. Fix: put the current path first (until the repository is public, open a public issue that asks for a private contact, with no detail of the flaw), then the button as the path once the repository is public.
*   [P3] From diff review round 1: while the repository is private, only collaborators can open an issue, so the fallback in `SECURITY.md` reaches only people who already have access. Fix: add "while the repository is private, tell the owner directly".
*   [nit] From the code review: while the repository is private, an outside contributor cannot open the issue that `CONTRIBUTING.md` line 13 names as the first step. Fix: say that outside proposals open once the repository is public, or name a direct contact until then.
