# Code review: TEST-2322

> Note: the `code-review` skill ran forked and returned no text to the caller. The forked run did finish its review, and the output below is copied verbatim from that run's transcript, for pull request #11 at head `2bfa171cc98e4278d46ae360946d30288a74c800`. The forked run's instructions named high effort rather than medium, ran every finder angle in that one agent and started no subagents, and its output keeps three nits. The output has no local absolute paths, so no path was replaced and no backticks were added.

The diff was read in full from `gh pr diff 11`, at head `2bfa171cc98e4278d46ae360946d30288a74c800`.

```json
[
  {
    "file": ".gitleaksignore",
    "line": 3,
    "summary": "The gitleaks step will fail on this branch after any rebase. The one ignore entry is pinned to commit `bbcef8c0cd...`, and a rebase under rule 6 gives that records commit a new sha. `gitleaks git --log-opts=HEAD` then reports the same `generic-api-key` finding in `docs/tasks/test-2322/egm_lite_checklist.md` under the new commit, and the entry no longer matches it. Fix: allowlist the finding in a way that survives a rebase, such as a path or regex allowlist in `.gitleaks.toml` for that checklist line or for the cipher name. Or reword the history so that no commit holds the matching text.",
    "failure_scenario": "`origin/main` moves → the builder runs `scripts/rebase-clean.sh test-2322` → the rebased commit has a new sha → `check.sh: FAIL gitleaks` → `rebase-clean: CHECK-FAIL gitleaks`. The pre-push hook then refuses every push of the rebased branch.",
    "severity": "important"
  },
  {
    "file": ".gitleaks.toml",
    "line": 10,
    "summary": "Gitleaks silently skips any tracked file under a folder named `target/`, at any depth. The global allowlist pattern `(^|/)target/` matches every path that has a `target/` segment, not only the Cargo build folder at the root. This project's own domain word is \"target\", so a folder such as `crates/gateway/src/target/` or `docs/target/` is a plausible future path. Fix: anchor the pattern to the root build folder (`^target/`), and check that the path form gitleaks reports in `dir` mode matches it.",
    "failure_scenario": "A later task adds `crates/gateway/src/target/mod.rs` with a hard-coded key → `gitleaks git` and `gitleaks dir` both skip the file → `check.sh: PASS` and the secret is merged.",
    "severity": "nit",
    "category": "security"
  },
  {
    "file": "crates/gateway/src/scope.rs",
    "line": 32,
    "summary": "The comment on `HOST_KEY_TYPE` says `ssh-ed25519` is the only host-key type the client negotiates, but that is not true. `read::call` builds `client::Config { inactivity_timeout, ..Default::default() }`, which keeps russh's default host-key list (ECDSA and RSA as well as Ed25519). The `Certificate` arm in `read.rs` makes the same claim (\"The client sends no certificate types\"), and the default config does not guarantee it either. Fix: set `preferred.key` to Ed25519 only in the client config, or correct both comments.",
    "failure_scenario": "A target with no Ed25519 host key offers ECDSA → the handshake goes ahead with ECDSA → the gateway records a `host_key_mismatch` refusal with an ECDSA fingerprint. A key-algorithm mismatch would be the accurate result.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/main.rs",
    "line": 547,
    "summary": "A full `scope_check` (no `target`) has no limit on its total time. It checks every target of a scope file of up to 1 MiB one after the other, and each target can take up to 30 seconds. The connection thread and one of the caller's 4 slots stay busy the whole time, and the client gets no response until the end. Fix: cap the number of targets or the total time of a request, or document the bound.",
    "failure_scenario": "A scope file with 500 unreachable targets → one `{\"op\":\"scope_check\"}` blocks for about 500 × 10–30 s (hours). An operator who sends 4 of these uses up all of their slots.",
    "severity": "nit"
  },
  {
    "file": "crates/gateway/src/read.rs",
    "line": 300,
    "summary": "A call can report `unreachable` even though the helper already returned its exit status and output. `run` collects output until `channel.wait()` returns `None`, which only happens when the channel closes. A server that sends `exit-status` and EOF but never closes the channel makes the call wait for the 30-second `CALL_TIMEOUT`. Fix: stop reading once both EOF and `ExitStatus` have arrived.",
    "failure_scenario": "The target's sshd sends the exit status and EOF but holds the channel open → after 30 s the gateway records `check_failed` with reason `unreachable` instead of the helper's real result.",
    "severity": "nit"
  }
]
```

## Triage

*   [1] [important] .gitleaksignore:3, the ignore entry is pinned to commit `bbcef8c`: FIX. Confirmed: in `gitleaks git` mode the fingerprint is `<commit>:<file>:<rule>:<line>`, and the entry names `bbcef8c0cd6363b81c0bd4ca4625538b60ee5830`. Line 18 of the checklist in that commit still holds the cipher name (`git show bbcef8c:docs/tasks/test-2322/egm_lite_checklist.md`), and `scripts/check.sh` line 74 scans every commit that HEAD reaches. A rebase under AGENTS.md rule 6 rewrites that commit with a new sha, so the entry stops matching, the gitleaks step fails, and `scripts/rebase-clean.sh` ends with `CHECK-FAIL gitleaks`. Fix: replace the fingerprint entry with an allowlist in `.gitleaks.toml` that does not depend on the commit, such as an `[[allowlists]]` entry with `targetRules = ["generic-api-key"]` and a path or regex that matches only the cipher name in `docs/tasks/test-2322/egm_lite_checklist.md`, then drop the line from `.gitleaksignore` (or the file). Update the gitleaks sentence of AGENTS.md "Build and test" step 5 to match (rule 18). Check that `scripts/check.sh` passes and that `scripts/tests/test_check_gitleaks.sh` still finds a real secret. The fix changes files outside the records folder, so it gets the fix-diff round of AGENTS.md rule 16.
*   [2] [nit] [security] .gitleaks.toml:10, `(^|/)target/` matches a `target/` folder at any depth: FOLLOW-UP. `followups.md` already holds this item from diff review round 2 ([P3], "Anchor it to `^target/`"). The fix is not trivial: the path form that `gitleaks dir` reports must be checked against the anchored pattern first.
*   [3] [nit] crates/gateway/src/scope.rs:32, the comment says the client negotiates only `ssh-ed25519`: FOLLOW-UP. `read::call` builds `client::Config { inactivity_timeout, ..Default::default() }` (crates/gateway/src/read.rs:246), so the host-key list is russh's default, which starts with Ed25519 but is not limited to it. A target with no Ed25519 host key still ends as a `host_key_mismatch` refusal, so no wrong target is accepted. Written to `followups.md`.
*   [4] [nit] crates/gateway/src/main.rs:547, a full `scope_check` has no total time bound: FOLLOW-UP. The checklist's "Pre-review exclusions" leave out a limit on the number of targets and parallel checks. Written to `followups.md`.
*   [5] [nit] crates/gateway/src/read.rs:300, a channel that never closes waits for the 30-second timeout: FOLLOW-UP. `followups.md` already holds this item from diff review round 2 ([P3]).

Blocking issues: none
