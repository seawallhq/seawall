# Checklist: Helper: account_lock also blocks SSH key logins

Macro task: 01a289c6-dcd0-7af1-90ea-0f9c4c19b58b
Task id: test-2342
Branch: task/test-2342
Review baseline: cc5cf231b1984440f24c47e57599e648ff27bc04
Design sections for the reviewers: [seawall.md](../../designs/seawall.md) "The helper", "Closed lists" and "Check files"
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 3, `crates/checks/tests/format_tests.rs` reads the "Closed lists" bullets, step 6, shellcheck on `helper/seawall-helper`, step 10, `helper/tests/refused_input.sh`), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change), "Lessons from earlier repositories" (tests stay away from real servers and user keys)

## Goal

Make `account_lock` block every login to the account, not only password logins. Today it runs `usermod -L`, which locks the password only, so with `UsePAM yes` sshd still accepts a key login to a "locked" account (shown in the containers and on the range in TEST-2335). The step also expires the account, and the reverse restores the prior lock state and the exact prior expiry date. The `account_state` fact prints `locked` only for an account that is both password-locked and expired, so a half-locked account stays a finding of `default-account-unlocked.toml`. The modes, their word counts, the fact values (`absent`, `locked`, `unlocked`) and the exit codes 0, 1, 2 and 64 keep their meaning.

## Dependency

None open. TEST-2335, the last task that changed `helper/seawall-helper`, merged as d3b1699, where the branch started. The branch is rebased onto cc5cf23 (TEST-2338, check library), the review baseline. M1-B also changes `helper/seawall-helper`. Whichever merges second rebases (rule 6).

## Change targets

- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `fact_account_state`: after `passwd -S`, read field 8 of `getent shadow <name>` (days since 1970-01-01, or empty for never). The account is expired when the field is a decimal of 1 or more and today's day number, `$(( $(date +%s) / 86400 ))`, is equal or greater. An empty field and `0` count as not expired. `pam_unix` refuses a login for `0`, but shadow(5) says `0` can mean "never", so the fact reads `0` as "never" on purpose: it errs toward a finding. The helper comment and the `account_state` text of helper/install.md say so. The fact prints `locked` only for letter `L` and expired, `unlocked` for `L` not expired, `P` or `NP`, and `absent` as before. A failed `getent shadow`, or a field that is not empty and not all digits, or a field of more than 9 digits, exits 1 ("cannot read the expiry date"). An account with no `/etc/shadow` line makes `getent shadow` exit 2, so it exits 1 too, and the helper comment names this case. `inspect` still writes no file and starts no long-running process.
- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify), a helper function `account_expiry <name>` that sets `expiry` to field 8 of `getent shadow`, or fails on a failed read, a field that is not empty and not all digits, or a field of more than 9 digits (a date after the year 4700, which `[ -ge ]` in dash refuses as "Illegal number"). `fact_account_state`, `save_account`, `perform_account` and `restore_account` use it, so the field is read one way.
- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `save_account`: also writes the file `expire` into the saved state, one line with the prior field 8 as it was (an empty line for "never"). A failed read refuses the apply with exit 1 and the target as before, as a failed `passwd -S` does now.
- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `perform_account`: runs `usermod -L -e 1 <name>` (one shadow write for both), then checks that `passwd -S` gives `L` and field 8 is `1`. Either failing sets `why`, and `apply` restores the saved state as for every step that did not take effect.
- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `restore_account`: restores the letter as now, then the expiry: `chage -E -1 <name>` for an empty saved value, `chage -E <days> <name>` otherwise. It then checks that `passwd -S` gives the saved letter and field 8 equals the saved value exactly. A failed command or check sets `why` ("chage -E failed", "the expiry date is not <value> after the restore"). Verified in the containers (see "Test results"): `chage -E -1` leaves field 8 empty, that `chage -E <days>` writes the number as given, and that `usermod -e 1` writes `1`, with shadow 1:4.17.4 (Debian 13) and 1:4.13 (Ubuntu 24.04): checked in the containers before the code depends on it (see "Test plan").
- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify), `reverse`: before any change, besides the `status` letter, checks that `$saved/expire` exists and holds one line that is empty or all digits. Otherwise it exits 2 through `fail_reverse` with "the saved expiry date of <plan id> is not valid", like the letter check. A saved state from the helper before this change has no `expire` file (not a symlink): that helper never changed field 8, so the pre-check accepts it, and `restore_account` restores the letter, checks it, and leaves field 8 as it is. An `expire` file that is a symlink, not a regular file, or not empty and not all digits is still refused.
- [x] [helper/seawall-helper](../../../helper/seawall-helper) (modify), the header comment and the comments above the changed functions say that `account_lock` locks the password and expires the account, and what `locked` means.
- [x] [docs/designs/seawall.md](../../designs/seawall.md) (modify, rule 18), "The helper": one sentence that the saved state of `account_lock` holds the `passwd -S` letter and the prior expiry date, and that the reverse restores both exactly, "never" included. "Closed lists": the `account_state` text says that `locked` means password-locked and expired, and anything else of an existing account is `unlocked`. The `account_lock` text says that it runs `usermod -L -e 1`, so sshd refuses a key login too, and loses the `UsePAM yes` limit. Both edits keep the backticked names and the ". " and " (" around them that `design_names` in [crates/checks/tests/format_tests.rs](../../../crates/checks/tests/format_tests.rs) reads, so the format test still finds the same facts and step types. "Check files": the "Finding when" cell of the `default-account-unlocked.toml` row becomes "An account from the file's list exists and is not both password-locked and expired".
- [x] [helper/install.md](../../../helper/install.md) (modify, rule 18): the `account_lock` row of the step table: the step runs `usermod -L -e 1 <name>`, the saved prior state is the `passwd -S` letter and the prior expiry date, the reverse restores the letter as now and the expiry date with `chage -E`. The `UsePAM yes` sentence goes. The `account_state` row, or a sentence under the facts table, says when the value is `locked`.
- [x] [docs/threat-model.md](../../threat-model.md) (modify, rule 18): the limit "`account_lock` locks the password only ..." goes, or becomes the remaining limit: a session that is open when the step runs stays open.
- [x] [docs/m0-answers.md](../../m0-answers.md) (modify, rule 18): the `account_state` and `account_lock` rows of its command tables describe the helper's commands, so they get the `getent shadow` read, `usermod -L -e 1` and the `chage -E` restore. The range sentence about M0's run stays.
- [x] [docs/dependencies.md](../../dependencies.md) (modify, rule 18): the `passwd` row lists `chage` too (same package), and the commands `getent` and `date` get their packages (`libc-bin`, `coreutils`) with the versions on both distributions, read in the containers.
- [x] [helper/tests/refused_input.sh](../../../helper/tests/refused_input.sh): no change. The input rules do not change, so its cases stay right. It runs with `--on-target` in both containers as a regression check.
- [x] Section "Writing audit" of this checklist (fill during exec): `helper/install.md`, `docs/threat-model.md`, `docs/m0-answers.md` and `docs/dependencies.md` are user-facing documents, so each gets the better-writing, no-ai-slop and humanizer skills in full, in that order, with the findings and changes per skill.
- [x] Run `shellcheck helper/seawall-helper helper/tests/refused_input.sh`, `dash -n helper/seawall-helper`, `sh helper/tests/refused_input.sh`, `cargo test -p checks` (the design-names test), `scripts/check_docs.py`, then `scripts/check.sh` on a clean tree, which ends with `check.sh: PASS <sha>` with no `-dirty` and no `tool-skips=`.

## Test plan

The login checks need sshd, PAM and root, so they cannot run in `scripts/check.sh`, and the repository has no `integration` workflow yet. They run by hand in two places, and the results go under "Test results".

Containers: throwaway `debian:13` and `ubuntu:24.04` containers with systemd as PID 1 and `--privileged`, as in TEST-2335, with the helper and the rule installed by the code blocks of `helper/install.md`. The write modes run over SSH as `seawall-write` with the write key. The account `test` gets a password and a throwaway key in its own `authorized_keys`, made in the container. `sshd` runs with `UsePAM yes` (the default of both distributions). Nothing about the containers is committed.

*   First, the commands: `usermod -L -e 1 test` gives field 8 `1`. `chage -E -1 test` gives an empty field 8. `chage -E 20000 test` gives `20000`. This removes the UNVERIFIED tag.
*   Apply and reverse from "never": `test` with letter `P` and no expiry. `inspect account_state test` gives `unlocked`. `apply account_lock test p1` exits 0. Then a key login as `test` fails, a password login fails, and `account_state` gives `locked`. `reverse p1` exits 0. Then both logins succeed, `passwd -S` gives `P`, field 8 is empty, and `account_state` gives `unlocked`.
*   A prior expiry date: the same with `chage -E <today + 100> test` first. After `reverse`, field 8 is that number again.
*   A prior letter `NP` (`passwd -d test`) and `L` with no expiry: after `reverse`, the letter and field 8 are as before. The half-locked account (`L`, no expiry) gives `unlocked` before the apply.
*   The fact: `L` with field 8 `0` gives `unlocked`. `L` with a past date gives `locked`. `L` with a future date gives `unlocked`. `P` with field 8 `1` gives `unlocked`. A field 8 of `abc`, or of `9999999999` (10 digits), written with `vipw -s` on the copy, makes `inspect` exit 1.
*   The timer: `apply account_lock test p2 30` with no `confirm`: after 45 seconds the timer's reverse has restored the letter and the expiry date, and `pending` gives `none`.
*   Failures: with a wrapper at `/usr/bin/chage` (restored after) that exits 1, `reverse p3` exits 2, keeps the saved state and leaves `reverse-failed`. A saved `expire` file with `x`, or a symlink, makes `reverse` exit 2 with "the saved expiry date of p3 is not valid" before any change. With a wrapper at `/usr/sbin/usermod` that drops only the words `-e 1` and passes every other argument to the real `usermod`, `apply` exits 1, and `passwd -S` and field 8 are as before.
*   A saved state of the helper before this change: after `apply account_lock test p5` from a prior date of today + 100, put field 8 back to that date and remove `p5/expire`, as the old apply left it. `reverse p5` exits 0, `passwd -S` gives `P`, field 8 is that date, and the saved state is gone. The same from "never" (`p6`) leaves field 8 empty.
*   `helper/tests/refused_input.sh --on-target` passes in both containers.

Range: the acceptance criterion asks for both distributions of the range. The values come from the range settings file and never go into a record. Write `<range host>`, `<range user>` and `<range dir>`. The run follows [range/README.md](../../../range/README.md): `up.sh`, the tests, then `down.sh`, always. On the planted Debian 13 machine and the planted Ubuntu 24.04 machine, the account `guest` has the run's random password:

*   As `guest`, over its password login, put a key made for this run into its own `authorized_keys`, and read `chage -l guest` for the prior expiry date and `passwd -S guest` for the prior letter.
*   `apply account_lock guest <plan id>` as `seawall-write` exits 0. A key login and a password login as `guest` both fail, and `inspect account_state guest` gives `locked`.
*   `reverse <plan id>` exits 0. Both logins succeed again, `chage -l guest` gives the prior expiry date, `passwd -S guest` gives the prior letter, and `account_state` gives `unlocked`.

## Test results

Containers, 2026-12-18: throwaway `debian:13` and `ubuntu:24.04` images, pulled that day, with systemd as PID 1, `--privileged`, and `openssh-server`, `sshpass` and the packages of helper/install.md. The helper, the rule and the write key were installed with the code blocks of helper/install.md. `sshd -T` gave `usepam yes` and `passwordauthentication yes` on both. The account `test` had a password and a throwaway key, both made in the container. Nothing of the containers is committed.

*   Package versions in the containers: `passwd` 1:4.17.4-2 (Debian 13) and 1:4.13+dfsg1-4ubuntu3.2 (Ubuntu 24.04).
*   The commands, on both: `usermod -L -e 1 test` gave field 8 `1`, `chage -E -1 test` gave an empty field 8, `chage -E 20000 test` gave `20000`. This removed the UNVERIFIED tag of `restore_account`.
*   Debian 13, 71 checks, 0 failed. Ubuntu 24.04, 71 checks, 0 failed. They cover every case of "Test plan": apply and reverse from "never" (key login and password login fail after the apply and succeed after the reverse, letter `P`, field 8 empty, `account_state` `unlocked`, `locked`, `unlocked`), a prior date of today + 100 put back exactly, a prior `NP` and a prior `L` with no expiry put back exactly, the half-locked account read as `unlocked` with a working key login, the fact cases (`L` with `0` `unlocked`, `L` with a past date `locked`, `L` with today `locked`, `L` with a future date `unlocked`, `P` with `1` `unlocked`), the timer (`apply account_lock test p2 30`, after 45 seconds letter `P`, field 8 empty, `pending` `none`), and the failures (a failing `chage` wrapper: `reverse` exit 2 with "chage -E failed. The saved state stays" and the `reverse-failed` marker. An `expire` file with `x`, and a removed one: exit 2 with "the saved expiry date of p3 is not valid" and the shadow line unchanged. A `usermod` wrapper that drops `-e 1`: `apply` exit 1 with "the expiry date is not 1 after usermod -L -e 1. The state is restored", the shadow line as before and no saved state).
*   Field 8 of `abc` and of `9999999999`, written with `sed` on `/etc/shadow` (a scripted form of `vipw -s`) and put back from a copy: `inspect account_state test` exits 1 with "cannot read account_state: cannot read the expiry date". For `abc`, glibc drops the line, so `getent shadow` exits 2, the case of an account with no `/etc/shadow` line.
*   `bash helper/tests/refused_input.sh --on-target`: `refused_input: PASS 329 cases` on both. The script is a bash script, so it runs with `bash`.
*   Debian 13 has OpenSSH 10.0, whose `PerSourcePenalties` refused 127.0.0.1 after the failed logins of the test, with "kex_exchange_identification: read: Connection reset by peer". The test container got `PerSourcePenaltyExemptList 127.0.0.1,::1`. This is a test setup only, and the helper does not touch it.

Range, 2026-12-18, on `<range host>` as `<range user>` from a copy of `range/` and `helper/` in `<range dir>`, removed after the run: `up.sh` exit 0, the tests, then `down.sh` exit 0. 30 checks, 0 failed. On `debian-planted` and on `ubuntu-planted`:

*   As `guest`, over its password login, a key made for this run went into its own `authorized_keys`. The key login worked. `passwd -S guest` gave `P`, and `chage -l guest` gave "Account expires : never".
*   `apply account_lock guest t2342` as `seawall-write` exited 0. A key login and a password login as `guest` both failed, and `inspect account_state guest` gave `locked`.
*   `reverse t2342` exited 0. Both logins worked again, `chage -l guest` was the same text as before, `passwd -S guest` gave `P` again, and `account_state` gave `unlocked`.
*   `package_version` read `libc-bin` 2.41-12+deb13u6 and 2.39-0ubuntu8.13, `coreutils` 9.7-3 and 9.4-3ubuntu6.3, `passwd` 1:4.17.4-2+deb13u1 and 1:4.13+dfsg1-4ubuntu3.2, for docs/dependencies.md.
*   Code-review fixes, 2026-12-18, the same containers rebuilt from the same images with the fixed helper: Debian 13, 81 checks, 0 failed. Ubuntu 24.04, 81 checks, 0 failed. The `expire` file case "removed" became a symlink, which `reverse` refuses with exit 2 and "the saved expiry date of p3 is not valid", the shadow line unchanged. A saved state with no `expire` file (`p5` from a prior date of today + 100, `p6` from "never") reversed with exit 0: letter `P`, field 8 as before, the saved state removed. `refused_input: PASS 329 cases` on both.

## Writing audit

The audit covers the changed passages of each document. Nothing in the unchanged text of these documents was edited.

*   `helper/install.md`:
    *   better-writing: the new `account_state` paragraph had five sentences, over the limit of four, and a first sentence of about 30 words, over the concept limit of 22. Changed: the first sentence became three (`locked`, then what password-locked and expired each mean), the paragraph became two, and "so the helper errs toward a finding" became its own sentence. The `account_lock` row: no finding.
    *   no-ai-slop: detect found no pattern. The two "means" definitions read as a repeated shape, but they define two terms. Edit: no change.
    *   humanizer: no finding. The `pam_unix` and shadow(5) contrast is a real one. No change.
*   `docs/threat-model.md`: better-writing, no-ai-slop and humanizer: no finding.
*   `docs/m0-answers.md`: better-writing, no-ai-slop and humanizer: no finding.
*   `docs/dependencies.md`: better-writing, no-ai-slop and humanizer: no finding.

## Pre-review exclusions

*   An SSH session that is open when the step runs stays open. The step blocks new logins only, as `usermod -L` did before. Ending sessions is not in the Macro task.
*   No change to `crates/checks`: the values of `account_state` stay `absent`, `locked` and `unlocked`, and `account_lock` still repairs `unlocked`.
*   The check file `checks-library/default-account-unlocked.toml` exists since cc5cf23 and needs no change, because its `finding = "unlocked"` still holds: only the fact changes here.

## Code-review fixes

*   [1] [important] fixed: in helper/seawall-helper, the `account_lock` pre-check of `reverse` accepts a saved state with no `expire` file (not a symlink), and `restore_account` then restores the letter, checks it, and leaves field 8 as it is, because the helper before this change never changed it. A symlink, a non-regular file or a bad value of `expire` is still refused. The exclusion is gone from "Pre-review exclusions", "Change targets" and "Test plan" say so, and the containers ran the new cases (see "Test results").

## Contested findings

None yet.

Spec review: required

## Handoff

*   Step done: triage of diff review round 3 (rebase), finding 1 fixed in the checklist, finding 2 to followups.md.
*   Last reviewed head: c7e928c13839c3f5aa9e696eec175b3edc31db3b.
*   Next step: next runner step after the rebase round.
*   Files to read: docs/tasks/test-2342/code-review.md, docs/tasks/test-2342/spec-review.md, docs/tasks/test-2342/diff-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
