# Spec review: TEST-2325

## Round 1

[P1] Change targets, range run step 5, first bullet (`apply ssh_disable_password_login m0ssh` on the planted machines): the step cannot take effect on `debian-planted` or `ubuntu-planted`, so the run stops there and the M0 pass condition ("the helper's four modes work on both distributions") does not hold. The planted weakness is `PasswordAuthentication yes` in `/etc/ssh/sshd_config.d/00-seawall-range.conf` (`range/provision.sh` line 86, `range/README.md` "What is planted where"). The helper writes `/etc/ssh/sshd_config.d/00-seawall.conf` (`helper/seawall-helper` line 36). sshd keeps the first value it reads, and `Include /etc/ssh/sshd_config.d/*.conf` loads the drop-ins in byte order: `-` (0x2D) sorts before `.` (0x2E), so `00-seawall-range.conf` comes before `00-seawall.conf` (`LC_ALL=C sort` confirms it). After the write, `ssh_password_login` still reads `enabled`, so `apply` restores the prior state and exits 1, as `helper/install.md` "The step types" says for a step that does not take effect. The containers of test-2319 had no such drop-in, so they never met this case, and the checklist neither foresees it nor plans a change for it. Fix: add a change target that renames the planted drop-in so that it sorts after `00-seawall.conf` and before `50-cloud-init.conf`, for example `10-seawall-range.conf`, in `range/provision.sh` (planted and clean machines both) and in `range/README.md`. Check by hand that the clean machines still read `disabled`. Alternatively, record that the helper's drop-in loses to an earlier `00-*` drop-in as a known limit in `docs/threat-model.md` and `docs/m0-answers.md`. Either way, change "No code change, apart from the key rename in `range/scope.toml`" under "Pre-review exclusions" to match.

[P2] Range run step 6: "`inspect pending; id` exits 64" does not name the account. Under `seawall-write`, which the sentence before it uses, `sudo -n` refuses `inspect` with exit 1 before the helper reads the words. Only under `seawall-read` does the helper get the three words and exit 64. Fix: say "As `seawall-read`, `inspect pending; id` exits 64 with the helper's refusal."

[P2] "Decisions the design leaves open", the smallest machine: the release binaries and `VmHWM` come from an `aarch64` Linux container on a macOS build machine. The range targets and the design's target distributions are `x86_64`. Fix: have `docs/m0-answers.md` name the architecture and the build of each figure, and say that an `x86_64` build can differ.

[P3] Range run step 3: the host-key swap test depends on the gateway reading the scope file at each `scope_check` request ("Processes on the tool's machine"). Say that the run edits the scope file in place with no restart, so that the step also shows that behavior.

### Triage

*   [1] [P1] PROPOSE FIX. Confirmed: `range/provision.sh` line 86 writes `/etc/ssh/sshd_config.d/00-seawall-range.conf`, `helper/seawall-helper` line 36 writes `00-seawall.conf`, and `LC_ALL=C sort` puts `00-seawall-range.conf` first, so the planted `PasswordAuthentication yes` wins over the helper's drop-in. The checklist gets a change target that renames the range drop-in to `10-seawall-range.conf` in `range/provision.sh` and `range/README.md`, after `00-seawall.conf` and before `50-cloud-init.conf`. The range run checks that the clean machines still read `disabled`. The limit (a drop-in that sorts before `00-seawall.conf` wins over the helper's) goes into `docs/threat-model.md` and `docs/m0-answers.md`. "Pre-review exclusions" and the writing audit list now name the change.
*   [2] [P2] PROPOSE FIX, trivial: range run step 6 now says "As `seawall-read`, `inspect pending; id` exits 64 with the helper's refusal."
*   [3] [P2] PROPOSE FIX, trivial: the smallest machine decision now has `docs/m0-answers.md` name the architecture and the build of each figure, and say that an `x86_64` build can differ.
*   [4] [P3] PROPOSE FIX, trivial: range run step 3 now says that the run edits the scope file in place with no restart of the gateway.

Final verdict: findings 1 P1, 2 P2, 1 P3

## Round 2

[✅ LGTM]

The round 1 fix holds: `10-seawall-range.conf` sorts after the helper's `00-seawall.conf` and before `50-cloud-init.conf` and `60-cloudimg-settings.conf`, so `apply ssh_disable_password_login` can take effect on the planted machines and its reverse brings back `enabled`. The planted `ssh_pwauth: true` from `range/up.sh` (`50-cloud-init.conf`) sorts after `00-seawall.conf` too. The `address` to `host` rename matches `RawTarget` in `crates/gateway/src/scope.rs`, and nothing else in `range/` or `scripts/` reads the old key. The step 5 and 6 commands match the word counts, the argument rules, the exit codes and the guard rules of `helper/install.md` and `helper/sudoers.d/seawall`. The six questions, the M0 pass condition and the three files of design section "10. `docs/`" each have a change target and a test.

[P2] Change targets, range run steps 3 and 4: the plan does not give the command line the run's paths, or say which user reads the record. `seawall scope check` defaults to `--socket /run/seawall/gateway.sock`, and `seawall evidence verify` and `evidence export` default to `--record /var/lib/seawall/record` (`crates/cli/src/main.rs`). The run starts the gateway with a socket and a record in a scratch folder. The gateway creates its record files with mode 0600 (for example `gateway.lock` in `crates/gateway/src/main.rs`), so the operator user who runs `scope check` cannot run `evidence verify` on a record that another user owns. Fix: in steps 3 and 4, pass `--socket <scratch>/gateway.sock` and `--record <scratch>/record`, and run the `evidence` commands as the user that runs `seawall-gatewayd`. Record that user in the run section, because the design gives the record to `seawall-gw`.

[P3] Change targets, range run step 5: "the planted values of range/README.md" covers four of the six facts. The README gives no value for `helper_checksum` or `pending`. Fix: say that `helper_checksum` must equal `sha256sum helper/seawall-helper` at the tool's commit, which is also the checksum that the gateway compares in step 3. `pending` is already named as `none`.

[P3] Change targets, writing audit: the list leaves out the lines that the task adds to `docs/designs/seawall.md` (Q1, "Questions that M0 answers", "Threat model", "Dependencies"). Rule 18 covers design documents too. Fix: add the changed lines of `docs/designs/seawall.md` to the audit list, or say why the one-line links are left out.

### Triage

*   [P2] range run steps 3 and 4, paths and record user: PROPOSE FIX, applied in the checklist. `Decisions the design leaves open` adds a container user `seawall-gw` that runs `seawall-gatewayd` and owns the record. Step 3 passes `--socket <scratch>/gateway.sock` and `--record <scratch>/record` to the gateway and `--socket` to each `seawall` command. Step 4 runs the `evidence` commands as `seawall-gw` with `--record <scratch>/record`.
*   [P3] range run step 5, `helper_checksum`: PROPOSE FIX, applied in the checklist. Step 5 says that `helper_checksum` equals `sha256sum helper/seawall-helper` at the tool's commit, the checksum that the gateway compares in step 3.
*   [P3] writing audit list: PROPOSE FIX, applied in the checklist. The audit list now includes the lines that the task adds to `docs/designs/seawall.md`.

Final verdict: LGTM
