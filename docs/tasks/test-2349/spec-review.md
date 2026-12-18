# Spec review: TEST-2349

## Round 1

[P1] Decisions, "A closed finding" and the change target for docs/designs/seawall.md "Re-test": the plan breaks CUJ 4. CUJ 4 says "The re-test timer reports the finding as closed once the version changes" for a package finding, which is human-only. Under the checklist's definition, a package finding that a person later upgrades is never closed, because nothing writes a `clean` line for the pair until someone runs `seawall check`, and no applied plan exists for a human-only check. `retest` runs only closed pairs, so the timer never re-runs an open human-only finding and never reports it closed. The checklist rewrites "Re-test" but does not mention CUJ 4. Fix: pick one and write it into the Decisions, the design's "Re-test" and the tests. (a) `retest` also runs the pairs whose latest check line is `finding` for a check file of class human-only, so the timer writes the `clean` line that closes them (CUJ 4). Add a gateway test where a package finding turns `clean` under `retest`, and a `retest.rs` unit test for that set. Or (b) edit CUJ 4 in the design so that `seawall check` reports the finding as closed, with a decision line that gives the reason.

[P2] Change target docs/agents.md: the list does not mention the `seawall status` section, but the decision changes `status`: it now also counts check lines with action `retest`. The status section of docs/agents.md, and the `status` bullet of "7. `crates/cli/`" in the design, still say that only action `check` counts. Fix: add both to the change targets.

[P2] Decisions, "The gateway operation `retest`": the checklist does not say what happens to a closed pair whose check id no longer names a built-in check file, for example after a check file is renamed or removed in a later version. Fix: state that such a pair is skipped. Either list it in the response (for example `skipped_checks`) or leave it out with no line, and add a `retest.rs` or gateway unit test for it.

[P2] Decisions, `seawall uninstall` step 4: "Its files keep their numeric owner and group, so after the uninstall only root can read them" is not true. Once `userdel` and `groupdel` free the uid of `seawall-gw` and the gid of `seawall-operators`, the next user or group that is created can get those ids, and it can then read the record files (0640). Fix: have uninstall `chown -R 0:0` the record folder (and report it as a line such as `kept ... owner root`), or reword the sentence and the docs/install.md text to name the risk of reused ids.

[P3] Decisions, `seawall uninstall` step 3: `userdel` removes the group of the user's name only when `USERGROUPS_ENAB` is yes in `login.defs`. When it is not, the groups `seawall-gw`, `seawall-exec` and `seawall-retest` stay, and the second run never sees them. Fix: after the `userdel` calls, `groupdel` each of those names that `etc/group` still lists.

[P3] Decisions, `seawall uninstall`: with `--root` other than `/`, the `systemctl` calls still act on the live host, because `systemctl disable --now` does not take a root. Fix: state that `--root` is for tests only in the help text and in docs/install.md, or skip `systemctl` when `--root` is not `/` and test the calls only with `--root /` under stubs.

[P3] Decisions, "The gateway operation `retest`": `retest` reads the whole record with `read_chain` while it holds the writer lock, so every other request waits for a full read of the record once a day. That is acceptable at current sizes. Fix: none needed now. Optionally, note in the design that the read holds the lock and that it grows with the record.

### Triage

1.  [P1] CUJ 4 and the closed set. PROPOSE FIX, option (a). The decision "A closed finding" now also names the open human-only pairs: a pair whose latest check line has state `finding` and whose check id names a built-in check file of class `human-only`. `retest` runs the closed pairs and these, so the timer writes the `clean` line that closes a package finding once the version changes (CUJ 4). Change targets: a `retest.rs` unit test for that set, a gateway test where a package finding turns `clean` under `retest`, and "Re-test" in the design names CUJ 4.
2.  [P2] `seawall status` docs. PROPOSE FIX, trivial: the status section of docs/agents.md and the `status` bullet of "7. `crates/cli/`" in the design are now change targets.
3.  [P2] A check id with no built-in check file. PROPOSE FIX, trivial: such a pair is not run, gets no line, and is listed in `skipped_checks` of the response as `{"target","check"}`. The command prints `skipped check: <target> <check id>`. A `retest.rs` unit test and a gateway test cover it.
4.  [P2] Numeric owner of the kept record. PROPOSE FIX: before the `userdel` and `groupdel` calls, `uninstall` runs `chown -R 0:0` on the record folder, and prints `kept <record folder> owner root`. The tests stub `chown` on `PATH` as they stub `systemctl`.
5.  [P3] `USERGROUPS_ENAB`. PROPOSE FIX, trivial: after the `userdel` calls, `groupdel` each of `seawall-gw`, `seawall-exec` and `seawall-retest` that `etc/group` still lists. A test case covers a group left by `userdel`.
6.  [P3] `--root` and `systemctl`. PROPOSE FIX, trivial: the help text and docs/install.md state that `--root` is for tests only, because `systemctl` and `chown` still act on the live host. The tests run with stubs first on `PATH`.
7.  [P3] `read_chain` under the writer lock. No change now: written to followups.md.

Final verdict: findings 7
