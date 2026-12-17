# Diff review: TEST-2318

## Round 1

Reviewed head: 5478cb04fe6f1b9b3da30563e167e805ac9e0a7c

[✅ LGTM]

[P2] helper/seawall-helper:329-362 (nft_awk, addrule): the rule is cut into tokens on blanks without regard to quoted strings. Only `comment "..."` is removed first. So a quoted argument that holds blanks can give false match keywords. For example, with port 8080 under an `inet` input chain with `policy drop`, the rule `tcp dport 8080 log prefix "x udp dport " accept` gives `non-local firewall=blocked`: the token pair `udp dport` inside the prefix sets `nm`. I ran `nft_awk` alone on that ruleset to check. A wrong value this way round (blocked when the port is open) is the one the design says the helper must avoid. Fix: before you cut the rule into tokens, replace every quoted string with one token that has no blanks, such as `gsub(/"[^"]*"/, "\"q\"", s)` after the iif/iifname values are read, or blank out the inside of every quoted string except the value after `iif`/`iifname`.

[P2] helper/seawall-helper:489-515 (fact_package_version): only the status `installed` counts. A package in `triggers-pending`, `triggers-awaited`, `half-configured` or `unpacked` has its files on disk, but the fact prints `not-installed`. The first two states are normal while apt runs. A package check that runs at that moment would then miss a vulnerable version (CUJ 4). This contradicts "never prints a guessed value". Fix: treat the triggers-* and half-configured states as installed, or exit 1 for any status other than `installed`, `not-installed` and `config-files`. Update the checklist line and the "Closed lists" text to match.

[P2] docs/tasks/test-2318/egm_lite_checklist.md:26-34 (Change targets): [⚠️ UNVERIFIED] tags remain on `sshd -T` and `/run/sshd`, on the `passwd -S` form and on ufw through `nft list ruleset`. The [⏳ ACK] tag on the `pending` timer name also remains. The section "Fact commands for docs/m0-answers.md" now gives evidence for each of the three UNVERIFIED tags, and the design now states the timer name and the plan id form. Fix: delete those tags, or mark them verified with a pointer to the evidence. Keep the `nftables` default-install tag only if it stays open, and say that step 1 of `helper/install.md` settles the risk.

[P2] docs/designs/seawall.md:139-150 ("What the tool places on a target"): `helper/install.md` now places more on each target: the home folders `/var/lib/seawall-read` and `/var/lib/seawall-write`, and an `.ssh/authorized_keys` file in each with the `restrict,command=...` forced command. The table does not list them, so the uninstall commands that `seawall uninstall` prints will miss them (rule 18). Fix: add rows for the two home folders and the authorized keys, with their paths and the forced command, removed by the same uninstall commands.

[P3] helper/install.md:16-18 (step 1): `apt-get install` runs without `apt-get update` first. On a fresh install or a cloud image with empty or stale package lists, it fails. Fix: run `apt-get update` first.

[P3] helper/seawall-helper:28-39,577-600 (cannot, run_fact): the marker exit status 113 is also a status a fact command could return under `set -e`. If one did, the helper would exit 1 with no reason on stderr. Fix: have `cannot` write a marker on fd 3 and test that marker, or pick a status that no command in the helper returns, and say why in the comment.

### Triage

*   [1] [P2] PROPOSE FIX, deferred to `followups.md`: `nft_awk` cuts a rule into tokens without regard to quoted strings other than `comment "..."`, so a `log prefix` that holds `udp dport` can give `blocked` for an open port. Fix: replace each quoted string with one blank-free token after the `iif`/`iifname` values are read.
*   [2] [P2] PROPOSE FIX, deferred to `followups.md`: `fact_package_version` counts only the status `installed`, so a package in `triggers-pending`, `triggers-awaited`, `half-configured` or `unpacked` prints `not-installed`. Fix: treat those states as installed, or exit 1 for any status other than `installed`, `not-installed` and `config-files`, and update the checklist and "Closed lists" text.
*   [3] [P2] PROPOSE FIX, deferred to `followups.md`: the Change targets keep `[⚠️ UNVERIFIED]` tags that the section "Fact commands for docs/m0-answers.md" now settles, and an `[⏳ ACK]` tag on the `pending` timer name that the design now states. Fix: remove the tags or point to the evidence.
*   [4] [P2] PROPOSE FIX, deferred to `followups.md`: the design table "What the tool places on a target" does not list `/var/lib/seawall-read`, `/var/lib/seawall-write` and their `.ssh/authorized_keys` files with the forced command, which `helper/install.md` places. Fix: add rows for them, removed by the same uninstall commands.
*   [5] [P3] PROPOSE FIX, deferred to `followups.md`: step 1 of `helper/install.md` runs `apt-get install` without `apt-get update`. Fix: run `apt-get update` first.
*   [6] [P3] PROPOSE FIX, deferred to `followups.md`: the marker exit status 113 of `cannot` can also come from a fact command, which then exits 1 with no reason. Fix: signal through a marker on fd 3, or pick a status no command returns and say why.

The round passed, so no fix goes in this round: a change after the reviewed head needs a new round (rule 5).

Final verdict: LGTM
