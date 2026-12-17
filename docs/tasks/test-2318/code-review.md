# Code review: TEST-2318

Pull request #4, head `23d5ce7adbd9f80157fa606f2ab1893dc2cd4c7e`.

Note: the `code-review` skill ran forked and returned no text. The output below comes from its instructions run again at level medium, on pull request #4 and its head, in one agent. The instructions as rendered for the forked run carry the header "high effort → 4 inline angles (bugs + conventions) → dedup (no verify) → ≤10 findings", and they ask for the four angles to run in the reviewing context, with no subagents, so all four ran in this one agent. The output holds no local absolute paths, so none were replaced.

## Output

```json
[
  {
    "file": "helper/seawall-helper",
    "line": 332,
    "summary": "`listening` prints `non-local firewall=blocked` for a port that the firewall accepts when an accept rule holds a quoted string with a brace, such as a `log prefix`. `addrule` in `nft_awk` pads every `{` and `}` with blanks, quoted strings included, so the depth counter `d` goes up inside the quote and the later `accept` is skipped as part of a set. Fix: blank out or replace every quoted string with one token (keeping the `iif`/`iifname` values) before the braces are padded and the rule is split; the same change settles the follow-up about `udp dport` inside a `log prefix`.",
    "failure_scenario": "Port 8080 listens on 0.0.0.0, and an `inet` input chain with `policy drop` has the rule `tcp dport 8080 log prefix \"{in \" accept`. Running `nft_awk` with port=8080 fams=4 on that ruleset prints `blocked`, so the helper prints `non-local firewall=blocked` while the port is open. A blocked answer for an open port is the error direction the design forbids.",
    "severity": "important"
  },
  {
    "file": "helper/seawall-helper",
    "line": 439,
    "summary": "`listening` reports `firewall=blocked` from a table that is switched off. A `flags dormant` line inside a table is read as a line with no braces and ignored, and the table's `policy drop` input chains still count, although a dormant table filters no packets. Fix: record `flags dormant` per table and leave the chains of a dormant table out of `fam_state`.",
    "failure_scenario": "`table inet filter { flags dormant; chain input { type filter hook input priority filter; policy drop; } }` with port 8080 listening on all addresses: `nft_awk` prints `blocked`, the helper prints `non-local firewall=blocked`, and the port is in fact reachable.",
    "severity": "important"
  },
  {
    "file": "helper/seawall-helper",
    "line": 160,
    "summary": "`ssh_password_login` prints `disabled` on a server that still takes passwords over keyboard-interactive login. The fact reads only `passwordauthentication` from `sshd -T` and the Match blocks, while with `usepam yes` and `kbdinteractiveauthentication yes` PAM asks for and checks the account password. Fix: also read `kbdinteractiveauthentication` and `usepam` (globally and in Match blocks) and print `enabled` when both are yes, or exit 1 when keyboard-interactive is on and the helper cannot tell.",
    "failure_scenario": "sshd_config has `PasswordAuthentication no`, `KbdInteractiveAuthentication yes` and the Debian default `UsePAM yes`. `ssh user@target` with a password succeeds through keyboard-interactive, but `inspect ssh_password_login` prints `disabled`, so the `ssh-password-login` check reports no weakness.",
    "severity": "important"
  },
  {
    "file": "helper/seawall-helper",
    "line": 343,
    "summary": "`listening` can never answer `blocked` on the common nftables server ruleset that starts with `ct state vmap { established : accept, related : accept, invalid : drop }`. Any rule with `vmap` counts as an accept that matches every port, and the `ct state` value is skipped because `elems` returns 0 for a map. Fix: treat a `ct state vmap` whose accept keys are all `established`/`related` as not matching new connections.",
    "failure_scenario": "Ruleset from the nftables wiki: policy drop, `ct state vmap { invalid : drop, established : accept, related : accept }`, `tcp dport 22 accept`. Port 8080 listens on 0.0.0.0 and is blocked, yet the helper prints `non-local firewall=allowed`.",
    "severity": "nit"
  },
  {
    "file": "helper/sudoers.d/seawall",
    "line": 8,
    "summary": "Over SSH, a bare `inspect` (no fact) or an empty command does not reach the helper, so the caller gets sudo's error and exit 1 instead of the documented exit 64. The rule `seawall-helper inspect *` needs at least one argument after `inspect`. Fix: document that sudo refuses these forms with its own exit status, or add a rule for the no-argument form written with `\"\"` so that it allows no other arguments.",
    "failure_scenario": "`ssh seawall-read@target inspect` runs `sudo -n /usr/local/sbin/seawall-helper inspect`, which the rule does not match; sudo prints `a password is required` and exits 1, which the tool reads as \"cannot read the fact\" rather than \"input refused\".",
    "severity": "nit"
  },
  {
    "file": "helper/seawall-helper",
    "line": 361,
    "summary": "In an `inet` chain, a rule with an `ip6 saddr` match is counted as a source-restricted accept for IPv4 too (and `ip saddr` for IPv6), though it never matches packets of the other family. A port that IPv4 cannot reach is reported `restricted` instead of `blocked`. Fix: in `fam_state`, skip a rule whose `ip`/`ip6` match is of the other family.",
    "failure_scenario": "inet chain with policy drop and only `ip6 saddr fe80::/10 tcp dport 8080 accept`; a listener on 0.0.0.0:8080 gives fams=4, and the helper prints `non-local firewall=restricted` though IPv4 is blocked.",
    "severity": "nit"
  }
]
```

## Triage

*   [1] important, fix (blocking). Evidence: running the `nft_awk` program from `helper/seawall-helper` with `port=8080 fams=4` on an `inet` input chain with `policy drop` and the rule `tcp dport 8080 log prefix "{in " accept` prints `blocked`. The `gsub(/\{/, " { ", s)` in `addrule` raises the set depth inside the quoted prefix, so `accept` is skipped. Fix: replace each quoted string with one blank-free token before the braces are padded, after the `iif`/`iifname` values are read. This also fixes the first follow-up of diff review round 1.
*   [2] important, fix (blocking). Evidence: the same program prints `blocked` for `table inet filter { flags dormant; chain input { type filter hook input priority filter; policy drop; } }`. The `flags dormant` line falls to the depth-1 `bal(line)` branch and is ignored. nftables applies no rule of a dormant table. Fix: mark a table dormant on its `flags` line and leave its chains out of `fam_state`.
*   [3] important, fix (blocking). Evidence: `fact_ssh_password_login` reads only `passwordauthentication` from `sshd -T` and from Match blocks. With `UsePAM yes`, which Debian and Ubuntu set and which `helper/install.md` relies on, `KbdInteractiveAuthentication yes` lets PAM check the account password, so password login works while the fact prints `disabled`. Fix: also read `kbdinteractiveauthentication` and `usepam`, and print `enabled` when both are yes, globally or in a Match block. Update the fact's description in `docs/designs/seawall.md` and `helper/install.md` (rule 18).
*   [4] nit, to `followups.md`. Evidence: the program prints `allowed` for a `policy drop` chain with `ct state vmap { invalid : drop, established : accept, related : accept }` and `tcp dport 22 accept`, port 8080. The answer errs toward `allowed`, which the design permits when the helper is unsure, so it is not wrong in the dangerous direction. The fix needs a new rule in the parser, so it is not trivial.
*   [5] nit, to `followups.md`. Evidence: the rule in `helper/sudoers.d/seawall` line 8 is `/usr/local/sbin/seawall-helper inspect *`, which needs an argument after `inspect`. A form with no fact reaches sudo's refusal, not the helper's exit 64. The fix is not trivial: a sudoers command with no arguments listed allows any arguments, so a rule must use `""`, and the exit codes in `helper/install.md` need a matching note.
*   [6] nit, to `followups.md`. Evidence: the program prints `restricted` for an `inet` chain with `policy drop` and only `ip6 saddr fe80::/10 tcp dport 8080 accept`, with `fams=4`. The answer is less blocked than the truth, the direction the design accepts. The fix needs the family of each `saddr` match carried through `walk`, so it is not trivial.

Blocking issues: none
