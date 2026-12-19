# Code review: TEST-2357

Note: the code-review skill ran forked and returned no text ("this skill ended without a final reply"). The output below comes from its instructions run again at level medium on pull request #46, head e13e43c858ff812561c219a2c15f0609084699f6, by this one agent. The instructions that could be read were those of the forked run, whose header names high effort; they were followed as written, at level medium. They call for the four finder angles in one context and no subagents, so this agent ran all four angles (line-by-line scan, removed-behavior auditor, cross-file tracer, conventions) and the dedup itself. The output holds no local absolute path, so no path was replaced.

Reviewed head: e13e43c858ff812561c219a2c15f0609084699f6

## Output

```json
[
  {
    "file": ".gitleaks.toml",
    "line": 23,
    "summary": "The fixture allowlist hides a real credential under crates/protocol/tests/fixtures/ when a fake token sits anywhere inside the same rule match. It sets `regexTarget = \"match\"`, so the regex `seawall-fixture-secret-[0-9]+` is tested against the whole matched text, not the captured secret, and the default rule `curl-auth-user` matches from the word `curl` across up to 5 lines up to the `-u` value. Fix: drop `regexTarget` so the default secret target applies; case 4 of scripts/tests/test_check_gitleaks.sh still passes, because its captured secret `admin:seawall-fixture-secret-1` holds the token. Also correct the comment above the allowlist and add a test case with the fake token between `curl` and a real `-u` value.",
    "failure_scenario": "A fixture holds `curl -H 'X-Note: seawall-fixture-secret-1' -u admin:RealPassw0rdQ7 https://example.com/api`, or `curl seawall-fixture-secret-1 \\` with `-u admin:RealPassw0rdQ7 ...` on the next line. With the default rules alone, `gitleaks git` reports `curl-auth-user` with secret `admin:RealPassw0rdQ7` for both. With this .gitleaks.toml, gitleaks 8.30.1 reports no leak for either, so check.sh and the pre-push hook pass and the real password is pushed to a repository that is going public. With `regexTarget` removed, both are reported again and the fake-only line stays hidden. The comment's claim that 'a real key next to a fake one is still a finding of its own' holds only when the real key has a rule match of its own that does not take in the token, as case 3's AWS key does.",
    "severity": "important",
    "category": "security"
  },
  {
    "file": "crates/protocol/src/parse/ss.rs",
    "line": 41,
    "summary": "`listening` returns a parse error, not `NotListening`, when `ss -Hltn` prints nothing, which it does on a host with no listening TCP socket. The empty text becomes one empty line, and the `f.len() < 5` check refuses it. This repeats `ss_awk` of helper/seawall-helper (`NF < 5` before any other rule, fed by `printf '%s\\n' \"$ss_out\"`), and tests/parse_tests.rs line 694 pins it with `listening(\"\", 22)` expecting an error. Fix: skip a line with no fields before the 5-field check, in both the port and `ss_awk`, and change the test.",
    "failure_scenario": "On a target with no TCP listener at that moment, `ss -Hltn` prints an empty string. `listening(\"\", 8080)` returns Err(\"ss printed a local address of an unexpected form\"), so the fact exits with `cannot` where the right value is `not-listening`. The shell helper does the same today, so the port copies the bug and does not add it.",
    "severity": "pre_existing"
  },
  {
    "file": ".gitleaks.toml",
    "line": 22,
    "summary": "`gitleaks dir`, the working-tree half of the gitleaks step, now scans nothing under crates/protocol/tests/fixtures/. In gitleaks 8.30.1 a global allowlist with `paths` and no `targetRules` skips every file its path matches in `dir` mode, whatever `condition = \"AND\"` and `regexes` say, so the token condition holds only in `gitleaks git`. Fix: say so in the comment and in AGENTS.md step 5, or give the allowlist `targetRules` (with them, `dir` mode honours the AND condition), and add a `gitleaks dir` case to scripts/tests/test_check_gitleaks.sh.",
    "failure_scenario": "An uncommitted fixture file holds `api_key = \"seawall-fixture-secret-1\" token = \"aB3dE5gH7jK9mN1pQ3sT\"`. `gitleaks dir` with this .gitleaks.toml reports no leak, while `gitleaks git` on the same file once committed reports the generic-api-key secret. Even an allowlist whose regex matches nothing hides it in `dir` mode. The committed history is still scanned before every push, so no secret reaches GitHub this way; the working-tree scan of the folder is blind.",
    "severity": "nit",
    "category": "security"
  }
]
```

## Triage

*   Finding 1 (important), .gitleaks.toml line 23, `regexTarget = "match"` hides a real credential next to a fake token: fix. The finding holds. Reproduced with gitleaks 8.30.1 in a temporary repository: with the default rules alone, `gitleaks git` reports `curl-auth-user` with secret `admin:RealPassw0rdQ7` for both lines of the failure scenario. With this .gitleaks.toml, it reports neither. With `regexTarget` removed and nothing else changed, it reports both real lines and still hides `curl -u admin:seawall-fixture-secret-1 https://example.com/api`, the line of case 4. The fix removes the line, corrects the comment, and adds a case to scripts/tests/test_check_gitleaks.sh with the token between `curl` and a real `-u` value, which must fail check.sh.
*   Finding 2 (pre_existing), crates/protocol/src/parse/ss.rs line 41, an empty `ss -Hltn` output is an error: follow-up. The finding holds: `ss_awk` in helper/seawall-helper refuses `NF < 5` before any other rule, and `fact_listening` feeds it `printf '%s\n' "$ss_out"`, so an empty output is one empty line and prints `error`. The port copies this rule for rule, as the task asks, and tests/parse_tests.rs line 694 pins it. The fix changes the shell helper's behavior and the design's value for a host with no listener, so it is not trivial for this task. It goes to followups.md.
*   Finding 3 (nit), .gitleaks.toml line 22, `gitleaks dir` skips the whole fixture folder: follow-up. The finding holds: in the same temporary repository, `gitleaks dir` hid every finding under crates/protocol/tests/fixtures/ with this config, with `regexTarget` removed, and with an allowlist regex that matches nothing, while a path that does not match, or the same allowlist with `targetRules`, let them through. The `gitleaks git` half of the step scans every committed fixture before each push, so no secret reaches GitHub this way. The fix needs a choice between `targetRules` and a documented gap, plus a new test case, so it is not trivial. It goes to followups.md.

Checked and found sound: `nft::firewall` against `nft_awk` (brace balance outside quotes, `quoted`, `comment` removal, `vat`, `elems`, `port_in`, `tcp_in` including empty and `1-2-3` elements, `ctvmap`, the family of a rule, the jump walk and its depth cap, dormant tables, and the per-family result); `ss::listening` against `ss_awk` (the last-colon split, interface suffixes, bracketed IPv6, IPv4-mapped addresses); `sshd::effective`, `match_flags` and `password_login` against `fact_ssh_password_login`, `ssh_scan` and `ssh_include` (record order, `Include` before a bad value, `Include` in a `Match` block, the depth check); `os_release::parse`, `passwd_shadow` and `dpkg_status` against their shell functions, including the words `state`, `error` and `not-installed` read as a version. Every byte slice in the parsers cuts at an ASCII character, so no input can panic them. No crate depends on `protocol` yet, so no call site changes.

Blocking issues: none
