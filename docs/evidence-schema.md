# Evidence record format

This page describes the record of Seawall for a reviewer who has only the record and this repository. The reasons for the format of version 1 are in the design section [Record](designs/seawall.md#record). Version 2 comes from the design section [Record](designs/check_library.md#record) of the check library. Version 3 comes from the design section [Record](designs/domain_assessment.md#record) of domain assessment. Version 4 comes from the design section [Record](designs/models_local_operation.md#record) of models and local operation. Version 5 brings the line of a declined plan, which the design section [Record](designs/check_library.md#record) also describes. The writer is the `evidence` crate in [crates/evidence/](../crates/evidence/), and the verifier that needs only Python is [scripts/verify_chain.py](../scripts/verify_chain.py).

## Files

The record is one directory. Its files are named `evidence-NNNNNN.jsonl`, with six digits, numbered from `evidence-000001.jsonl` with no gap. The readers ignore every other name in the directory, and a number with another spelling, such as `evidence-1.jsonl`, does not count.

*   The writer rotates by size. When the next line takes the highest-numbered file past the size limit, the writer starts the next file. A line longer than the limit still goes into an empty file.
*   Only the last file can be empty. An empty file before the last one is malformed.
*   A directory with no record file is an empty chain. Its last fingerprint is 64 zeros.
*   The writer keeps the directory and the last file open. Before each line, it compares them with the directory and the last file at the path. Another directory, another last file or a last file whose length changed is another record. The writer then writes nothing.
*   The writer also writes nothing while the directory holds a next record file that another program made. When a person moves that file out of the directory, the writer goes on.
*   When the original directory is moved back to its path, the writer goes on. A copy is another record, even when its bytes are the same. The gateway uses a copy only after a restart.

## Lines

Each line is one JSON object in UTF-8 and ends with one line feed. The object has exactly these 13 keys, in this order, with no whitespace between tokens:

| Key | Type |
| --- | --- |
| `v` | integer from `1` to `5`, the version of the line |
| `installation` | string |
| `seq` | integer from 1, the previous line's `seq` plus 1 |
| `time` | string, as the caller writes it |
| `corr` | string or `null` |
| `kind` | string, one of the kinds below |
| `component` | string or `null` |
| `target` | string or `null` |
| `action` | string or `null` |
| `inputs` | any JSON value |
| `outputs` | any JSON value |
| `state` | string or `null`, as the kind allows |
| `prev` | 64 lower-case hexadecimal characters |

`v` and `seq` are unsigned 64-bit integers. No object in a line, nested ones included, has a duplicate key. Arrays and objects nest at most 127 deep, the line's own object included, because `serde_json` refuses deeper nesting. Numbers are finite, also an integer too large for 64 bits, and strings hold no lone surrogate code point.

The crate writes every value with `serde_json`. It sorts the object keys inside `inputs` and `outputs` and escapes strings as JSON requires.

## Versions

Each line carries its own version in `v`, and the readers check each line under the rules of its own version. The gateway writes every new line as version 5, also a line of an earlier kind.

A record that an older gateway wrote keeps its lines of versions 1 to 4, and the writer goes on from its last line. The next line has the next `seq` and the fingerprint of that older line in `prev`. So one record can hold lines of all five versions, in the order of the versions. The keys, the fingerprints and the chain are the same in every version.

A line's `v` is never lower than the `v` of the line before it, also across files. A version 1 line after a version 2 line is malformed: `v is 1, lower than v 2 of the previous line`.

A gateway, a command line or a verifier that knows only versions 1 to 4 refuses a record that has a version 5 line. The error gives the first such line and the reason `v is 5, not from 1 to 4`. An older gateway does not start on such a record.

Upgrade all three before you read the record. A downgrade is not supported.

## Kinds and states

| Kind | Versions | States |
| --- | --- | --- |
| `check` | 1 to 5 | `finding`, `clean`, `not_checked` or `check_failed` |
| `outcome` | 1 | `applied`, `reversed`, `failed` or `unknown` |
| `outcome` | 2 | the four of version 1, and `not_started`, `watch_passed` or `watch_failed` |
| `outcome` | 3 to 5 | the seven of version 2, and `completed` or `stopped` |
| `intent`, `refusal`, `approval`, `placed`, `removed`, `control` | 1 to 5 | `null` |
| `run`, `read`, `exception`, `data_import` | 2 to 5 | `null` |
| `proof` | 3 to 5 | `proved`, `not_proved` or `null` |
| `discovery` | 3 to 5 | `null` |
| `model_call` | 4 and 5 | `answered`, `failed` or `refused` |
| `draft`, `withdrawal`, `evaluation` | 4 and 5 | `null` |
| `decline` | 5 | `null` |

A kind is malformed in a line of a version that does not have it, such as `kind run does not exist in version 1`. A state that the kind does not allow in the line's version is malformed too, such as `kind outcome does not allow state not_started in version 1`. A `v` outside 1 to 5 is malformed: `v is 6, not from 1 to 5`.

What each kind of version 1 records is in the design section [Record](designs/seawall.md#record). The kinds of version 2 record these events:

*   `run`: a run of checks started, completed or stopped.
*   `read`: the gateway read one fact on a target, in a run of checks.
*   `exception`: an approver added or removed an exception.
*   `data_import`: the gateway imported advisory data.

The kinds of version 3 record these events:

*   `proof`: the gateway made the token that proves control of a domain, or checked it. A line for a new token has state `null`. A line for a check has state `proved` or `not_proved`.
*   `discovery`: a run found a host of a domain, saw a change of it, or found that it is gone. The state is `null`.

The `outcome` states `completed` and `stopped` give the end of a run on domains. "Lines of domain assessment" gives the fields of the lines that the gateway writes today.

The kinds of version 4 record these events:

*   `model_call`: a call to a model ended. The state is `answered` when the model gave a usable answer and `failed` when it did not. It is `refused` when the model service refused the call.
*   `draft`: a draft of a check file was stored.
*   `withdrawal`: an approver withdrew an approved check file.
*   `evaluation`: an evaluation of a model ended.

The gateway writes the `draft` and `withdrawal` lines of check files, and the `approval` line of a check file. The readers accept the other kinds of version 4, but no part of the tool writes them yet.

The kind of version 5 records this event:

*   `decline`: an approver declined a pending plan. The plan can never run. "Fields of the version 5 lines" gives the fields.

The page of `seawall web` shows one sentence for each line. A new kind needs its sentence in [crates/web/src/sentence.rs](../crates/web/src/sentence.rs), and a test compares the kinds there with the table above.

## Fields in outputs, version 2

Version 2 adds no key to a line. Its new fields live in `outputs`, and lines of versions 3 to 5 have them too:

| Kind | Fields in `outputs` |
| --- | --- |
| `run` | `phase` (`started`, `complete` or `stopped`), `targets`, `profiles`, `hosts` on the `started` line only, and `advisories` on the `complete` or `stopped` line only |
| `read` | `fact`, `argument`, `status`, and `value` when it is at most 16 KiB, or else `value_head` (its first 16 KiB), `bytes` and `sha256` |
| `check` | `profile` (the target's profile, or `requirement` for a check outside it that a check of the profile requires), `reads` (the `seq` of each read line used), `results` (at most 200 items, or 500 for packages, then `result_count`, each value in the form of a `read` line), `reason`, `exceptions` (the `seq` of each exception line that covered items when the line was written) and `uncovered_items` (the item keys that no exception covered then) |
| `exception` | `outputs` is empty. The request is in `inputs`: `check`, `items` (a list of item keys, or `["*"]` for every item), `reason` (1 to 600 characters), `expires` (a date, `YYYY-MM-DD`) and `by` (the approver's user name) for `add`, or `exception` (the `seq` of the line it removes), `reason` and `by` for `remove` |
| `data_import` | `url`, `sha256`, `fetch_time`, `feed_time` (or `null`), `data_time`, `entries`, `form_version` (1 for data by source package, 2 for data by RPM package), and `older_than` only when the data replaced newer data |
| `approval` | `key_id`, `key_fingerprint`, `block_sha256`, `signature`, `watch_hours` |
| plan lines | `block`, the plan block that the approver signs, and `before`, the state of the target before the step, when the health checks of the plan compare it. The `approval` line and the `intent` lines have `before`. The line of `fix_plan` has none |
| `outcome` of an apply | `health`, one entry for each health check that ran, with `health`, `argument`, `passed`, `reason`, `item` and `detail`, and `after` for a check that compares the target before and after the step. Entries of an earlier gateway have no `item`. [agents.md](agents.md), "The state before and after the step", gives the form of `before`, `after` and `item` |
| gate lines | `expected`, `helper_arch`, `helper_version`, and `approver_keys` on the passing line of `scope_check` only, as in "Gate lines" below |
| `placed` | `files`, the paths that a step wrote |

The lines of a run have `component` `gateway`, `action` `check` or `retest`, and the run's id as `corr`. The run's id is `r` and 16 lower-case hexadecimal digits. These lines are the `run`, `read`, gate and `check` lines, and the refusal `run_in_progress`. The `corr` of that refusal is the id of the run that is going. The lines of the import at the start of a run also have the run's id as `corr`, with `action` `import`. The other refusals of `check` and `retest`, such as `config_invalid` and `profile_unknown`, come before a run starts and have `corr` `null`. A `run` line has `target` `null`. `targets` lists the target names in run order. In a run of `check`, `profiles` maps each name to its profile. In a run of `retest`, the `started` line has `checks`, `skipped` and `skipped_checks` instead. `checks` maps each name to the ids of the checks that the re-test runs on it. `hosts` maps each name to `{"host","port","host_key"}`: the host and port of the scope file, and the SHA-256 fingerprint of the pinned host key. It ties the run to the machine behind the name. A `started` line of an earlier gateway can lack `hosts`. `advisories` maps each release, such as `debian-13`, to the SHA-256 of the advisory data that the run used. It is `{}` without data. An end line of an earlier gateway lacks it. A failed read has the read's reason as `status`, `value` `null` and `detail`. A run of `retest` writes no `read` lines. The check lines of `retest` and `fix_plan` have no `profile` and no `reads`. The `corr` of a `fix_plan` line is the plan id or `null`. A `retest` with nothing to check starts no run, and its one `check` line has `corr` `null`. The `retest` lines of an earlier gateway also have `corr` `null`, and no `run` lines come with them. [agents.md](agents.md), "The check operation", gives the lines in the order a run writes them.

An `exception` line has `component` `gateway`, `target` the target's name, a new `corr` per request, and `action` `add` or `remove`. An expired exception writes no line, because expiry is evaluated when the gateway answers. A `data_import` line has `component` `gateway`, `target` the release, such as `debian-13` or `ubuntu-24.04`, `action` `import`, and `inputs` with `generation`, the name of the imported folder. All lines of one import have the same `corr`: the run's id for an import at the start of a run, else a new id. At the start of the gateway, `inputs` also has `"op":"import"` in place of the caller and the request. The gateway writes the line only for a SHA-256 that differs from the one of the last `data_import` line of the release. At its start, it also writes the line for its own copy of the data when no line names that SHA-256.

A `data_import` line with `older_than` records a step back: the gateway replaced newer data with older data. `older_than` is the `data_time` of the replaced data, and it is later than the line's own `data_time`. At the start of the gateway, the replaced data is the gateway's own copy. When there is no copy, the line has no `older_than`. A reader then finds the step back in the `data_time` of the release's last two `data_import` lines. The same data with an earlier `data_time` writes no line, because its SHA-256 did not change.

A refused import writes a `refusal` line with `action` `import`. Its `target` is the release, or `null` when the whole folder is refused. `outputs` holds:

*   `reason`: `advisory_parse_failed`.
*   `cause`: `bad_current` is for a link or a folder on the way to the data that is not what it must be. `too_large` is for a file with more bytes than its limit. `checksum` is for a release file with another SHA-256 than its `meta.json` gives. `form` is for a file that is missing, unreadable or breaks another rule, such as the limit on its entries.
*   `detail`: the error, at most 200 printable ASCII characters.
*   `source`: `feed` for the folder of `seawall-fetch`, or `kept_copy` for the gateway's own copy.
*   `generation`: the name of the folder, when the gateway knows it.

### The reads in a check line

The `results` of a check line hold one entry for each read of the check, in read order. This section is about the lines that hold the result of one check on a target. The target line, with the reason `no_checks_for_distribution`, has `check` `null`, `checks` 0 and no `class`, `items` or `results`. "Gate lines" below gives the form of the lines of the gate. "Lines of domain assessment" gives the form for a domain. This example has one read that worked and one that failed:

```json
[{"argument":"faillock deny","fact":"config_value","value":"10"},{"argument":"common-auth","detail":"the helper printed no reason","fact":"pam_stack","read_reason":"cannot_read","value":null}]
```

| Field | Value |
| --- | --- |
| `fact` | The name of the fact |
| `argument` | The words of the argument with one space between them, or `null` for a read without one |
| `value` | The text that the helper printed, or `null` for a failed read. A value over 16 KiB has `value_head`, `bytes` and `sha256` instead, as in a `read` line |
| `read_reason` | Only for a failed read: the reason. In a run of `check`, the `read` line has it in `status`. A `retest` or a `fix_plan` writes no `read` line |
| `detail` | Only for a failed read: the text of the error, at most 4 KiB |

An entry has no `status`. The table in [helper/install.md](../helper/install.md#the-facts), "The facts", gives the form of the value for each fact.

Two kinds of check have more in `results`:

*   Some settings of `faillock` and `pwquality` can also stand on the line of their PAM module. A check that compares both places has an entry of `pam_stack` too, after the one of the setting.
*   The entry of a scan has the object `scan`, unless the read failed. "The scan in a check line" describes it.

The `outputs` of the line also have these fields:

*   `check` and `class`: the id and the class of the check.
*   `items`: one entry for each item of a finding, with `key` and `fields`. For any other state, the list is empty. [agents.md](agents.md), "The check operation", gives the key and the fields.
*   `os_release`: the release of the target. After a failed read, it is `null`, and `os_release_reason` and `os_release_detail` say why.
*   `requirement`: the id of the required check that is not `clean`. Only a line with the reason `requirement_not_met` has it.

### The request in a line

The lines of a request have `caller` and `request` in `inputs`, except the `proof`, `intent`, `discovery`, `check` and `outcome` lines of "Lines of domain assessment". `request` is the request as the caller sent it, without its field `text`.

When the line that the caller sent is over 64 KiB or is not a JSON object, `request` is `null`. `inputs` then has `unread`, `{"bytes":<number>,"sha256":"<hex>"}`: the number of bytes that the gateway read, and their SHA-256. The gateway reads at most 65537 bytes of a line. The refusal reason is `line_too_long`, `malformed_request` or `no_role`. An earlier gateway kept the text of such a line as a string in `request`, and its lines stay valid.

### Requests without a role

Every local user can send requests to the gateway. The gateway refuses every request of a user without a role, and records the refusals in this way:

*   The `refusal` line of such a request has `action` and `request` `null`. It has `unread` with the length and the SHA-256, also when the request is a JSON object. An earlier gateway kept the whole request and its `op`, and its lines stay valid.
*   A user has at most one line in a minute. The gateway counts the other refused requests of the user, whatever the reason. It writes the count at the end of the minute.
*   At most 4 users have a count of their own at a time. The requests of all other users without a role go into one shared count.
*   The shared count also includes connections that the gateway closed because no place was free ([agents.md](agents.md), "Framing and limits"). Some of them are connections of users without a role. The gateway closed the others before it read the role of the user. So the count can include a connection of an operator or an approver.

A count line has the kind `refusal`. Its `action`, `target`, `corr` and `state` are `null`:

```json
{"inputs":{"caller":{"role":null,"uid":1001,"user":"guest"},"request":null},"outputs":{"counted":499,"reason":"no_role"}}
```

`counted` is the number of refused requests that have no line of their own. It includes the requests that were too long, although `reason` is always `no_role`. In the shared count, it also includes the closed connections. A shared count can also consist of closed connections alone. In the line of the shared count, `uid` and `user` are `null` too. A count line has no `unread`.

SIGTERM and SIGINT stop the gateway. It writes the open counts first, also before the minute ends. SIGKILL, a crash or a power loss loses the open counts. They cover at most the last minute, unless writes to the record failed. For closed connections, they cover about the last 2 minutes.

When the write of a count line fails, the gateway keeps the count and tries again a minute later.

### Gate lines

The gate is the gateway's comparison of the helper installed on a target with the helpers that ship with the tool. When the target passes, the gate writes a `check` line with state `clean`. Otherwise it writes a `refusal` line with `helper_checksum_mismatch` or `helper_too_old`. From version 2 on, these lines carry three fields in `outputs`:

*   `expected`: the lines of `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` by architecture, `{"current":{"x86_64":"<hex>","aarch64":"<hex>"},"previous":{"x86_64":"<hex>","aarch64":"<hex>"}}`. `previous` is `{}` while `helper/SHA256SUMS.previous` has no line. The build of the helper generates `helper/SHA256SUMS`, and the gateway embeds it. So `current` holds the lines that the gateway was built with.
*   `helper_arch`: the architecture of the line that the installed checksum matched, `x86_64` or `aarch64`, or `none` when it matched no line.
*   `helper_version`: `current` or `previous`, the file of the matched line, or `none`.

The passing line also holds `host_key` and `helper_checksum`. The refusal lines also hold `reason` and `installed`, the checksum that the target printed. A version 1 gate line holds `expected` as one hex string and no `helper_arch` or `helper_version`. The `host_key_mismatch` refusal and the `check_failed` lines of the gate compare no checksum, so they have none of the three fields.

A `check_failed` line of the gate holds `reason` and `detail`. [agents.md](agents.md), "The scope_check operation", gives the reasons. When the target refuses the sign-in, the reason is `auth_refused`. Earlier gateways wrote `unreachable` for that case too.

A line with the reason `unreachable` can also hold `"no_answer":true`. The gateway writes this field only when nothing came back from any address of the target. A connection that timed out counts only when it had at least 3 seconds. "Host unreachable" counts only when the gateway's own machine or a router reports it. The gateway can tell that on Linux only. A line without the field does not say whether the target answered.

The passing line of `scope_check` also holds `approver_keys`: the approver keys of the tool's machine that the target lacks, and the revoked keys that it still enrolls. When the gateway did not compare the keys, the field gives the reason. It holds key ids and fingerprints only, and [agents.md](agents.md), "The scope_check operation", gives its fields. The passing lines of `check`, `retest` and `fix_plan` do not hold it.

## Lines of domain assessment

The gateway writes these lines for the operations `domain_add`, `domain_prove`, `discover` and `domain_daily`. Each has `component` `gateway`. `corr` is the run id in the lines of a run of `discover` or `domain_daily`, and `null` in every other line. A run id is `r` and 16 lower-case hexadecimal digits.

| Kind | `action` | `target` | `inputs` | `outputs` |
| --- | --- | --- | --- | --- |
| `proof`, state `null` | `domain_add` | the domain | `{"method":"dns"}` | `token` (64 hexadecimal characters), `label` (the name of the TXT record) and `value` (its text) |
| `proof`, state `proved` or `not_proved` | `domain_prove`. In a run, `before_run` for `discover` and `daily` for `domain_daily` | the domain | `{"method":"dns"}` | `error` (text or `null`), `servers` (a list of `name`, `address` and `answer`), `cname` (`null`, or `name` and `servers`) and `lapsed` |
| `intent` | `run` | the domain of a `discover`, or `null` for a daily run | `phase` (`passive`), `trigger` (`manual` for `discover`, `daily` for a daily run), `queued_after`, `domains`, `scope_domains`, `provider_list_date`, `data_sha256`, `allowlist_sha256`, `hello` and `nuclei_isolation` | `sessions` and `hosts` (empty lists) and `wait_seconds` |
| `discovery` | `discover` | `<domain>/<host>` | `{}` | `names`, `cname`, `addresses`, `sources`, `wildcard_certificate`, `new` and `gone` |
| `check` | `outside_check` | the domain, or `<domain>/<host>` for `cname-dangling`. For wildcard DNS, the host is `*.<domain>` | `{}` | `check`, `phase` (`passive`), `observe`, `part`, `scope_target`, `egress`, `reason` and `results` |
| `outcome` | `run` | as the `intent` line | `{}` | `sessions`, `sessions_done`, `reason` and `domains` |
| `refusal` | the operation | the domain, or `null` for a request of `domain_daily` or for a request refused before its operation starts | `caller` and `request` | `reason` and `detail` (text or `null`) |

The `proof`, `intent`, `discovery`, `check` and `outcome` lines do not name the caller. The `refusal` lines do. A request refused before its operation starts has no `detail`.

*   `lapsed` is the state of the domain after the line. A domain lapses when a `not_proved` line comes at least one hour after the first failure. That failure is the first one since the latest `proved` line, or since the token.
*   `queued_after` is the id of the run that this run waits for, or `null`.
*   `scope_domains` of an `intent` line lists the domains of the scope file. `domains` lists the same for a daily run, and the one domain of a `discover`.
*   `data_sha256` covers files that are built into the gateway. For a daily run, these are the root hints. For a `discover`, these files count too: the ten outside check files, the DKIM selectors, the host labels, and the ranges and the CNAME suffixes of the provider list.
*   `provider_list_date` is the day of the built-in provider list for a `discover`, and `null` for a daily run. `allowlist_sha256`, `hello` and `nuclei_isolation` are `null`, because these runs use no such data.
*   `wait_seconds` is 1800 for each domain of the run plus 60. A `discover` has 240 more, for the writes of the lines about hosts.
*   `sessions` and `sessions_done` of an `outcome` line are 0, because these runs open no probe session.
*   `domains` of an `outcome` line lists each domain that got its `proof` or `refusal` line in the run. The order is that of the record. An entry of a daily run is the name. An entry of a `discover` is an object, and the table below gives its fields.
*   A test build with the feature `test-ranges` adds `"test_ranges":true` to the `inputs` of the `intent` line.

The entry of a `discover` in `domains` has these fields. When the run ended before its search for hosts was complete, all fields but `domain` and `truncated` are `null`. A line that the next start wrote has only `domain`, and the other fields are `null`.

| Field | Value |
| --- | --- |
| `domain` | The name |
| `truncated` | `time` when the time ended before every answer was there or before every line about a host was written, and `null` otherwise |
| `ct` | `crt.sh` and `certspotter`, each with `state`, `reason`, `truncated` and `names`. `state` is `ok`, `failed` or `off`. `reason` says why it failed, such as `timeout` or `http_503`. `truncated` is the limit that cut the answer: `names`, `pages` or `bytes`. `names` is how many names it gave. `off` means that nobody asked the service |
| `wildcard_dns` | `cname` and `addresses`, which the DNS servers give for a name that does not exist. `null` when they give none |
| `wildcard_reason` | Why the run does not know whether the domain has such an answer, or `null` |
| `hosts` | The numbers `found`, `new`, `changed`, `gone` and `unanswered`. `unanswered` counts the names with a DNS answer that failed. The numbers count what the search found. When the time for the writes ended first, some of these hosts have no line yet. The next run writes it |

A daily run writes its `intent` line, one `proof` or `refusal` line for each domain, and its `outcome` line. The `intent` line of a waiting run can come between the lines of the run ahead.

A `discover` writes its `intent` line, the `proof` line of its domain, nine `check` lines about the domain, the lines of its hosts and its `outcome` line. When the domain is not proved, a `refusal` line follows the `proof` line, and there is no `check` and no `discovery` line. When the lookup of the proof failed, the `refusal` line stands in place of the `proof` line.

A `discovery` line says what the run knows about one host. An unchanged host gets no line. A run writes a line in these cases:

*   The host is new, came back, or is gone.
*   Its alias, its addresses, their class or their provider changed.
*   The run learnt an owner or a reverse name that an earlier run did not get.
*   An owner or a reverse name is still missing, and the reason is now a final one, such as `http_404`. The earlier reason was one that can pass, such as `timeout`. Later runs do not ask again.
*   Its name is now in a source that did not have it before, such as a second certificate search.
*   `wildcard_certificate` changed. When a certificate search failed or was cut, the last `true` stays, so a failure gives no line.

The line has these fields:

*   `names` lists the host, and then each name that it is an alias of, link by link. `cname` is the first of these other names, or `null`.
*   `addresses` lists the addresses in order. Each has these fields:
    *   `address`, and `class`: `reserved`, `third_party`, `declared` (in a range that the scope file declares for the domain) or `unconfirmed`.
    *   `provider`: the hosting provider for the class `third_party`, and `null` otherwise.
    *   `rdap_owner`: the owner that the address registry gives. `rdap_reason` says why there is no answer. When both are `null`, the registry names no owner.
    *   `reverse`: the reverse name. `reverse_reason` says why there is no answer. When both are `null`, the address has no reverse name.
*   Nobody is asked about a reserved address. Its `rdap_reason` is `no_registry` and its `reverse_reason` is `address_reserved`.
*   `sources` says where the name comes from, in this run or an earlier one: `crt.sh`, `certspotter`, `label` (the list of host labels), and `dns` when DNS gave an address or an alias.
*   `wildcard_certificate` is true when a certificate for `*.` covers the host.
*   `new` is true when the record has no earlier line of the host.
*   `gone` is true when the run no longer found the host. The line then has no address and no alias, and `sources` and `wildcard_certificate` are those of the last line.

A `check` line of a `discover` has the state `finding`, `clean`, `check_failed` or `not_checked`:

*   `check` is the id of a file in [checks-library/outside/](../checks-library/README.md#outside-check-files), and `observe` is the observation of that file.
*   `part`, `scope_target` and `egress` are `null`.
*   `results` holds one result with `address`, `port`, `value`, `state`, `reason` and `evidence`. `address` and `port` are `null`. `value` is what the DNS answers say, and `null` when one of them failed. `evidence` is a list of texts.
*   `reason` of the line is that of its result, and `null` for `finding` and `clean`. `not_checked` has `no_spf`, `no_dmarc`, `no_selector`, `no_mx` or `no_cname`: the record that the check reads is not there. `check_failed` says why a DNS answer failed, such as `timeout` or `servfail`. It is `servers_disagree` when two name servers of the domain hold different records, and `time_limit` when the time for the question ended first.
*   The check `cname-dangling` has a line for each host that is an alias, and one more when the alias is removed. The line comes before the `discovery` line of the host. The check also covers a wildcard record that is an alias, with the target `<domain>/*.<domain>`. That target has no `discovery` line.
*   A `stop` before the last answer about the domain itself gives nine lines with the state `not_checked`, the reason `stopped` and no result. A `stop` during the search for hosts gives such a line for some hosts: those that are an alias in the record and have no `check` line of this run. A wildcard record that is an alias gets one too. When the `stop` comes between the `check` line and the `discovery` line of one host, that `discovery` line is still written. No other one follows the `stop`.

The `outcome` of both kinds of run has one of these states:

| State | When | `reason` |
| --- | --- | --- |
| `completed` | Each domain got its lines, also when a proof or a check failed | `null` |
| `stopped` | A `stop` ended the run | `stopped` |
| `failed` | A record write failed, the run was not able to read the hosts of the record, the run was not able to start, or the answer to a `discover` did not go out within 120 seconds | `null` |
| `unknown` | The gateway ended first, or it was not able to write the line. Its next start writes the line | `null` |

A `refusal` line has one of these reasons. A request refused before its operation starts can also have a reason that all operations share, such as `malformed_request`. The `no_role` line of a user without a role names no operation ([Requests without a role](#requests-without-a-role)).

| Reason | `action` | When |
| --- | --- | --- |
| `scope_file_invalid` | all four | The scope file is missing, unreadable or invalid |
| `not_in_scope` | `domain_add`, `domain_prove`, `discover` | The scope file does not have the domain |
| `not_available` | `domain_add` | The request asks for a proof by file, which is not built yet |
| `domain_exists` | `domain_add` | The domain has a token |
| `no_token` | `domain_prove`, `discover`, `domain_daily` with a `corr` | The domain has no token |
| `not_proved` | `discover` with a `corr` | The proof check of the run failed |
| `proof_lapsed` | `discover` | The domain is lapsed. With a `corr`, the proof check of the run made it lapse |
| `stopped` | `discover`, `domain_daily` | The gateway is stopped |
| `run_in_progress` | `discover` | A run of domains is going or waits |
| `chain_queued` | `domain_daily` | Another run waits already |
| `no_domain` | `domain_daily` | The scope file has no domain |
| `lookup_unavailable` | `domain_prove`, `discover`, `domain_daily` | The lookup service gave no answer or refused the request |
| `lookup_bad_output` | `domain_prove`, `discover`, `domain_daily` | The answer of the lookup service does not have the form of its messages |

## Fields of the version 4 lines

Version 4 adds no key to a line. Its new fields live in `inputs` and `outputs`. `inputs` also holds `caller` and `request`, as on every line of a request. Two earlier kinds, `intent` and `approval`, get a new action each.

| Kind | `action` | Fields in `inputs` | Fields in `outputs` |
| --- | --- | --- | --- |
| `intent` | `model_call` | `task`, `route`, `prompt_sha256`, `prompt_bytes`, `template_sha256`, `input_sha256`, `config_sha256` | none |
| `model_call` | `model_test`, `draft_new` or `model_evaluate` | the fields of the `intent` line, and `url`, `model`, `model_sha256`, `model_file` (`matched`, `not_checked` or `remote`). A call on the hosted route adds `kind`, `providers`, `request_fields`, `confirmed` | `output_sha256`, `output_bytes`, `http_status`, `elapsed_ms`, `input_tokens`, `output_tokens`, `model_reported`, `cost_microusd`, `cost_source`, `month_spent_microusd`, `reason` |
| `draft` | `draft_add` or `draft_new` | `id`, `origin`, `source`, and for a model draft `model_call`, the fingerprint of the `model_call` line | `digest`, `valid`, `reason`, `packages`, `marks` |
| `approval` | `check_approve` | `digest` | `id`, `class`, `origin` |
| `withdrawal` | `check_withdraw` | `id` | `digest` |
| `evaluation` | `model_evaluate` | `runs`, `route`, `url`, `eval_set_sha256`, `config_sha256`, `model`, `model_sha256`, `model_file` | `meets_default_bar`, `meets_option_bar`, and `fixtures`, an object that maps each fixture name to its counts `accepted`, `failed` and `wrong_in_input` |

The `intent` line comes before the call starts, and the `model_call` line after it ends. A field whose name ends in `_sha256`, and `digest`, hold a SHA-256 value in lower-case hexadecimal. The line names a prompt, an advisory or an answer by its digest and does not hold the text. The design section [New and changed kinds](designs/models_local_operation.md#new-and-changed-kinds) gives the meaning of each field.

The readers of the chain do not check these fields. The gateway writes the lines of `draft_add`, `check_approve` and `check_withdraw`. The lines of `draft_new`, `model_test` and `model_evaluate` are not built yet, and their reasons come with the code that writes them.

### Lines of check files

A draft is a check file that a person wrote or imported. It runs only after an approver approves it, and an approved file does not run yet. The `target`, `corr` and `state` of these lines are `null`.

*   The `draft` line has `origin` `person` or `osv`. `source` is `null` for a person's file. For an import, it is an object with `kind` `osv`, `sha256`, `osv_id` and `map`. The gateway records it as the caller states it and checks only its form. When a digest has several `draft` lines, the first gives the origin that counts, and the latest gives `id` and `valid`. `id` is `null` when the file does not hold exactly one check with a valid id.
*   `valid` says whether the file can be approved. When it is false, `reason` is one line of at most 512 bytes that says why, and `packages` is empty. That reason names the key and the position, such as `not TOML: line 3, column 7`, and quotes nothing from the draft. Only the answer to the caller has the full message. Otherwise `reason` is `null`, and `packages` lists each `{"package","distribution","fixed_version"}` that the file compares. `marks` is `null`.
*   The `approval` line approves the bytes with the digest of `inputs.digest`. Its `class` is always `human-only`. A `fix_approve` line has the kind `approval` too, so the `action` tells the two apart.
*   The `withdrawal` line ends the approval of `inputs.id`, whose file `outputs.digest` names.

A file is approved from its `check_approve` line until a `check_withdraw` line of the same id. An id is approved at most once.

Every line leaves the field `text` out of `request`, whatever the operation is, so the record does not hold the text of a draft. This includes a refused draft and a request with a misspelled `op`. A refused text is stored nowhere, with one exception. When the last sync of the content folder fails, the reason is `content_failed` and the complete file stays there. The gateway keeps every other field of a request, so a secret in another field stays in the record.

A refusal line of these operations has `reason` in `outputs`, and `id` when the gateway knows it. Beside the reasons of every request, such as `not_allowed`, these occur:

| Reason | `action` | When |
| --- | --- | --- |
| `input_too_large` | `draft_add` | The text is over 24 KiB |
| `input_not_text` | `draft_add` | The text has a control character other than tab, line feed and carriage return |
| `id_taken` | `draft_add`, `check_approve` | The id belongs to a built-in check, or an earlier `check_approve` line names it, withdrawn or not. `draft_add` accepts the exact bytes of a file that is approved now |
| `content_failed` | `draft_add` | The gateway failed to store the text |
| `draft_unknown` | `check_approve` | No `draft` line names the digest, or its content file is missing or does not match |
| `draft_invalid` | `check_approve` | The latest `draft` line of the digest says that it is not valid, or the file does not parse now |
| `too_many_checks` | `check_approve` | 16 files are approved already |
| `too_many_reads` | `check_approve` | With this file, the approved files add more than 20 reads to those of the built-in checks |
| `not_approved` | `check_withdraw` | No approved file has the id |

### Content fields

These fields, and only these, name a stored prompt, advisory, answer or draft by the SHA-256 of its bytes:

| Kind | `action` | Field | `null` allowed |
| --- | --- | --- | --- |
| `intent` | `model_call` | `inputs.prompt_sha256` | no |
| `intent` | `model_call` | `inputs.input_sha256` | no |
| `model_call` | any | `outputs.output_sha256` | yes, for a call with no answer |
| `draft` | any | `outputs.digest` | no |
| `approval` | `check_approve` | `inputs.digest` | no |

The gateway writes the fields of the `draft` and `approval` lines. Those of the `intent` and `model_call` lines are not built yet.

The other digests of a line name things that are not stored, such as `template_sha256`, `config_sha256` and `source.sha256`, the digest of an imported record. The inputs of a `model_call` line repeat the digests of its `intent` line. The `digest` of a `withdrawal` line repeats the one of the draft. The check of an audit folder reads the content fields ("Verifying an audit folder"). `verify_chain` and the Python verifier do not.

### Content files

The gateway stores the text of each draft in the folder `/var/lib/seawall/content/`, outside the record. The name of a file is the SHA-256 of its bytes, and a content field holds it.

The chain covers the digests and not the files. To check a file, compare its SHA-256 with the line that names it. `sha256sum <file>` prints it. The gateway ignores a file that no line names, such as one whose `draft` line the gateway failed to write. A file named `<digest>.new` is an unfinished write, and the next start of the gateway removes it. A caller can add the bytes of an approved file again with `draft_add`. The gateway then replaces a missing or damaged file, and writes one more `draft` line. The verifier does not read this folder. It reads the stored content only in an audit folder.

## Fields of the version 5 lines

Version 5 adds no key to a line. It brings the kind `decline` and two fields in the `outputs` of `check` lines, which "Declined findings in check lines" describes. A later gateway adds a third field, `checks_without_rule`, and two fields in the object `scan` of a result, `left_out` and `left_out_more`. It still writes version 5, because the readers do not check `outputs`.

### Lines of a declined plan

A `decline` line has `component` `gateway`, `action` `fix_decline`, `target` the name of the target, and `corr` the plan id. `inputs` holds `caller` and `request`, as on every line of a request:

*   `inputs.caller.user` is the approver who declined the plan. It is `null` when the machine has no name for the user id.
*   `inputs.request.reason` is the reason that the approver gave, or `null`. It has at most 600 characters on one line. No signature covers the reason or the name.

`outputs` holds the plan with the same fields as the `check` line that made it: `plan_id`, `check`, `argument`, `step`, `params`, `reachability_affecting`, `guard_delay`, `health`, `expires`, `block` and `block_sha256`. It has no `reason`, because that field holds a reason code on other lines. One field is new:

*   `commands_sha256`: the SHA-256 of the commands by hand that `seawall` printed after the decline, in 64 lower-case hexadecimal characters.

The input of `commands_sha256` is the text in UTF-8, from `BY HAND ON` to its last line feed. The line `Declined. ...` before it is not part of it. `seawall fix manual <plan>` prints the same bytes for the declined plan while the gateway holds the plan. Another version of `seawall` can print another text, so compare with the version that was installed at the time of the line.

`commands_sha256` comes from the program that sent the request. The gateway checks only its form. The line does not say that anybody ran the commands.

A plan has at most one `decline` line. No `intent` line of the plan comes before or after it. An `approval` line can come before it, when the write of the `intent` line failed after it and the plan waited again. After the `decline` line, the plan has only `refusal` lines.

An older reader refuses a record with such a line, as "Versions" says. So it never takes a decline for an approval.

### Declined findings in check lines

A `check` line can show that a declined finding is gone, while Seawall did not change that setting after the decline. Its `outputs` then have `not_changed_by_seawall`, a list with one entry for each such finding:

```json
{"plan_id":"<id>","item":"<argument or null>","since":"<time>"}
```

*   `plan_id` is the declined plan. When a finding was declined more than once, it is the last one.
*   `item` is the argument of that plan. It is `null` for a check that takes none.
*   `since` is the `time` of the first such line that showed the finding gone. Later lines copy it. It starts again when the finding came back in between.

Only the `check` lines of the runs `check` and `retest` have these entries. The `check` lines of `fix_plan` have none, so a `clean` one there starts no `since`.

In a run, the gateway adds an entry to a `clean` line. It also adds one to a `finding` line that does not have the item, when no read of the check failed. A read whose value the check cannot use counts as failed too. Its result then has a `value` and no `read_reason`.

A file that the scan left out gets no entry, because nobody looked at it. Its path is in `argument` or in `scan.left_out` of the scan's result, or below a path there. With `left_out_more`, the line does not name every mount that the scan left out, so no missing file gets an entry. For a check of the class `home_file`, no file gets an entry when `argument` names a path. That path can be the link to a home folder in another place. The scan does not follow the link, so it does not know that folder as a home folder. The rule for home folders does not cover `scan.left_out`. When a home folder moved to a network mount and a link stands at its old path, a file in it can still get an entry.

The host key of the target must be the one in the block of the declined plan. An `intent` line with action `apply` or `reverse` means that Seawall can have changed a setting. It ends the entries of that step on the target, for the same account or port.

A line has at most 20 entries. `not_changed_by_seawall_more` then holds the number of the others. Both fields are missing when there is nothing to say. They change no state.

### Checks with no rule for the release

A `check` line of a target can have `checks_without_rule` in its `outputs`. It is the number of checks of the library that do not run on the release of the target. It counts the whole library of the gateway that wrote the line, whatever the profile is. The number changes no state.

A line has no such field in three cases:

*   The number is 0.
*   The distribution of the target is not known, or the line is a gate line. When the distribution is not known, `os_release` is `null`, or a value of another form that names no distribution.
*   An earlier gateway wrote the line. The line alone does not show whether the number was 0.

`os_release` holds the full version that the target gives, such as `rocky 9.9`. On RHEL, Rocky Linux and AlmaLinux, the checks use the major release, here `rocky 9`.

### The scan in a check line

A check can read one class of the scan of the file systems, such as `setuid`. The entry of that read in `results` then has the object `scan`. It says whether the scan was whole, because the line keeps only the first 16 KiB of the value:

```json
{"class":"setuid","end":"complete","lines":2000,"count":2140,"unknown":3,"left_out":["/mnt/share"]}
```

| Field | Meaning |
| --- | --- |
| `class` | The class that the check reads |
| `end` | `complete`, or why the scan ended early or missed files: `deadline`, `unreadable` or `output_limit` |
| `lines` | The number of lines of the class that the scan printed |
| `count` | The number of all lines of the class. When it is larger than `lines`, the finding can lack files |
| `unknown` | Only for `setuid`: the number of printed files that the scan did not compare with their packages |
| `unresolved` | Only for `unowned`: the number of files whose owner or group got no answer |
| `left_out` | The mounts that the scan did not look into, such as those of a network file system or of a snap. The list has at most 64 paths. It is `[]` when there is none. A kernel file system is in it only outside its usual places, which are `/proc`, `/sys`, `/dev` and a few folders below `/run`. A folder that the scan reads, such as `/dev/shm`, is not one of them. In a container of LXC, LXD, Incus or `systemd-nspawn`, other folders are usual places too, such as `/dev/pts` |
| `left_out_more` | The number of the other mounts that the scan left out, only when it did not name all of them |

`argument` of the entry holds the paths that the scope file excludes, separated by spaces, or `null`. The `read` line of the scan has the same text. A failed read has no `scan`, and a line of an earlier gateway has none either, or one without `left_out`. The format version stays 5, because the readers do not check `outputs`.

A `clean` line covers only the files outside the paths of `argument` and `left_out`. `seawall status`, `seawall report` and the page name these paths beside the state, such as `clean, without /srv/data`.

[helper/install.md](../helper/install.md), "The scan of the file systems", explains the classes and the reasons.

## Reasons, version 2

A line that gives a reason has it in `outputs.reason`. Version 2 brings the reasons in this table, beside the reasons of version 1, such as `helper_checksum_mismatch`. Lines of versions 3 to 5 use the same reasons. A reason can appear on more than one kind.

| Reason | Kinds | When |
| --- | --- | --- |
| `requirement_not_met` | `check` | `not_checked`: a check that this check requires is not `clean` on the target |
| `no_checks_for_distribution` | `check` | `not_checked`: the target line. No check of the request ran on the target, or only checks that read nothing but the release did, such as `boot-os-supported` |
| `scan_incomplete` | `check` | `not_checked`: the scan shows no finding, and it is not whole. It ended early or missed files, the class of the check has more lines than the scan printed, or a setuid file was not compared with its package. The object `scan` of the result shows the cause |
| `owner_lookup_failed` | `check` | `check_failed`: the scan shows no file without an owner. For at least one file, `getent` gave no answer for the owner or the group |
| `deadline` | `check` | `check_failed`: the time for the target ran out before every read arrived |
| `helper_too_old` | `check`, `refusal` | `not_checked` when the previous helper does not know a fact that the check reads, or an id in its argument, and no read failed for another reason. The refusal of `fix_plan` on a target with the previous helper |
| `read_failed` | `check`, `refusal` | `check_failed`: a read failed or was partial. The refusal of `fix_approve` when the gateway failed to read the target before the step. `outputs.detail` holds the fact and the cause |
| `cannot_tell` | `check` | `check_failed`: the helper does not know what a line of a file on the target does. The `detail` of the read names the file and the line. For `accounts-home-exists` and `accounts-home-owner-mode`, a home folder is behind an automount that is not mounted. No read failed then, so there is no file and no line |
| `unexpected_value` | `check` | `check_failed`: the value does not have the form that the test needs |
| `release_unknown` | `check` | `check_failed`: the table of the ends of support does not have the Debian or Ubuntu release of the target |
| `clock_too_early` | `check` | `check_failed`: the day of the tool's machine is before the day on which the table of the ends of support was read |
| `fix_not_yet_available` | `refusal` | The refusal of `fix_plan` for a finding whose step type the helper does not perform yet. `outputs.detail` holds the advice, and the check line comes before it |
| `profile_invalid` | `check`, `refusal` | `check_failed` on every check of the last valid profile, or a refusal when the target has none |
| `profile_unknown` | `check`, `refusal` | As `profile_invalid`, when no profile file has the name. The refusal of `check` when a profile of the scope file or the request is not in the library, with `profile` in `outputs`. The refusal of one target of `scope_check` for such a profile of the scope file |
| `run_in_progress` | `refusal` | The refusal of `check` while a run of `check` is going, and of `retest` while a re-test is going. `outputs.corr` and the line's `corr` name that run |
| `run_id_failed` | `refusal` | The refusal of `check` or `retest` when the gateway failed to read `/dev/urandom` for the run's id. The refusal of `advisories_import` when it failed to do so for the id of the import |
| `no_advisory_data` | `check` | `check_failed`: no advisory data for the target's release |
| `advisory_data_stale` | `check` | `check_failed`: the advisory data is older than the limit |
| `run_stopped` | `outcome` | `not_started`: an earlier plan of the group failed, so the group stopped |
| `stopped` | `outcome` | `not_started`: `seawall stop` stopped the group |
| `plan_expired` | `outcome`, `refusal` | `not_started` when the plan's turn came after its expiry. The refusal of `fix_approve` or `fix_decline` on an expired plan, or the helper's refusal of one |
| `signature_missing` | `refusal`, `outcome` | The approval or the plan has no signature |
| `plan_malformed` | `outcome` | The helper's refusal: the plan block is not in its form |
| `plan_mismatch` | `outcome` | The helper's refusal: the plan block differs from the command |
| `host_key_mismatch` | `refusal`, `outcome` | The target offered another host key, or the helper's refusal: the block names a host key that the target does not have |
| `approvers_file_invalid` | `refusal`, `outcome` | The refusal of `fix_approve`: an approvers file of the tool's machine, `/etc/seawall/approvers` or `/etc/seawall/approvers-revoked`, is invalid. Or the reason why the gateway sent no `cancel`. Or the helper's refusal: the approvers file on the target is invalid |
| `key_unknown` | `refusal`, `outcome` | The signing key is not enrolled |
| `key_not_yours` | `refusal` | The signing key belongs to another user |
| `key_revoked` | `refusal`, `outcome` | The signing key is revoked. On an `outcome` line, the gateway sent no `cancel` for this reason |
| `signature_invalid` | `refusal`, `outcome` | The signature does not verify |
| `recipe_mismatch` | `outcome` | The helper's refusal: its recipe for the step is not the one that the approver signed |
| `plan_replayed` | `outcome` | The helper's refusal: the plan was already used |
| `plan_in_use` | `outcome` | `unknown`: another run held the plan id or its nonce, and the apply exited 3. That run can apply the step, such as a copy of the same signed block. When the copy ended before the apply and left no saved state, the apply gets `plan_replayed` instead. The outcome is `failed` when the settlement shows the block used, and the target is as before |
| `not_allowed_here` | `outcome` | The helper's refusal: the target's allow file does not allow the step |
| `allow_file_invalid` | `outcome` | The helper's refusal: the target's allow file is invalid |
| `busy` | `outcome` | Another plan's saved state holds the same object |
| `port_lost` | `outcome` | The health check after the step found a port that no longer listens or accepts a connection. `item` names it, such as `tcp/5432` |
| `unit_lost` | `outcome` | The health check after the step found a service that failed, restarted by itself, is still starting or is gone. `item` names it |
| `value_differs` | `outcome` | The fact read after the step has none of the values that the plan accepts. `item` is the value that was read |
| `advisory_parse_failed` | `refusal` | An import of advisory data was refused, for one release or for all. `outputs.cause` says why |
| `unknown_check` | `refusal` | An exception request names a check that the library does not have |
| `unknown_item` | `refusal` | An exception request names an item that the check does not have |
| `exception_invalid` | `refusal` | An exception request is not valid |

The readers do not check `outputs`, so they accept any reason, as in version 1. This table is the contract that the writers follow. A test of the `evidence` crate checks that the table names every reason of `REASONS` in `crates/evidence/src/event.rs`.

### Executor answers

An `outcome` line of a fix holds the executor's answer in `outputs.apply`, `outputs.confirm` or `outputs.reverse`. When the gateway got no answer, it writes `{"ok":false,"error":"<error>","detail":"<text>"}` there itself, with one of the two errors below. An answer with the error `auth_refused` comes from the executor: the target refused its sign-in, so no command ran there.

| `error` | When | What it says of the target |
| --- | --- | --- |
| `executor_unreachable` | The gateway got no connection to the executor. For a `confirm` or a `reverse`, it waits up to 180 seconds while the executor's queue of waiting connections is full | Nothing was sent, so this request changed nothing |
| `executor_no_response` | The gateway had a connection, and no whole answer came within 180 seconds, the connection was lost, or the answer had another form | The executor can still finish the request. The `state` is `unknown` for a confirm or a reverse. For an apply, "Recovered outcome lines" gives it |

After `executor_unreachable`, the `state` is `failed` for an apply and `unknown` for a confirm. For a reverse it is `failed`, or `unknown` when the guard timer is still armed or the plan was `unknown` before.

`outputs.cancel` can hold the same errors, on a recovered line and on the line of a failed apply. A `cancel` has the limit of 180 seconds too, and its answer does not decide the `state`. "Recovered outcome lines" gives the rule for that `state`.

### Control lines

The gateway writes one `control` line for each `stop` and each `resume` request:

*   `action` is `stop` or `resume`.
*   `inputs` holds the caller and the request, `{"op":"stop"}` or `{"op":"resume"}`, as on every line of a request.
*   `target` and `corr` are `null`.
*   `outputs` is `{"stopped":<true or false>,"was_stopped":<true or false>}`: the stop state after the request and before it.

The last `control` line of the record decides whether the gateway starts stopped.

### Recovered outcome lines

At start, the gateway writes an `outcome` line for each fix action that the record leaves open. It first asks the executor to use up the plan's signed block with `cancel`. It does not ask for a block whose key the approvers files of the tool's machine no longer accept. Then it reads the helper's facts `nonce` and `pending` on the target. Such a line has:

*   `action` `apply` or `reverse`, the action that it settles.
*   `corr` the plan id, and `target` the plan's target.
*   `inputs` `{"op":"recover"}`, because no caller asked for it.
*   `outputs` `{"plan_id":"<id>","recovered":true,"nonce":<value or null>,"cancel":<response or null>,"pending":[<plan ids>] or null,"reason":<reason or null>}`. When the target refuses the sign-in for the read, `reason` is `auth_refused`. When it refuses the one of the executor, the `error` in `cancel` is `auth_refused`.
*   `state` `failed` for an apply and `reversed` for a reverse when the plan is settled, else `unknown`.

A running gateway takes the same steps after an `apply` of `fix_approve` that the executor answered as failed, or whose answer was lost. The `outcome` line of that `apply` then has `nonce`, `cancel`, `pending` and `reason` in `outputs`, beside `plan_id`, `apply` and `health`. It has no `recovered`, and its `inputs` hold the caller and the request. Its `state` is `failed` when the plan is settled, else `unknown`. When the gateway had no connection to the executor, the line has none of the four keys.

A running gateway also takes the same steps for a `fix_settle`. It writes one `outcome` line for each `unknown` plan of the target. The line has the form of a line at start, with `recovered` true. Only its `inputs` differ: they hold the caller and the request, `{"op":"fix_settle","target":"<name>"}`. When the gateway cannot read the record, it writes one `refusal` line instead, with the reason `record_unreadable`, the target and `corr` null.

The first line of a `fix_settle` can also have `refused_before` in `outputs`. It is the number of `fix_settle` requests for the target that the gateway refused since the last line. It refuses one when the target is busy, a wait is not over or 8 plans run. Those requests have no line of their own. The number is lost when the last `unknown` plan of the target ends, or the gateway ends, before another line. So a line with no `refused_before` does not show that the gateway refused no request.

The four keys of `outputs`:

| Key | Value |
| --- | --- |
| `nonce` | `unused`, `held` or `used`, or null when the gateway did not read it |
| `cancel` | The executor's response in the form of `outputs.apply`. When the gateway cannot read the block or does not accept the signing key, it sends no `cancel`, and the value is `{"ok":false,"error":"<reason>","detail":<text or null>}` with a reason of the next table. Null when the gate of the target failed, or when the plan has no target or no block. Also null when the block expired more than 5 minutes ago, or when no time was left. No other line records the `cancel` |
| `pending` | The plan ids, or null when the gateway did not read them |
| `reason` | Why the plan's block can still run, or why a step failed. Null for a settled plan and for a plan that `pending` lists |

The gateway gives these reasons in `cancel.error` when it sent no `cancel`:

| Reason | Meaning |
| --- | --- |
| `key_revoked` | The key that signed the block is revoked |
| `key_unknown` | The key is not in `/etc/seawall/approvers`, or the `approval` line has no signature |
| `signature_invalid` | The signature does not verify over the block |
| `approvers_file_invalid` | The gateway cannot read an approvers file of the tool's machine. `cancel.detail` names the file and the cause |
| `plan_malformed` | The block is not in the form of this version, such as the block of an earlier version. `nonce` is then null |

An executor response can hold the last four reasons too, but only in `detail`, after the `error` `helper_refused`.

These values of `reason` appear only on a line with these keys:

| Reason | Meaning |
| --- | --- |
| `block_not_used` | `nonce` is `unused`, or null because the plan has no block that the gateway can read, and the block's `not-after` passed less than 5 minutes ago or not yet |
| `write_lock_held` | `nonce` is `held`: the block is used, and a run of the helper still holds the write lock of the target |
| `target_changed` | The scope file now gives the target another host, port or host key than at the approval. On a line of `fix_settle`, it gives the target another host key than the signed block has. For this plan, the gateway read nothing from the target and sent no `cancel`. A line at start never has this reason |
| `recovery_timeout` | The time for the steps, 270 seconds for a target, ended first |

Any other reason is the one of the gate or of the read that failed.

A run of `discover` or `domain_daily` with no `outcome` line gets one too, whether it was going or waiting. That line has `action` `run`, the run id as `corr`, the `target` of the `intent` line, `inputs` `{}` and state `unknown`. Its `outputs` are those of "Lines of domain assessment". `domains` lists the domains that got their line before the gateway ended, so it is empty for a waiting run.

[docs/agents.md](agents.md), "Recovery at start", "A failed apply" and "The fix_settle operation", gives the rules.

## Fingerprints and the chain

The fingerprint of a line is the SHA-256 of the line's bytes without its line feed, in lower-case hexadecimal. The `prev` of each line is the fingerprint of the line before it. The first line of the record has 64 zeros. The chain goes on across files: the first line of a file holds the fingerprint of the last line of the file before it.

The last fingerprint of the record is the fingerprint of its last line.

## Anchor file

An anchor file holds the last fingerprint that the operator stored off the machine: 64 lower-case hexadecimal characters and a line feed. The verifier ignores whitespace around the fingerprint. The command `seawall evidence anchor <file>` writes this format. [crates/evidence/tests/sample/v1/last-fingerprint](../crates/evidence/tests/sample/v1/last-fingerprint) is an example.

## Running the verifier

The verifier needs Python 3.9 or newer and nothing outside the standard library:

```sh
python3 scripts/verify_chain.py [--anchor <file>] <record directory>
```

It checks every line in order and stops at the first failure. For each line it checks the line feed, UTF-8, the nesting depth, the keys and their order, the types, `v`, the kind and its state under the line's version, that `v` is not lower than the `v` of the line before, `seq` and `prev`.

| Exit | Last line of the output | Meaning |
| --- | --- | --- |
| 0 | `verify_chain: OK <fingerprint>` | The chain is whole. The fingerprint is the last one. |
| 0 | `verify_chain: OK <fingerprint> anchor matches` | The chain is whole, and its last fingerprint equals the anchor. |
| 1 | `verify_chain: FAIL <file>:<line>: <reason>` | A line is malformed, or the chain breaks at this line. Line 0 names a problem of the file itself, such as a missing file or an empty file before the last. |
| 1 | `verify_chain: ANCHOR MISMATCH last <fingerprint> anchor <fingerprint>` | The chain is whole, but its last fingerprint differs from the anchor. |
| 2 | `verify_chain: ERROR <what>` on standard error | A missing directory, an unreadable file or an anchor file that does not hold a fingerprint. |
| 2 | `verify_chain: error: <what>` on standard error, after the usage line | A usage error, such as an unknown option or a missing record directory. |

An edited line breaks the chain at the next line, whose `prev` no longer matches. A removed line or two swapped lines break it at the first line out of place, through `seq` or `prev`.

## What the verifier does not check

The crate's `verify_chain` also rebuilds each line from its fields and compares the bytes. In this way it checks the whitespace between tokens, the order of the keys inside `inputs` and `outputs` and the escaping of strings. The Python verifier leaves that canonical check out, because Python and `serde_json` print some numbers differently, such as `1e+20` against `1e20`. The fingerprints cover the raw bytes, so an edit of a line still breaks the chain.

## What the chain cannot show

No later line holds the fingerprint of the last line. Without an anchor, the chain cannot show these changes:

*   The last line edited.
*   The last line removed, or the last few lines removed.
*   The last file removed.
*   The whole record removed or replaced by a directory with no record file.

Only an anchor that the operator stored off the machine shows them, as `ANCHOR MISMATCH`.

## The audit folder

An audit folder holds a copy of a record for an auditor, with the stored content that the record names. The command that writes one, `seawall evidence export --audit`, is not built yet. The folder holds:

*   `manifest.json`: the file list.
*   `record/`: the record files, and no other file.
*   `content/`: one file for each digest that a content field of the record names. The file name is the digest. The folder is there only when the file list says that content is included.
*   Any other file that the file list names, such as `README.txt`.

The file list is one JSON object with exactly these keys:

| Key | Value |
| --- | --- |
| `content` | `true` when the folder holds the stored content, else `false` |
| `exported` | the export time, a string that is not empty |
| `files` | a list of `{"path","sha256","size"}`, one for every other file of the folder |
| `installation` | the installation identifier of the last record line, or `null` for a record with no line |
| `last_fingerprint` | the last fingerprint of the record, or 64 zeros for a record with no line |
| `release` | the release tag of the `seawall` binary that wrote the folder, or `null` |

The file list has one spelling: UTF-8, sorted keys, an indent of two spaces and one line feed at the end, as `serde_json` prints it. Any other spelling, an unknown key and a duplicate key are refused. The list has at most 16 MiB, which is enough for about 70,000 files.

*   `files` is sorted by path in byte order, with no path twice. The list does not name itself.
*   A path is relative to the folder and has at most 255 bytes, with `/` between its parts. Each part has only the characters `A-Z a-z 0-9 . _ -`, and is neither `.` nor `..`.
*   A path under `record/` is the name of a record file. A path under `content/` is a digest in lower-case hexadecimal.

## Verifying an audit folder

Run `seawall` from inside the folder. It needs no installation, no configuration and no gateway, and it writes nothing:

```sh
seawall evidence verify --anchor <file> --content content --manifest manifest.json record
```

Give `--content` also for a folder without stored content. The command then does not read that path. Without `--anchor`, it does not compare the record with an anchor. To check a copy of a record that has no file list, leave out `--content` and `--manifest`:

```sh
seawall evidence verify --anchor <file> <record directory>
```

The record directory must hold a record file, and no entry named `manifest.json` or `record`. So the audit folder itself fails with `record_missing` when you give it without a file list.

Add nothing to the folder. Keep the anchor outside it, because an anchor from inside the folder proves nothing. Keep a `seawall` binary that you downloaded outside the folder too, and run it by its path.

With a file list, the command refuses an anchor from inside the folder with `anchor_inside`, also under another path of the same file. It cannot tell a copy of such an anchor from one that was stored elsewhere. Take the anchor from the place where the operator stored it. Without a file list, the command does not check the place of the anchor.

An added file fails the check with `file_unlisted`, and the detail names the path. On macOS, the Finder can add a file `.DS_Store`, which fails too.

The command checks a copy, so it reads the record once. On a record that the gateway still writes, it can meet a line that is not finished and fail with `record_malformed`.

The checks run in this order and stop at the first failure:

1.  `manifest`, the first part: the form of the file list, then the names in the folder against the list. A link is refused before the command opens any other file. The record and content folders of the command must be the ones beside the file list.
2.  `chain`: every line of the record, as in "Running the verifier", and its canonical form.
3.  `anchor`: that the anchor is not a file of the audit folder, then the last fingerprint against the anchor.
4.  `manifest`, the second part: `last_fingerprint` and `installation` against the record, then the size of each file, then the SHA-256 of each file.
5.  `content`: the name of each content file against its bytes. Then every digest of a content field must have its file, and a content field must name every content file.

A check that passes exits 0 and prints one line for each check, then the last fingerprint:

```text
chain: ok <fingerprint>
anchor: ok
manifest: ok 7 files
content: ok 4 files
fingerprint: <fingerprint>
```

The line for `anchor`, `manifest` or `content` says `not given` when the command did not get that file. The line for `content` says `not included` when the file list has `content` `false`.

A failure exits 1 and prints `<check>: <reason>`, with the detail on standard error. [agents.md](agents.md), "seawall evidence verify", gives the output with `--json`.

The detail says what is wrong. For a listed file, it names the path. For a content field, it names the `seq` of the line and the field. The detail is printable ASCII, and any other character is written as its escape. It has at most 1024 characters, and a longer one is cut and ends in `...`.

| Check | Reason | When |
| --- | --- | --- |
| `chain` | `record_io` | The record cannot be read |
| `chain` | `record_missing` | The command got no file list, and the folder holds no record file or has an entry named `manifest.json` or `record` |
| `chain` | `record_malformed` | A line is not in the record format |
| `chain` | `record_broken` | The chain breaks at a line |
| `chain`, `manifest` | `link_refused` | A record file, the file list or another entry of the folder is a link |
| `chain`, `manifest` | `special_refused` | One of them is not a regular file, such as a named pipe |
| `anchor` | `anchor_invalid` | The anchor file cannot be read, has more than 4096 bytes or holds no fingerprint |
| `anchor` | `anchor_inside` | The command got a file list, and the anchor is a file of the audit folder, also through a link or under another path |
| `anchor` | `anchor_mismatch` | The last fingerprint of the record differs from the anchor |
| `manifest` | `manifest_unreadable` | The file list cannot be read |
| `manifest` | `manifest_too_large` | The file list has more than 16 MiB |
| `manifest` | `manifest_invalid` | The file list is not in the form of "The audit folder" |
| `manifest` | `path_refused` | A path of the list leaves the folder, or breaks another rule for paths |
| `manifest` | `folder_mismatch` | The record or content folder of the command does not exist, or is not the one beside the file list |
| `manifest` | `file_unlisted` | The folder holds a file or a folder that the list does not name |
| `manifest` | `file_missing` | The list names a file that the folder does not hold |
| `manifest` | `file_unreadable` | A file or a folder cannot be read |
| `manifest` | `fingerprint_mismatch` | `last_fingerprint` differs from the record |
| `manifest` | `installation_mismatch` | `installation` differs from the last line of the record |
| `manifest` | `size_mismatch` | The size of a file differs from its entry |
| `manifest` | `digest_mismatch` | The SHA-256 of a file differs from its entry |
| `manifest` | `entry_mismatch` | The same for a content file whose bytes still match its name, so its entry changed |
| `content` | `content_field_invalid` | A content field is missing or holds no digest |
| `content` | `content_name_mismatch` | The bytes of a content file do not match its name |
| `content` | `content_missing` | The record names a content file that the folder does not hold |
| `content` | `content_unnamed` | No line of the record names a content file |

Only a content file has its digest in its name. For any other file, `digest_mismatch` covers an edited file and an edited entry, because the command cannot tell them apart. `size_mismatch` covers both for every file.

## What the check of an audit folder cannot show

*   The file list is not signed. An anchor that you keep elsewhere protects the record, and the digests of the record protect the stored content. Nothing else protects `exported`, `release` and the files outside `record/` and `content/`.
*   Without an anchor, the person who made the folder can make a whole new one that passes.
*   The command assumes that nobody changes the folder while it runs. It reads each record file whole into memory.
*   The check shows that nothing changed. It does not show that an approval or an answer was right.

## The fixed samples

[crates/evidence/tests/sample/](../crates/evidence/tests/sample/) holds five records and one audit folder, each with its last fingerprint in `last-fingerprint`:

*   `v1/`, the version 1 sample: seven version 1 lines in two files, one line of each kind of version 1 but `control`. It is frozen: no test rewrites it.
*   `mixed/`, the mixed sample: the version 1 sample, continued with version 2 lines. It adds one line of each kind and one `outcome` line with each state that version 2 brings. It also adds a `check` and an `approval` line with version 2 fields. The version 1 sample is a byte prefix of it. It is frozen too.
*   `v3/`, the version 3 sample: the mixed sample, continued with seven version 3 lines. Three are `proof` lines: one for each state, `null` included. The others are a `discovery` line, a `check` line of a domain, and an `outcome` line each for `completed` and `stopped`. The mixed sample is a byte prefix of it. The version 3 sample is frozen too.
*   `v4/`, the version 4 sample: the version 3 sample, continued with eight version 4 lines. Three are `model_call` lines, one for each state. The others are a `draft`, a `withdrawal` and an `evaluation` line, the `intent` line of a call and the `approval` line of a draft. The version 3 sample is a byte prefix of it. The version 4 sample is frozen too.
*   `v5/`, the version 5 sample: the version 4 sample, continued with two `decline` lines, one with a reason and one without. The version 4 sample is a byte prefix of it.
*   `audit/`, the sample audit folder: `export/` holds a file list, a `README.txt`, a record in two files and four content files. Its `last-fingerprint` lies beside `export/`, as an anchor does.

The Rust tests `v1_sample_written_by_the_crate`, `mixed_sample_written_by_the_crate`, `v3_sample_written_by_the_crate`, `v4_sample_written_by_the_crate` and `v5_sample_written_by_the_crate` in [crates/evidence/tests/chain_tests.rs](../crates/evidence/tests/chain_tests.rs) write the same events with the crate and compare the files byte for byte. The tests `v1_sample_verified_by_the_crate`, `mixed_sample_verified_by_the_crate`, `v3_sample_verified_by_the_crate` and `v4_sample_verified_by_the_crate` check the samples with the crate's `verify_chain`. For the version 5 sample, `v5_sample_written_by_the_crate` does that too. [scripts/tests/test_verify_chain.sh](../scripts/tests/test_verify_chain.sh) runs the Python verifier on the five samples and on edited copies of them. It also runs it on the record of the sample audit folder.

The test `audit_sample_written_by_the_crate` in [crates/evidence/tests/audit_tests.rs](../crates/evidence/tests/audit_tests.rs) writes the audit folder and compares it byte for byte. The other tests of that file check the folder and changed copies of it.

After an intended change of the line format, rebuild the version 5 lines of `v5/` and commit them:

```sh
EVIDENCE_BLESS=1 cargo test -p evidence --locked --test chain_tests v5_sample_written_by_the_crate
```

Before it writes anything, the test checks that the version 4 sample is still a byte prefix of the record that it wrote. So a rebuild changes only the version 5 lines.

After an intended change of the audit folder, rebuild `audit/` and commit it:

```sh
EVIDENCE_BLESS=1 cargo test -p evidence --locked --test audit_tests audit_sample_written_by_the_crate
```
