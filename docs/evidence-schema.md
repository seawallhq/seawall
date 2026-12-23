# Evidence record format

This page describes the record of Seawall for a reviewer who has only the record and this repository. The reasons for the format of version 1 are in the design section [Record](designs/seawall.md#record). Version 2 comes from the design section [Record](designs/check_library.md#record) of the check library. Version 3 comes from the design section [Record](designs/domain_assessment.md#record) of domain assessment. Version 4 comes from the design section [Record](designs/models_local_operation.md#record) of models and local operation. The writer is the `evidence` crate in [crates/evidence/](../crates/evidence/), and the verifier that needs only Python is [scripts/verify_chain.py](../scripts/verify_chain.py).

## Files

The record is one directory. Its files are named `evidence-NNNNNN.jsonl`, with six digits, numbered from `evidence-000001.jsonl` with no gap. The readers ignore every other name in the directory, and a number with another spelling, such as `evidence-1.jsonl`, does not count.

*   The writer rotates by size. When the next line takes the highest-numbered file past the size limit, the writer starts the next file. A line longer than the limit still goes into an empty file.
*   Only the last file can be empty. An empty file before the last one is malformed.
*   A directory with no record file is an empty chain. Its last fingerprint is 64 zeros.

## Lines

Each line is one JSON object in UTF-8 and ends with one line feed. The object has exactly these 13 keys, in this order, with no whitespace between tokens:

| Key | Type |
| --- | --- |
| `v` | integer from `1` to `4`, the version of the line |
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

Each line carries its own version in `v`, and the readers check each line under the rules of its own version. The gateway writes every new line as version 4, also a line of an earlier kind.

A record that an older gateway wrote keeps its lines of versions 1 to 3, and the writer goes on from its last line. The next line has the next `seq` and the fingerprint of that older line in `prev`. So one record can hold lines of all four versions, in the order of the versions. The keys, the fingerprints and the chain are the same in every version.

A line's `v` is never lower than the `v` of the line before it, also across files. A version 1 line after a version 2 line is malformed: `v is 1, lower than v 2 of the previous line`.

A gateway, a command line or a verifier that knows only versions 1 to 3 refuses a record that has a version 4 line. The error gives the first such line and the reason `v is 4, not from 1 to 3`. An older gateway does not start on such a record.

Upgrade all three before you read the record. A downgrade is not supported.

## Kinds and states

| Kind | Versions | States |
| --- | --- | --- |
| `check` | 1 to 4 | `finding`, `clean`, `not_checked` or `check_failed` |
| `outcome` | 1 | `applied`, `reversed`, `failed` or `unknown` |
| `outcome` | 2 | the four of version 1, and `not_started`, `watch_passed` or `watch_failed` |
| `outcome` | 3 and 4 | the seven of version 2, and `completed` or `stopped` |
| `intent`, `refusal`, `approval`, `placed`, `removed`, `control` | 1 to 4 | `null` |
| `run`, `read`, `exception`, `data_import` | 2 to 4 | `null` |
| `proof` | 3 and 4 | `proved`, `not_proved` or `null` |
| `discovery` | 3 and 4 | `null` |
| `model_call` | 4 | `answered`, `failed` or `refused` |
| `draft`, `withdrawal`, `evaluation` | 4 | `null` |

A kind is malformed in a line of a version that does not have it, such as `kind run does not exist in version 1`. A state that the kind does not allow in the line's version is malformed too, such as `kind outcome does not allow state not_started in version 1`. A `v` outside 1 to 4 is malformed: `v is 5, not from 1 to 4`.

What each kind of version 1 records is in the design section [Record](designs/seawall.md#record). The kinds of version 2 record these events:

*   `run`: a run of checks started, completed or stopped.
*   `read`: the gateway read one fact on a target, in a run of checks.
*   `exception`: an approver added or removed an exception.
*   `data_import`: the gateway imported advisory data.

The kinds of version 3 record these events:

*   `proof`: the gateway made the token that proves control of a domain, or checked it. A line for a new token has state `null`. A line for a check has state `proved` or `not_proved`.
*   `discovery`: a run found, changed or lost a host of a domain.

The `outcome` states `completed` and `stopped` give the end of a run on domains. "Lines of domain assessment" gives the fields of the lines that the gateway writes today. It writes no `discovery` line yet. Its fields come with the code that writes them.

The kinds of version 4 record these events:

*   `model_call`: a call to a model ended. The state is `answered` when the model gave a usable answer and `failed` when it did not. It is `refused` when the model service refused the call.
*   `draft`: a draft of a check file was stored.
*   `withdrawal`: an approver withdrew an approved check file.
*   `evaluation`: an evaluation of a model ended.

The gateway writes the `draft` and `withdrawal` lines of check files, and the `approval` line of a check file. The readers accept the other kinds of version 4, but no part of the tool writes them yet.

## Fields in outputs, version 2

Version 2 adds no key to a line. Its new fields live in `outputs`, and lines of versions 3 and 4 have them too:

| Kind | Fields in `outputs` |
| --- | --- |
| `run` | `phase` (`started`, `complete` or `stopped`), `targets`, `profiles`, `hosts` on the `started` line only, and `advisories` on the `complete` or `stopped` line only |
| `read` | `fact`, `argument`, `status`, and `value` when it is at most 16 KiB, or else `value_head` (its first 16 KiB), `bytes` and `sha256` |
| `check` | `profile` (the target's profile, or `requirement` for a check outside it that a check of the profile requires), `reads` (the `seq` of each read line used), `results` (at most 200 items, or 500 for packages, then `result_count`), `reason`, `exceptions` (the `seq` of each exception line that covered items when the line was written) and `uncovered_items` (the item keys that no exception covered then) |
| `exception` | `outputs` is empty. The request is in `inputs`: `check`, `items` (a list of item keys, or `["*"]` for every item), `reason` (1 to 600 characters), `expires` (a date, `YYYY-MM-DD`) and `by` (the approver's user name) for `add`, or `exception` (the `seq` of the line it removes), `reason` and `by` for `remove` |
| `data_import` | `url`, `sha256`, `fetch_time`, `feed_time` (or `null`), `data_time`, `entries`, `form_version`, and `older_than` only when the data replaced newer data |
| `approval` | `key_id`, `key_fingerprint`, `block_sha256`, `signature`, `watch_hours` |
| plan lines | `block`, the plan block that the approver signs |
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

### The request in a line

The lines of a request have `caller` and `request` in `inputs`, except the `proof`, `intent` and `outcome` lines of "Lines of domain assessment". `request` is the request as the caller sent it, without its field `text`.

When the line that the caller sent is over 64 KiB or is not a JSON object, `request` is `null`. `inputs` then has `unread`, `{"bytes":<number>,"sha256":"<hex>"}`: the number of bytes that the gateway read, and their SHA-256. The gateway reads at most 65537 bytes of a line. The refusal reason is `line_too_long`, `malformed_request` or `no_role`. An earlier gateway kept the text of such a line as a string in `request`, and its lines stay valid.

### Gate lines

The gate is the gateway's comparison of the helper installed on a target with the helpers that ship with the tool. When the target passes, the gate writes a `check` line with state `clean`. Otherwise it writes a `refusal` line with `helper_checksum_mismatch` or `helper_too_old`. From version 2 on, these lines carry three fields in `outputs`:

*   `expected`: the lines of `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` by architecture, `{"current":{"x86_64":"<hex>","aarch64":"<hex>"},"previous":{"x86_64":"<hex>","aarch64":"<hex>"}}`. `previous` is `{}` while `helper/SHA256SUMS.previous` has no line.
*   `helper_arch`: the architecture of the line that the installed checksum matched, `x86_64` or `aarch64`, or `none` when it matched no line.
*   `helper_version`: `current` or `previous`, the file of the matched line, or `none`.

The passing line also holds `host_key` and `helper_checksum`. The refusal lines also hold `reason` and `installed`, the checksum that the target printed. A version 1 gate line holds `expected` as one hex string and no `helper_arch` or `helper_version`. The `host_key_mismatch` refusal and the `check_failed` lines of the gate compare no checksum, so they have none of the three fields.

The passing line of `scope_check` also holds `approver_keys`: the approver keys of the tool's machine that the target lacks, and the revoked keys that it still enrolls. When the gateway did not compare the keys, the field gives the reason. It holds key ids and fingerprints only, and [agents.md](agents.md), "The scope_check operation", gives its fields. The passing lines of `check`, `retest` and `fix_plan` do not hold it.

## Lines of domain assessment

The gateway writes these lines for the operations `domain_add`, `domain_prove` and `domain_daily`. Each has `component` `gateway`. `corr` is the run id in the lines of a run of `domain_daily`, and `null` in every other line. A run id is `r` and 16 lower-case hexadecimal digits.

| Kind | `action` | `target` | `inputs` | `outputs` |
| --- | --- | --- | --- | --- |
| `proof`, state `null` | `domain_add` | the domain | `{"method":"dns"}` | `token` (64 hexadecimal characters), `label` (the name of the TXT record) and `value` (its text) |
| `proof`, state `proved` or `not_proved` | `domain_prove`, or `daily` in a run | the domain | `{"method":"dns"}` | `error` (text or `null`), `servers` (a list of `name`, `address` and `answer`), `cname` (`null`, or `name` and `servers`) and `lapsed` |
| `intent` | `run` | `null` | `phase` (`passive`), `trigger` (`daily`), `queued_after`, `domains`, `scope_domains`, `provider_list_date`, `data_sha256`, `allowlist_sha256`, `hello` and `nuclei_isolation` | `sessions` and `hosts` (empty lists) and `wait_seconds` |
| `outcome` | `run` | `null` | `{}` | `sessions`, `sessions_done`, `reason` and `domains` |
| `refusal` | the operation | the domain, or `null` for a request of `domain_daily` or for a request refused before its operation starts | `caller` and `request` | `reason` and `detail` (text or `null`) |

The `proof`, `intent` and `outcome` lines do not name the caller. The `refusal` lines do. A request refused before its operation starts has no `detail`.

*   `lapsed` is the state of the domain after the line. A domain lapses when a `not_proved` line comes at least one hour after the first failure. That failure is the first one since the latest `proved` line, or since the token.
*   `queued_after` is the id of the run that this run waits for, or `null`.
*   `domains` and `scope_domains` of an `intent` line list the domains of the scope file.
*   `data_sha256` covers the root hints that are built into the gateway. `provider_list_date`, `allowlist_sha256`, `hello` and `nuclei_isolation` are `null`, because a proof check uses no such data.
*   `wait_seconds` is 1800 for each domain plus 60.
*   `sessions` and `sessions_done` of an `outcome` line are 0, because these runs open no probe session.
*   `domains` of an `outcome` line lists each domain that got its `proof` or `refusal` line in the run. The order is that of the record.
*   A test build with the feature `test-ranges` adds `"test_ranges":true` to the `inputs` of the `intent` line.

A run writes its `intent` line, one `proof` or `refusal` line for each domain, and its `outcome` line. The `intent` line of a waiting run can come between the lines of the run ahead. The `outcome` has one of these states:

| State | When | `reason` |
| --- | --- | --- |
| `completed` | Each domain got its line, also when a proof failed | `null` |
| `stopped` | A `stop` ended the run | `stopped` |
| `failed` | A record write failed, or the run was not able to start | `null` |
| `unknown` | The gateway ended first, or it was not able to write the line. Its next start writes the line | `null` |

A `refusal` line has one of these reasons. A request refused before its operation starts can also have a reason that all operations share, such as `no_role`.

| Reason | `action` | When |
| --- | --- | --- |
| `scope_file_invalid` | all three | The scope file is missing, unreadable or invalid |
| `not_in_scope` | `domain_add`, `domain_prove` | The scope file does not have the domain |
| `not_available` | `domain_add` | The domain has more than 238 characters, so the name of its TXT record does not fit. Also a request for a proof by file, which is not built yet |
| `domain_exists` | `domain_add` | The domain has a token |
| `no_token` | `domain_prove`, `domain_daily` with a `corr` | The domain has no token |
| `stopped` | `domain_daily` | The gateway is stopped |
| `chain_queued` | `domain_daily` | Another run waits already |
| `no_domain` | `domain_daily` | The scope file has no domain |
| `lookup_unavailable` | `domain_prove`, `domain_daily` | The lookup service gave no answer or refused the request |
| `lookup_bad_output` | `domain_prove`, `domain_daily` | The answer of the lookup service does not have the form of its messages |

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

The readers do not check these fields. The gateway writes the lines of `draft_add`, `check_approve` and `check_withdraw`. The lines of `draft_new`, `model_test` and `model_evaluate` are not built yet, and their reasons come with the code that writes them.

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

### Content files

The gateway stores the text of each draft in the folder `/var/lib/seawall/content/`, outside the record. The name of a file is the SHA-256 of its bytes. These fields, and only these, name a content file:

*   `draft.outputs.digest` and `approval.inputs.digest` of a `check_approve` line.
*   `intent.inputs.prompt_sha256`, `intent.inputs.input_sha256` and `model_call.outputs.output_sha256` when it is not `null` (not built yet).

Every other digest names something that is not stored there, such as `source.sha256`, the digest of an imported record. The chain covers the digests and not the files. To check a file, compare its SHA-256 with the line that names it. `sha256sum <file>` prints it. The gateway ignores a file that no line names, such as one whose `draft` line the gateway failed to write. A file named `<digest>.new` is an unfinished write, and the next start of the gateway removes it. A caller can add the bytes of an approved file again with `draft_add`. The gateway then replaces a missing or damaged file, and writes one more `draft` line. The verifier does not read the folder.

## Reasons, version 2

A line that gives a reason has it in `outputs.reason`. Version 2 brings the reasons in this table, beside the reasons of version 1, such as `helper_checksum_mismatch`. Lines of versions 3 and 4 use the same reasons. A reason can appear on more than one kind.

| Reason | Kinds | When |
| --- | --- | --- |
| `requirement_not_met` | `check` | `not_checked`: a check that this check requires is not `clean` on the target |
| `no_checks_for_distribution` | `check` | `not_checked`: the target line. No check of the request ran on the target, or only checks that run on every release of its distribution did, such as `boot-os-supported` |
| `scan_incomplete` | `check` | `not_checked`: the class is empty, but the scan did not complete |
| `owner_lookup_failed` | `check` | `check_failed`: `getent` gave no answer for the owner of a file |
| `deadline` | `check` | `check_failed`: the time for the target ran out before every read arrived |
| `helper_too_old` | `check`, `refusal` | `not_checked` when the previous helper does not know a fact that the check reads, or an id in its argument, and no read failed for another reason. The refusal of `fix_plan` on a target with the previous helper |
| `read_failed` | `check` | `check_failed`: a read failed or was partial |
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
| `plan_expired` | `outcome`, `refusal` | `not_started` when the plan's turn came after its expiry. The refusal of `fix_approve` on an expired plan, or the helper's refusal of one |
| `signature_missing` | `refusal`, `outcome` | The approval or the plan has no signature |
| `plan_malformed` | `outcome` | The helper's refusal: the plan block is not in its form |
| `plan_mismatch` | `outcome` | The helper's refusal: the plan block differs from the command |
| `host_key_mismatch` | `refusal`, `outcome` | The target offered another host key, or the helper's refusal: the block names a host key that the target does not have |
| `approvers_file_invalid` | `refusal`, `outcome` | The refusal of `fix_approve`: an approvers file of the tool's machine, `/etc/seawall/approvers` or `/etc/seawall/approvers-revoked`, is invalid. Or the helper's refusal: the approvers file on the target is invalid |
| `key_unknown` | `refusal`, `outcome` | The signing key is not enrolled |
| `key_not_yours` | `refusal` | The signing key belongs to another user |
| `key_revoked` | `refusal` | The signing key is revoked |
| `signature_invalid` | `refusal`, `outcome` | The signature does not verify |
| `plan_replayed` | `outcome` | The helper's refusal: the plan was already used |
| `plan_in_use` | `outcome` | `unknown`: another run held the plan id or its nonce, and the apply exited 3. That run can apply the step, such as a copy of the same signed block. When the copy ended before the apply and left no saved state, the apply gets `plan_replayed` and the outcome `failed` instead. The target is then as before |
| `not_allowed_here` | `outcome` | The helper's refusal: the target's allow file does not allow the step |
| `allow_file_invalid` | `outcome` | The helper's refusal: the target's allow file is invalid |
| `busy` | `outcome` | Another plan's saved state holds the same object |
| `port_lost` | `outcome` | The health check after the step found a port that no longer listens or accepts |
| `unit_lost` | `outcome` | The health check after the step found a unit that failed or stopped |
| `value_differs` | `outcome` | The fact read after the step differs from the plan's value |
| `advisory_parse_failed` | `refusal` | An import of advisory data was refused, for one release or for all. `outputs.cause` says why |
| `unknown_check` | `refusal` | An exception request names a check that the library does not have |
| `unknown_item` | `refusal` | An exception request names an item that the check does not have |
| `exception_invalid` | `refusal` | An exception request is not valid |

The readers do not check `outputs`, so they accept any reason, as in version 1. This table is the contract that the writers follow. A test of the `evidence` crate checks that the table names every reason of `REASONS` in `crates/evidence/src/event.rs`.

### Control lines

The gateway writes one `control` line for each `stop` and each `resume` request:

*   `action` is `stop` or `resume`.
*   `inputs` holds the caller and the request, `{"op":"stop"}` or `{"op":"resume"}`, as on every line of a request.
*   `target` and `corr` are `null`.
*   `outputs` is `{"stopped":<true or false>,"was_stopped":<true or false>}`: the stop state after the request and before it.

The last `control` line of the record decides whether the gateway starts stopped.

### Recovered outcome lines

At start, the gateway writes an `outcome` line for each fix action that the record leaves open. It first reads the helper's fact `pending` on the target. Such a line has:

*   `action` `apply` or `reverse`, the action that it settles.
*   `corr` the plan id, and `target` the plan's target.
*   `inputs` `{"op":"recover"}`, because no caller asked for it.
*   `outputs` `{"plan_id":"<id>","recovered":true,"pending":[<plan ids>] or null,"reason":<reason or null>}`. When the read of `pending` failed, `pending` is null and `reason` holds the reason.
*   `state` `unknown` when `pending` lists the plan id or its read failed, else `failed` for an apply and `reversed` for a reverse.

A run of `domain_daily` with no `outcome` line gets one too, whether it was going or waiting. That line has `action` `run`, the run id as `corr`, `target` `null`, `inputs` `{}` and state `unknown`. Its `outputs` are those of "Lines of domain assessment". `domains` lists the domains that got their line before the gateway ended, so it is empty for a waiting run.

[docs/agents.md](agents.md), "Recovery at start", gives the rules.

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

## The fixed samples

[crates/evidence/tests/sample/](../crates/evidence/tests/sample/) holds four records, each with its last fingerprint in `last-fingerprint`:

*   `v1/`, the version 1 sample: seven version 1 lines in two files, one line of each kind of version 1 but `control`. It is frozen: no test rewrites it.
*   `mixed/`, the mixed sample: the version 1 sample, continued with version 2 lines. It adds one line of each kind and one `outcome` line with each state that version 2 brings. It also adds a `check` and an `approval` line with version 2 fields. The version 1 sample is a byte prefix of it. It is frozen too.
*   `v3/`, the version 3 sample: the mixed sample, continued with seven version 3 lines. Three are `proof` lines: one for each state, `null` included. The others are a `discovery` line, a `check` line of a domain, and an `outcome` line each for `completed` and `stopped`. The mixed sample is a byte prefix of it. The version 3 sample is frozen too.
*   `v4/`, the version 4 sample: the version 3 sample, continued with eight version 4 lines. Three are `model_call` lines, one for each state. The others are a `draft`, a `withdrawal` and an `evaluation` line, the `intent` line of a call and the `approval` line of a draft. The version 3 sample is a byte prefix of it.

The Rust tests `v1_sample_written_by_the_crate`, `mixed_sample_written_by_the_crate`, `v3_sample_written_by_the_crate` and `v4_sample_written_by_the_crate` in [crates/evidence/tests/chain_tests.rs](../crates/evidence/tests/chain_tests.rs) write the same events with the crate and compare the files byte for byte. The tests `v1_sample_verified_by_the_crate`, `mixed_sample_verified_by_the_crate`, `v3_sample_verified_by_the_crate` and `v4_sample_verified_by_the_crate` check the samples with the crate's `verify_chain`. [scripts/tests/test_verify_chain.sh](../scripts/tests/test_verify_chain.sh) runs the Python verifier on the four samples and on edited copies of them.

After an intended change of the line format, rebuild the version 4 lines of `v4/` and commit them:

```sh
EVIDENCE_BLESS=1 cargo test -p evidence --locked --test chain_tests v4_sample_written_by_the_crate
```

Before it writes anything, the test checks that the version 3 sample is still a byte prefix of the record that it wrote. So a rebuild changes only the version 4 lines.
