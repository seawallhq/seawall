# Checklist: plan block and signature checking (CL1 task 2)

Macro task: 01a28d90-a7ca-7482-95c9-4764b4dcbe91
Task id: test-2370
Branch: task/test-2370
Review baseline: 1678adaced2126eb8710541ec8b8776680d27b14
Design sections for the reviewers: [check_library.md](../../designs/check_library.md) "How the tasks are cut" (HS1, MS1, AN1, DOC1), "Order and dependencies", "Shared interfaces and where they are first defined" (the plan block and `SSHSIG` checking), "CL1 Approver-signed plans and record version 2" ("Pass when", "Interfaces": "Executor to helper", "Tasks." task 2), "Approver-signed plans" (the approver's key, the approvers file, the fact `approver_keys`, the plan block, signing, the helper's refusal table), "Facts" (the `approver_keys` rows), "Record" (the signature reasons), "Threat model", "Decisions" (helper dependencies and shared crate), "The Rust helper" (code rules)
AGENTS.md rules for the reviewers: [AGENTS.md](../../../AGENTS.md) "Build and test" (step 4 `deny`, step 5 `gitleaks`, step 10 `helper-build`), rule 3 (Records), rule 10 (No AI attribution), rule 11 (Commits), rule 12 (Small tasks: CL0 is on `main`), rule 13 (Only P0 and P1 block), rule 17 (Contested findings), rule 18 (Documentation is part of the change, with the writing audit), rule 20 (Newest versions)

## Goal

Add to `crates/protocol` the one shared form of the plan block, `SSHSIG` and OpenSSH public key parsing, the signature check `verify(block, signature, enrolled) -> Result<KeyId, SigError>` for `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`, and the parser of `/etc/seawall-target/approvers` with the value form of the fact `approver_keys`. Nothing calls the new code yet: the helper (task 3) and the gateway, executor and command line (task 4) use it later. No behavior of any binary changes.

## Dependency

CL0 (M3) is merged: its last task, TEST-2365, merged as 1678ada, the review baseline. The branch starts at 1678ada with a clean tree. No code of an unmerged task is needed.

## Decisions

*   **`ed25519-dalek` features.** The newest stable release on crates.io on 2026-12-19 is 3.0.0 (2026-07-06, BSD-3-Clause), the version `Cargo.lock` already holds through `ssh-key`. Its features are `alloc`, `batch`, `default` (`fast`, `zeroize`), `digest`, `fast`, `hazmat`, `legacy_compatibility`, `pem`, `pkcs8`, `rand_core` and `serde`: there is no `std` feature (the crate is `no_std`). So `crates/protocol/Cargo.toml` names `ed25519-dalek = { version = "3.0.0", default-features = false }` with no feature. The "`std`" of task 2's line is corrected in the design to "default features off". `VerifyingKey::from_bytes` and `verify_strict` need no feature. Tests build signing keys with `SigningKey::from_bytes` and the `Signer` trait, which also need no feature, so no dev-dependency is added.
*   **Base64.** No base64 crate is added (the helper's dependency rule, "Decisions": `std`, `rustix`, `sha2`, `ed25519-dalek`, `crates/protocol`). `sshsig.rs` holds a small strict decoder (standard alphabet, padding required on armored data, none on fingerprints, non-canonical trailing bits refused) and the unpadded encoder of the fingerprint.
*   **`approver_keys` stays out of `Fact` and `FACTS` in this task.** `Fact` is matched exhaustively in `crates/helper/src/inspect.rs`, `FACTS` is compared with the first slice's list in `crates/checks/tests/format_tests.rs` and counted in `crates/gateway/src/read.rs`, and the gateway accepts every name in `FACTS` as a read. With a variant here, the gateway sends a fact that the helper cannot read, and three crates outside this task need edits. So `facts.rs` gets the fact's value form only: `ValueForm::ApproverKeys` and the name constant `APPROVER_KEYS`. Task 3, which implements the fact in the helper (`inspect.rs`, "Modify: `approver_keys`"), adds the `Fact` variant and the `FACTS` entry with those tests. MS1 holds: `MILESTONE` stays 0, and `format_tests.rs`'s assertion that a comparison at milestone 1 fails on `approver_keys` stays true.
*   **The value of `approver_keys`** (`ValueForm::ApproverKeys`): `none` when the file has no key line. Or one line `<key id> SHA256:<43 base64 characters>` per key, in file order, 1 to 64 lines. Or `invalid <reason>`. The reasons are a closed list in `parse/approvers.rs`: `bad_line`, `too_many`, `duplicate_id`, `duplicate_key`, `too_big` from the text, and `missing`, `not_regular`, `bad_owner`, `bad_mode` for the file checks that the helper does in task 3. The form check accepts exactly these.
*   **The approvers file parser** (`parse/approvers.rs`, a pure function over text, as the other parsers): `parse(text) -> Result<Vec<Approver>, ApproversError>`, with `Approver { id: KeyId, key: PublicKey }` and `ApproversError::reason() -> &'static str`.
    *   A line is `#` and anything, or `<key id> <key type> <base64 public key>` with an optional ` <comment>`, fields separated by one space. The comment is the rest of the line after the space that follows the base64 key: one or more printable ASCII characters, spaces included. Any other line, an empty line included, is `bad_line` (the design: "a line of another form is invalid"). The text ends with a line feed or is empty. A carriage return or a byte outside printable ASCII is `bad_line`.
    *   The key id matches `^[a-z0-9][a-z0-9-]{0,31}$`. The key type is `ssh-ed25519` or `sk-ssh-ed25519@openssh.com` and equals the type inside the decoded blob. The blob parses as a public key of that type with no trailing byte.
    *   More than 64 key lines is `too_many`. A key id twice is `duplicate_id`. The same public key under two ids is `duplicate_key`. Text over 64 KiB (`MAX_OUTPUT`) is `too_big`.
    *   `approver_keys_value(&[Approver]) -> String` gives the fact's value, `none` for an empty list.
*   **Public keys and fingerprints** (`sshsig.rs`): `PublicKey::Ed25519([u8; 32])` and `PublicKey::SkEd25519 { key: [u8; 32], application: String }`, parsed from the OpenSSH wire form (`string` type, `string` 32-byte key, and for `sk` `string` application). `PublicKey::fingerprint()` is `SHA256:` and the unpadded base64 of the SHA-256 of the blob, as `ssh-keygen -l` prints it. The test checks it against `ssh-keygen -lf` of the committed public keys. `KeyId` is a newtype over the checked key id string.
*   **`SSHSIG`** (`sshsig.rs`), per OpenSSH's `PROTOCOL.sshsig`: the armor `-----BEGIN SSH SIGNATURE-----`, base64 lines, `-----END SSH SIGNATURE-----` and an optional final line feed, line feeds only, at most 8192 bytes. The blob: magic `SSHSIG`, `uint32` version 1, `string` public key, `string` namespace, `string` reserved, `string` hash algorithm, `string` signature, with no trailing byte. The signed data: `SSHSIG`, `string` namespace, `string` reserved, `string` hash algorithm, `string` SHA-512 of the block. The signature blob: `string` key type, `string` 64-byte Ed25519 signature, and for `sk` a flags byte and a `uint32` counter, with no trailing byte.
*   **`verify(block: &[u8], signature: &str, enrolled: &[Approver]) -> Result<KeyId, SigError>`**, in this order, each failure with its refusal reason of "Approver-signed plans" from `SigError::reason()`:
    *   The outer framing only: armor, base64, the magic `SSHSIG`, version 1, the six fields and no trailing byte. The public key and the signature stay opaque strings at this stage. Any fault: `signature_invalid`.
    *   The `SSHSIG` public key bytes equal no enrolled key's blob (for `sk`, the application is part of the blob): `key_unknown`. So an `ssh-rsa` key, which `PublicKey` cannot parse, is `key_unknown`. The key id returned is the enrolled id of that key. The id comes from the approvers file, not from the signature.
    *   Then the signature blob: malformed, its type differs from the matched key's type, namespace not `seawall-plan`, hash not `sha512`, the Ed25519 check by `VerifyingKey::verify_strict` fails, or an `sk` signature lacks the user-presence flag `0x01`: `signature_invalid`.
    *   For `sk`, the message checked is SHA-256 of the application, the flags byte, the counter (big-endian `uint32`) and SHA-256 of the signed data, as OpenSSH's `PROTOCOL.u2f` defines it. The counter is not checked against an earlier one: replay is the nonce store's job (task 3).
    *   `verify` does not parse the block: `plan_malformed`, `plan_mismatch`, `host_key_mismatch`, `plan_expired` and `plan_replayed` are the helper's checks in task 3, with the parsed block of `plan_block.rs`.
*   **The helper's standard input.** "Approver-signed plans" puts a line `signature <key id>` between the block and the signature, and CL1 "Interfaces" ("Executor to helper") does not. `verify` takes no key id and finds the key by its public key, which fits both. The framing of standard input is task 3's, and that task settles the difference in the design.
*   **The plan block** (`plan_block.rs`): `PlanBlock { target, host_key, plan_id, step: StepType, args: Vec<String>, guard: u64, not_after: u64 (Unix seconds), nonce }`, `PlanBlock::to_bytes() -> Vec<u8>` (the nine lines exactly), `PlanBlock::parse(&[u8]) -> Result<PlanBlock, PlanError>` (reason `plan_malformed`), and `format_utc` and `parse_utc` for `YYYY-MM-DDTHH:MM:SSZ` with civil-date arithmetic and no clock. Both cover 1970-01-01T00:00:00Z to 9999-12-31T23:59:59Z (0 to 253402300799): `parse_utc` refuses a time outside it, and `format_utc` returns an error for a value after it.
    *   Parse refuses: a byte outside printable ASCII and line feed, a carriage return, not exactly nine lines each ending in a line feed, a byte after the ninth line, a field out of order, a missing or doubled space, and over 4096 bytes.
    *   Fields: `seawall-plan 1`. `target` with the target name form `^[a-z0-9][a-z0-9.-]{0,62}$` (the form of `crates/gateway/src/scope.rs` `valid_name`, defined again in `plan_block.rs` as `valid_target_name`, because `crates/protocol` cannot use the gateway. Task 4 makes `valid_name` call it). `host-key` `SHA256:` and 43 base64 characters. `plan` by `valid_plan_id`. `step` a name in `StepType::ALL`. `args` `-` for no words, else words separated by one space that pass `StepType::check_words`. `guard` by `valid_guard_delay`. `not-after` a real UTC time (month 1 to 12, the month's days with leap years, hour 0 to 23, minute and second 0 to 59). `nonce` 32 lower-case hexadecimal digits.
    *   `parse(to_bytes(b)) == b` for every block `b` that `parse` accepted, and `to_bytes(parse(x)) == x` for every accepted input.
    *   The expiry rule (`plan_expired`) and the comparison with the command line (`plan_mismatch`) need the target's clock and arguments, so they are task 3's.
*   **Test vectors.** Made once with `ssh-keygen` (OpenSSH 10.5p1 on the build machine): a key pair from `ssh-keygen -t ed25519 -N ''` in the scratchpad, signatures from `ssh-keygen -Y sign -n seawall-plan -f <key> <block>`, one with `-n other-namespace`, one with `-O hashalg=sha256`, and one from an `ssh-rsa` key. Only the `.pub` files, the blocks and the `.sig` files are committed, under `crates/protocol/tests/fixtures/sshsig/`. The private keys are deleted. Each vector also verifies with `ssh-keygen -Y verify` against an allowed-signers file before it is committed, and the checklist records the commands.
*   **`sk` vectors.** No FIDO key is at hand, so the `sk-ssh-ed25519@openssh.com` vectors are built in `sshsig_tests.rs` from a fixed 32-byte seed, with `SigningKey::from_bytes`, following `PROTOCOL.u2f` (CL0 "Interfaces", "Gitleaks": tests that sign make their keys at run time from a fixed seed). See the blind-spot risk below.
*   **HS1.** `crates/protocol` and `Cargo.lock` change, so the builder runs `cargo run --locked -p xtask -- helper-build`. The helper does not call the new code, so the bytes are expected to stay the same. If they change, `helper/SHA256SUMS` changes with them.
*   **AN1.** The task settles no assumption, so `docs/check-library-answers.md` does not change.
*   **DOC1.** The crate's `README.md` lists the new files and the dependency. `docs/dependencies.md` gets the `ed25519-dalek` row. No other document describes code that changes. `llms.txt` does not change (no new crate).

## Change targets

- [ ] [crates/protocol/Cargo.toml](../../../crates/protocol/Cargo.toml) (Modify): `ed25519-dalek = { version = "3.0.0", default-features = false }`.
- [ ] [Cargo.lock](../../../Cargo.lock) (Modify): `protocol` gains `ed25519-dalek`. No new package and no version change, checked with `git diff Cargo.lock`.
- [ ] [crates/protocol/src/lib.rs](../../../crates/protocol/src/lib.rs) (Modify): `pub mod plan_block;` and `pub mod sshsig;`, and the crate doc comment names the plan block, the `SSHSIG` signature check and the approvers file parser.
- [ ] `crates/protocol/src/plan_block.rs` (Create): `PlanBlock`, `PlanError`, `valid_target_name`, `format_utc`, `parse_utc`, as the decisions say.
- [ ] `crates/protocol/src/sshsig.rs` (Create): `KeyId`, `PublicKey`, the fingerprint, the base64 decoder and encoder, the armor and blob parsing, `SigError` with `reason()`, `verify`, and the constants `NAMESPACE = "seawall-plan"`, `HASH = "sha512"`, `MAX_SIGNATURE = 8192`.
- [ ] `crates/protocol/src/parse/approvers.rs` (Create): `Approver`, `ApproversError`, `parse`, `approver_keys_value`.
- [ ] [crates/protocol/src/parse/mod.rs](../../../crates/protocol/src/parse/mod.rs) (Modify): `pub mod approvers;`.
- [ ] [crates/protocol/src/facts.rs](../../../crates/protocol/src/facts.rs) (Modify): `APPROVER_KEYS` and `ValueForm::ApproverKeys` with its check, and its unit tests. `Fact` and `FACTS` stay as they are.
- [ ] `crates/protocol/tests/plan_block_tests.rs` (Create): the round trip both ways, the exact bytes of a fixed block, each refused input of the decisions (one test case per field and per framing fault), the date edges (29 February in a leap and a common year, 1970-01-01T00:00:00Z, 1969-12-31T23:59:59Z refused, 9999-12-31T23:59:59Z accepted, `format_utc` of 253402300800 refused, 23:59:59, month 13, day 0, hour 24), and the committed block of the vectors parses.
- [ ] `crates/protocol/tests/sshsig_tests.rs` (Create): the `ssh-keygen` vector verifies and returns the enrolled id, also when the key is enrolled under another id or second in the list. Refused with `signature_invalid`: one changed byte of the block, the other namespace, `hashalg=sha256`, a changed signature byte, a truncated or padded blob, a wrong armor line, a CR line ending, base64 with a non-canonical last character, a version 2 blob, a signature over 8192 bytes. Refused with `key_unknown`: an empty enrolled list, a key not enrolled, the `ssh-rsa` vector. `sk` from the seed: verifies with the user-presence flag. Refused with `signature_invalid`: without it, with a changed counter or flags. Refused with `key_unknown`: a changed application (the public key blob changes), and an `sk` signature checked against the same 32-byte key enrolled as `ssh-ed25519`. Fingerprints equal the committed `ssh-keygen -lf` output. A signature that `verify_strict` refuses and plain `verify` accepts, refused with `signature_invalid`: the identity point enrolled as an `ssh-ed25519` key (`0x01` and 31 zero bytes) and the signature R = identity, S = 0 in an `SSHSIG` blob. The test first asserts that plain `VerifyingKey::verify` accepts it.
- [ ] [crates/protocol/tests/parse_tests.rs](../../../crates/protocol/tests/parse_tests.rs) (Modify): the approvers parser on the fixtures, each reason, 64 and 65 key lines, comments, a comment with a space, the type mismatch, a trailing byte in a blob, and `approver_keys_value` against `ValueForm::ApproverKeys`.
- [ ] `crates/protocol/tests/fixtures/sshsig/` (Create): the `.pub` files, the blocks, the `.sig` files, the `ssh-keygen -lf` output. `crates/protocol/tests/fixtures/approvers/` (Create): approvers files made from the committed public keys. Public keys and signatures only, no private key.
- [ ] [docs/dependencies.md](../../dependencies.md) (Modify): the `ed25519-dalek` row (need: plan signature check, version 3.0.0, features `default-features = false`, used by `protocol` and through it `helper`, BSD-3-Clause, newest 3.0.0). The sentence that no update is open stays true.
- [ ] [crates/protocol/README.md](../../../crates/protocol/README.md) (Modify): the opening paragraph names the plan block and the signature check, and "Files" lists `plan_block.rs`, `sshsig.rs`, `parse/approvers.rs`, the two test files and the two fixture folders.
- [ ] [docs/designs/check_library.md](../../designs/check_library.md) (Modify, line 1030): "default features off and `std`" becomes "default features off", with the reason (3.0.0 has no `std` feature).
- [ ] [helper/SHA256SUMS](../../../helper/SHA256SUMS) (Modify only if `helper-build` changes it, HS1).
- [ ] Writing audit (rule 18) of `docs/dependencies.md` and `crates/protocol/README.md`: better-writing, no-ai-slop (detect mode first, then edit) and humanizer, in that order, each skill's fixes in before the next runs, recorded under "## Writing audit".
- [ ] Targeted checks: `cargo fmt --all --check`, `cargo clippy -p protocol --all-targets --locked -- -D warnings`, `cargo test -p protocol --locked`, `cargo test -p checks -p gateway --locked` (the fact lists stay unchanged), `cargo deny check`, `scripts/check_docs.py`. Then `scripts/check.sh` once before the diff review.

## Deferred empirical tests

*   Each committed `ssh-keygen` vector verifies with `ssh-keygen -Y verify -n seawall-plan` before it is committed, and its fingerprint is the one `ssh-keygen -lf` prints.
*   `cargo deny check` passes with `ed25519-dalek` as a direct dependency of `protocol`.
*   `helper-build --check` passes with the `helper/SHA256SUMS` of the branch.
*   `gitleaks` passes on the committed vectors, which hold public keys and signatures only.

## Unverified blind-spot risks

*   `[⚠️ UNVERIFIED]` The `sk-ssh-ed25519@openssh.com` message layout and wire forms (the public key with its application, the signature blob with flags and counter, the message of SHA-256 of the application, flags, counter and SHA-256 of the data). No hardware key is at hand to make a real vector. Evidence path at exec: read OpenSSH's `PROTOCOL.u2f`, `PROTOCOL.sshsig` and `ssh-ed25519-sk.c` at the tag of OpenSSH 10.x and cite the lines in the checklist. If OpenSSH's test provider `regress/misc/sk-dummy` can be built on the build machine, the builder also makes a real `ssh-keygen -t ed25519-sk` vector with it and commits it. Otherwise the risk stays recorded here, and the range test of CL1 task 6 covers only `ssh-ed25519`.

## Pre-review exclusions

*   The helper's checks and the nonce store, the `Fact` variant `approver_keys` and its `FACTS` entry, the file checks of the approvers file, the standard input framing and `SIGNED_PLANS_REQUIRED` (task 3).
*   The gateway, executor and command line, the tool-side approvers files, `fix_approve`, `plan_show`, and `valid_name` calling `valid_target_name` (task 4).
*   Record version 2 (task 1), the range and the admin channel (task 6), the threat model and contract documents (task 7), `MILESTONE = 1` and A12 (task 8).

Spec review: required

## Handoff

*   Step done: triage of spec review round 1 (1 P1, 2 P2, 2 P3, all fixed in this checklist).
*   Head: the commit that adds the round 1 triage, on top of 0609da0.
*   Next: spec review round 2 (egm-lite 2B) on this checklist.
*   Read: this checklist, spec-review.md.

---

### 🔍 Assumption Lifecycle Legend:

*   `[⚠️ UNVERIFIED]`: Siloed external contract. Requires indisputable evidence to verify.
*   `[⏳ ACK]`: Acknowledged assumption. Factual evidence unavailable; risk accepted and opaque-box empirical test strictly scheduled.
