# crates/protocol

This crate holds what the helper and the tool must agree on.
It holds the closed lists of facts, step types and health types, and the forms of their argument words.
It also holds the closed tables of the step types, the account and `listening` tables, the exit codes, Debian version order and the form of `helper/SHA256SUMS`.
The tables of the facts name the configuration files, their keys, the PAM services and the PAM arguments that the helper reads.
Every list has the values of "Closed lists" in [docs/designs/seawall.md](../../docs/designs/seawall.md), in the same order.
The step types that the helper does not perform yet follow in `STEP_TYPES`.
They come from "Step types" in [docs/designs/check_library.md](../../docs/designs/check_library.md).
The parsers in `parse` turn the raw outputs behind the facts into their values.
The parsers of the first 7 facts read each output rule for rule as the earlier shell helper did.
The crate also writes and parses the plan block that an approver signs.
It checks the approver's OpenSSH signature over that block against the keys of a target's approvers file.
For [crates/domain](../domain/README.md), it checks a signature over a domain state.
It also holds the input rules and the output framing of the helper's `inspect batch`.

[docs/designs/check_library.md](../../docs/designs/check_library.md) gives its interfaces, in "The Rust helper" and "Approver-signed plans".
The values come from "The helper" and "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

`crates/checks`, the gateway and the executor use this crate and keep no copy of their own.
The Rust helper in [crates/helper](../helper/README.md) uses it too.
The helper runs the programs of the program table, reads the files and passes their text to `parse`.

## Files

*   [src/lib.rs](src/lib.rs): the modules, the exit codes 0, 1, 2, 3 and 64, and the plan id and guard delay limits.
    Also `SIGNED_PLANS_REQUIRED`, which is `true`: the helper's `apply` refuses a plan that comes with no signature.
*   [src/facts.rs](src/facts.rs): `FACTS` and `Fact`, with the form of each fact's arguments and of its value, and each fact's output limit.
    The limit, `Fact::max_output()`, is 256 KiB for `listening_ports`, `active_units`, `glob_meta`, `pam_stack`, `accounts` and `groups`, and 64 KiB for every other fact.
    `ValueForm::multi_line()` says whether a value can have more than one line.
    `ValueForm::fields()` gives the form of each field of a line.
    `ValueForm::check_field()` says whether a field can have a value.
    `ValueForm::unset_words()` gives the words of a value that mean that the thing is not set.
    The fact `approver_keys` (`APPROVER_KEYS`) prints the keys of a target's approvers file.
*   [src/batch.rs](src/batch.rs): the input rules of `inspect batch` and their reasons.
    A batch holds at most 512 lines and 65,536 bytes of UTF-8, and one space separates the words of a line.
    Also `header`, which writes the header line `#seawall <index> <status> <length>` of an entry, and `parse_output`, which reads a batch's output back into its entries.
    `EntryStatus` has one variant for each status: `0`, `1`, `64` and `skipped`.
*   [src/plan_block.rs](src/plan_block.rs): `PlanBlock`, which writes and parses the nine lines of the plan block, and `format_utc` and `parse_utc` for its `not-after` time.
    Like the parsers, it asks no clock.
*   [src/sshsig.rs](src/sshsig.rs): `verify`, which checks an `SSHSIG` signature over a plan block against the enrolled keys and returns the key id.
    `verify_in` does the same for the bytes of any namespace, such as `seawall-domain` for a domain state.
    The module also holds `PublicKey` with its fingerprint, `KeyId`, `SigError` and the armor lines `BEGIN` and `END`.
    `fingerprint_of_blob` and `fingerprint_of_public_key_line` give the fingerprint of a public key of any type.
    The helper compares it with a block's `host-key`.
    `verify` and `verify_in` accept `ssh-ed25519` and `sk-ssh-ed25519@openssh.com` keys, and use `ed25519-dalek`.
*   [src/steps.rs](src/steps.rs): `STEP_TYPES`, `IMPLEMENTED_STEPS` and `StepType`, with the form of each step's words, its health types and what it changes.
    `STEP_TYPES` declares 18 step types, and `IMPLEMENTED_STEPS` lists the 3 that the helper performs.
    `StepType::implemented` finds a step type by its name in `IMPLEMENTED_STEPS` only.
    The helper, the executor, the gateway, the plan block and the area-file loader use it, so they refuse the other 15 names.
    `StepType::table` gives the closed table of a step type that has one, and `StepType::check_words` refuses words that are not an entry of it.
    `StepType::description()` and `StepType::worst_effect()` give the text of the fix card that an approver reads before signing.
    The gateway's `plan_show` and `seawall fix approve` both print it.
    Also `HEALTH_TYPES` and `HealthType`.
*   [src/tables.rs](src/tables.rs): the 11 closed tables of the step types, such as `SSHD_SETTINGS` and `MOUNTS`.
    Each entry is a name, and its doc comment says the worst that the entry can do.
    An entry of `CONFIG_SETTINGS` and `MOUNTS` is two words, such as `tmp nodev`.
    `PATH_FILES` holds the path behind each path id, and `GLOB_PATTERNS` the patterns behind each glob id.
    The facts `file_meta` and `glob_meta` read them.
    The tables of the other facts are `CONFIG_FILES`, `CONFIG_KEYS`, `PAM_SERVICES`, `PAM_ARGUMENTS` and `SUDO_DEFAULT_VALUES`.
    The last one holds the two settings whose value `sudo_defaults` prints.
    The other values behind the names are not built yet.
    Also `ACCOUNTS`, `NEVER_LOCKED`, `NEVER_NOLOGIN` and `LISTENING_VALUES`, and `Program`, the programs that the helper runs, each with its absolute path.
*   [src/args.rs](src/args.rs): the `valid_*` functions for each word form, and `ArgError`.
*   [src/sums.rs](src/sums.rs): `HelperSums`, which parses `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` and matches a checksum against them, and `sha256_hex`.
*   [src/debver.rs](src/debver.rs): Debian version form and order.
*   [src/parse/mod.rs](src/parse/mod.rs): `ParseError` and the input model of a command's output.
    Each parser is a pure function over text: it runs no program, reads no file and asks no clock.
*   [src/parse/os_release.rs](src/parse/os_release.rs): `os_release` from `/etc/os-release`.
*   [src/parse/sshd.rs](src/parse/sshd.rs): the three facts of the SSH server.
    `ssh_password_login` comes from `sshd -T` and the `Match` blocks of `sshd_config` and the files that its `Include` lines reach.
    `option` gives `sshd_option` from `sshd -T`.
    For the five keywords of `SECRET_KEYWORDS`, it gives `set` in place of the value.
    `match_keywords` gives `sshd_match_keywords` from the same `Match` blocks.
*   [src/parse/passwd_shadow.rs](src/parse/passwd_shadow.rs): `account_state` from `passwd -S` and field 8 of `getent shadow`.
    Also `accounts` and `groups` from `/etc/passwd`, `/etc/shadow` and `/etc/group`, and the names of the owners in `root_path`.
    No parsed type and no error holds a password hash.
*   [src/parse/shell_settings.rs](src/parse/shell_settings.rs): `shells`, `root_path` and `shell_settings`, and `UID_MIN` for `accounts`.
    `read_script` finds the commands of a shell file that change the umask or `TMOUT` or source another file.
    It runs nothing.
    `shell_settings` joins the steps of the login files.
*   [src/parse/dpkg_status.rs](src/parse/dpkg_status.rs): `package_version` from `dpkg-query`.
*   [src/parse/ss.rs](src/parse/ss.rs): who can reach a port, from `ss -Hltn`, the first half of `listening`.
    Also `sockets`, which reads each socket of `ss -Hlntup` with its processes for `listening_ports`.
*   [src/parse/cgroup.rs](src/parse/cgroup.rs): the systemd unit of a process, from `/proc/<pid>/cgroup`, for `listening_ports`.
*   [src/parse/nft.rs](src/parse/nft.rs): what the firewall does to the port, from `nft list ruleset`, the second half of `listening`.
    Its reader of the tables, chains and rules also serves `nft_input.rs`.
*   [src/parse/nft_input.rs](src/parse/nft_input.rs): `firewall_input`, `seawall_tables` and the ports that accept rules name, from `nft list ruleset`.
    "Firewall values" of [docs/designs/check_library.md](../../docs/designs/check_library.md) defines the values.
*   [src/parse/approvers.rs](src/parse/approvers.rs): the keys of `/etc/seawall-target/approvers`, the reasons of an invalid file and the value of `approver_keys`.
*   [src/parse/systemd_show.rs](src/parse/systemd_show.rs): `unit` and `active_units` from `systemctl show`.
*   [src/parse/config.rs](src/parse/config.rs): `config_value`, with one function for each file syntax.
    The syntaxes with include lines have their own files in [src/parse/config/](src/parse/config/): `chrony`, `rsyslog`, `ssh_client` and `aide`.
    The caller gives the texts of the included files.
*   [src/parse/pam.rs](src/parse/pam.rs): `pam_stack`, the rules of a service with its includes expanded and its unknown arguments blanked.
*   [src/parse/limits.rs](src/parse/limits.rs): `limits` from `limits.conf` and `limits.d`.
*   [src/parse/sudoers.rs](src/parse/sudoers.rs): `sudo_defaults` and `sudo_rules` from the output of `cvtsudoers`, and the form of each field of their lines.
    The parser refuses the whole output when a line has a form that it does not know.
*   [tests/args_tests.rs](tests/args_tests.rs), [tests/sums_tests.rs](tests/sums_tests.rs) and [tests/debver_tests.rs](tests/debver_tests.rs): each form at its edges, each refused sums file and the Debian version order of `deb-version(7)`.
*   [tests/tables_tests.rs](tests/tables_tests.rs): the tables against the Fix column of [docs/designs/check_library_catalogue.md](../../docs/designs/check_library_catalogue.md).
    Every table entry needs a row, and the key of every row needs an entry.
    The keys of `config_value` and the services of `pam_stack` must be those that the catalogue reads.
    [helper/install.md](../../helper/install.md) must list the same keys.
*   [tests/parse_tests.rs](tests/parse_tests.rs): each parser on the outputs of four range machines of Debian 13 and Ubuntu 24.04, and each rule of the shell helper that it ports.
    The parsers of the account and login files run on the files of a clean Debian 13 and Ubuntu 24.04 machine.
    Also the approvers file parser on each line form and each reason, the firewall facts on recorded rulesets of ufw, firewalld and nftables, and the `systemctl show` parsers on the outputs of the two clean machines.
    Two of the ufw rulesets have the form of nftables 1.0.2 on Ubuntu 22.04.
    The sudoers parser runs on the forms that `cvtsudoers` prints and on the forms that the parser refuses.
*   [tests/config_tests.rs](tests/config_tests.rs) and [tests/pam_tests.rs](tests/pam_tests.rs): the rules of each configuration syntax, of the PAM files and of the limits files, on the files of the default machines and on made ones.
*   [tests/batch_tests.rs](tests/batch_tests.rs): each input refusal at its edge, the round trip of the framing for each status, and each refused output.
*   [tests/plan_block_tests.rs](tests/plan_block_tests.rs): the exact bytes of a block, the round trip both ways, each refused form and the UTC times at their edges.
*   [tests/sshsig_tests.rs](tests/sshsig_tests.rs): the `ssh-keygen` signatures, each refused signature with its reason, a signature in another namespace, hardware-key signatures built from a fixed seed, and the fingerprints of an RSA and an Ed25519 public key file.
*   [tests/fixtures/](tests/fixtures/): the outputs of four range machines of Debian 13 and Ubuntu 24.04, one folder per parser.
    The rulesets of ufw, firewalld and nftables come from containers of Debian 13 and Ubuntu 24.04, and two of ufw from a container of Ubuntu 22.04.
    The folders `config`, `pam` and `limits` hold the files of the default machines of those two releases.
    For a program that an image does not have, they hold a made file: `made.*` and the `rsyslog.conf` of Debian.
    Each fake secret `seawall-fixture-secret-<n>` stands in for a password hash or the value of an environment variable, or sits in a part that the parser leaves out.
    The tests check that no value and no error holds one.
*   [tests/fixtures/approvers/](tests/fixtures/approvers/): approvers files made from the committed public keys.
*   [tests/fixtures/sshsig/](tests/fixtures/sshsig/): the signature vectors, which serve no parser.
    They hold public keys, their `ssh-keygen -l` fingerprints, a plan block and its signatures, all made with `ssh-keygen`.
    The repository holds no private key.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p protocol --locked
```
