# crates/protocol

This crate holds what the helper and the tool must agree on.
It holds the closed lists of facts, step types and health types, and the forms of their argument words.
It also holds the closed tables of the step types and the account and `listening` tables.
The exit codes, Debian and RPM version order and the form of `helper/SHA256SUMS` are here too.
The tables of the facts name the configuration files, their keys, the PAM services, the PAM arguments, the boot parameters, the login banners and the keys of APT that the helper reads.
Every list has the values of "Closed lists" in [docs/designs/seawall.md](../../docs/designs/seawall.md), in the same order.
The step types that the helper does not perform yet follow in `STEP_TYPES`.
They come from "Step types" in [docs/designs/check_library.md](../../docs/designs/check_library.md).
The parsers in `parse` turn the raw outputs behind the facts into their values.
The parsers of the first 7 facts read each output rule for rule as the earlier shell helper did.
The crate also writes and parses the plan block that an approver signs.
It checks the approver's OpenSSH signature over that block against the keys of a target's approvers file.
For [crates/domain](../domain/README.md), it checks a signature over a domain state.
It also writes, parses and checks the signed plan of a copy of a server.
The programs that will use that check are not built yet.
It also holds the input rules and the output framing of the helper's `inspect batch`.

[docs/designs/check_library.md](../../docs/designs/check_library.md) gives its interfaces, in "The Rust helper" and "Approver-signed plans".
The values come from "The helper" and "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md).

`crates/checks`, the gateway and the executor use this crate and keep no copy of their own.
The Rust helper in [crates/helper](../helper/README.md) uses it too.
The helper runs the programs of the program table, reads the files and passes their text to `parse`.

## Files

*   [src/lib.rs](src/lib.rs): the modules, the exit codes 0, 1, 2, 3, 4 and 64, and the plan id and guard delay limits.
    Also `SIGNED_PLANS_REQUIRED`, which is `true`: the helper's `apply` refuses a plan that comes with no signature.
*   [src/facts/](src/facts/): one file for each fact, or for facts that share a parser, with the record of the fact.
    The record holds the name, whether the helper reads the fact, the form of its arguments and of its value, and its output limit.
    "Batched reads" of [docs/designs/check_library.md](../../docs/designs/check_library.md) gives the limits.
    `mod.rs` holds the one list of the facts, sorted by name, and `Fact`.
    `forms.rs` holds the parts that the records are made of, such as `ValueForm` and `FieldForm`.
    The area-file loader reads there which comparisons fit a value.
*   [src/frames.rs](src/frames.rs): the frames of a request and an answer that pass a socket of the way in or of the check service: a greeting, the two output streams and a last frame with the exit code.
*   [src/batch.rs](src/batch.rs): the input rules of `inspect batch` and their reasons, and the framing of its output, which it writes and reads back.
    "Batched reads" of [docs/designs/check_library.md](../../docs/designs/check_library.md) gives both.
*   [src/plan_block.rs](src/plan_block.rs): `PlanBlock`, which writes and parses the eleven lines of the plan block, its `Finding`, and `format_utc` and `parse_utc` for its `not-after` time.
    `valid_nonce` checks the form of a nonce, also for the argument of the fact `nonce`.
    Like the parsers, it asks no clock.
*   [src/copy_block.rs](src/copy_block.rs): `CopyBlock`, which writes and parses the block of a copy plan with its limits.
    `check` compares a signed block with the run that is asked for, and gives the one reason of a refusal.
    "The signed plan" of [docs/designs/copies.md](../../docs/designs/copies.md) gives the form and the reasons.
*   [src/sshsig.rs](src/sshsig.rs): `verify`, which checks an `SSHSIG` signature over a plan block against the enrolled keys and returns the key id.
    `verify_in` does the same for the bytes of any namespace.
    A domain state has the namespace `seawall-domain`, and a copy plan has `seawall-copy`.
    The module also gives the fingerprint of a public key of any type, which the helper compares with a block's `host-key`.
*   [src/steps.rs](src/steps.rs): `STEP_TYPES`, `IMPLEMENTED_STEPS` and `StepType`, with the form of each step's words, its health types and its worst effect.
    `StepType::implemented` finds only a step type that the helper performs, so every part that takes a step type by its name refuses the others.
    Also `HEALTH_TYPES` and `HealthType`.
*   [src/recipe.rs](src/recipe.rs): the `Recipe` of each step type that the helper performs.
    It has the texts of the fix card, such as the title, the effect and the rights.
    Its lists of typed actions say what the step changes and how the helper undoes it.
    [crates/helper](../helper/README.md) carries out the actions.
    `Call` is the closed list of the programs and words that the write side of the helper runs itself.
    A check can also read a fact through the read side of the helper, which runs its own fixed programs.
    `Recipe::text` writes down everything that a recipe says, and `Recipe::checksum` gives the checksum that a plan block holds.
    `checksum_of` gives it for the step of a block and the family of the target.
    `Recipe::of_block` finds the recipe of a block, which does not name the family.
    A `judge_*` function decides whether a value that the helper read is right, and gives the reason when it is not.
    `Recipe::differences` lists what is not the same when a person makes the change by hand.
    `TableText` is the text of a table file that a recipe writes, and `Ruleset` gives `nft` the rules of a file only from this type.
    When a change gives the table another text, `TableText` must also accept the earlier one, because targets have such files.
*   [src/by_hand.rs](src/by_hand.rs): `ByHand`, the commands for a person that `seawall fix manual` prints.
    It takes their words, files and modes from the recipe of the plan.
    Its unit tests check the quotes of a word and the start order of the unit that loads a hand-made firewall table.
*   [src/setup_file.rs](src/setup_file.rs): `SetupFile`, which writes and parses the three lines of a setup file, and builds the line of the key file from its key.
    It refuses every other text, so the file cannot add an option or a second key.
*   [src/tables.rs](src/tables.rs): the closed tables of the step types and of the facts, the account and `listening` tables, and `Program`, the programs that the helper runs, each with its absolute path in each family.
    Each entry of a step type's table is a name, and its doc comment says the worst that the entry can do.
    It also holds the closed lists of the file reader (`reader_gives` and `META_FOLDERS`) and of the SSH reader (`ssh_reader_gives` and `SSH_META_FOLDERS`).
    `PARTS` names the parts of Seawall on a target with their sockets, for the fact `parts` and for [crates/setup](../setup/README.md).
    `needs_root` with `ROOT_FACTS` holds the facts that the check service gets from the root service.
*   [src/names.rs](src/names.rs): the names of units, programs, files, folders and PAM services that differ between the families of distributions.
    `ByFamily` holds a value for each family, and `None` for a family that has no such name.
    Put a new name that differs here.
    `family_of` gives the family of a system.
    A distribution outside both families gets the names of Debian.
*   [src/release.rs](src/release.rs): `Family`, which is the Debian family or the Red Hat family.
    `release_of` gives the release that the rules use for a value of `os_release`.
*   [src/args.rs](src/args.rs): the `valid_*` functions for each word form, and `ArgError`.
*   [src/sums.rs](src/sums.rs): `HelperSums`, which parses `helper/SHA256SUMS` and `helper/SHA256SUMS.previous` and matches a checksum against them, and `sha256_hex`.
*   [src/debver.rs](src/debver.rs): Debian version form and order.
*   [src/rpmver.rs](src/rpmver.rs): RPM version form and order.
    No check compares RPM versions yet.
*   [src/parse/mod.rs](src/parse/mod.rs): `ParseError` and the input model of a command's output.
    Each parser is a pure function over text or bytes: it runs no program, reads no file and asks no clock.
*   [src/parse/os_release.rs](src/parse/os_release.rs): `os_release` from `/etc/os-release`.
    Also the codename of the release, for `package_origins`.
*   [src/parse/sshd.rs](src/parse/sshd.rs): the facts of the SSH server, from `sshd -T` and from the `Match` blocks of `sshd_config` and the files that its `Include` lines reach.
    For a keyword of `SECRET_KEYWORDS`, it gives `set` in place of the value.
    `host_keys` gives the paths of the host keys, whose metadata the helper then reads for `sshd_host_keys`.
*   [src/parse/passwd_shadow.rs](src/parse/passwd_shadow.rs): `account_state` from the account's line of `/etc/shadow`, and the same two values from `passwd -S` and `getent shadow` for the account fix.
    `without_hashes` puts the kind of each password in the place of its hash, for the file reader.
    Also `accounts` and `groups` from `/etc/passwd`, `/etc/shadow` and `/etc/group`, and the names of the owners in `root_path`.
    No parsed type and no error holds a password hash.
*   [src/parse/shell_settings.rs](src/parse/shell_settings.rs): `shells` and `root_path`, and `UID_MIN` for `accounts`.
*   [src/parse/login_shell.rs](src/parse/login_shell.rs): `shell_settings`.
    It evaluates no shell code.
    It knows a closed list of lines and stops at any other one with the file and the number of the line.
    [src/parse/login_forms.txt](src/parse/login_forms.txt) holds the commands of the files that the releases ship.
    When a release changes one of these files, add its new commands there and the file to `tests/fixtures/login_files/`.
    [src/parse/completion_files.txt](src/parse/completion_files.txt) holds the SHA-256 of each file that a package ships in `/etc/bash_completion.d`.
    Before you add a file, source it in bash of its release and check that the umask and `TMOUT` stay the same.
    Then add the line that `sha256sum` prints, with the file name alone.
    The file must be valid UTF-8, because the helper replaces each invalid byte before the reader takes the SHA-256.
    The caller gives the files through the trait `LoginFiles`.
    [tests/login_shell_generated.rs](tests/login_shell_generated.rs) compares the reader with recorded results of seven versions of bash, and its module comment says how to record them again.
*   [src/parse/dpkg_status.rs](src/parse/dpkg_status.rs): `package_version` from `dpkg-query`.
    Also `package_versions` from the texts of `/var/lib/dpkg/status` and of dpkg's journal, whose files it applies in the order that the caller gives.
    Its module comment lists the rules of dpkg that it does not check, and the entries that it refuses and dpkg accepts.
*   [src/parse/apt_lists.rs](src/parse/apt_lists.rs): `package_origins` from the package lists of apt, which the caller gives piece by piece.
    It also says which lists belong to the release, by the `Release` file of their archive.
*   [src/parse/kernel_version.rs](src/parse/kernel_version.rs): `kernel_version` from the two texts of `uname`.
*   [src/parse/dpkg_info.rs](src/parse/dpkg_info.rs): the file lists, the checksum lists and the diversions of dpkg, and the output of `dpkg --verify`, for `scan`.
    It reads bytes, because a file can have any name.
*   [src/parse/mountinfo.rs](src/parse/mountinfo.rs): the mounts of `/proc/<pid>/mountinfo`, for `scan`.
*   [src/parse/nsswitch.rs](src/parse/nsswitch.rs): the sources of the accounts and the groups in `/etc/nsswitch.conf`, for `scan`.
*   [src/parse/rpmdb.rs](src/parse/rpmdb.rs): the header block of each installed package, from the bytes of the RPM database and its write-ahead log.
    No fact uses it yet.
    Its module comment gives its limits and their reasons.
*   [src/parse/apt_sources.rs](src/parse/apt_sources.rs): `apt_sources` from the files of package sources, in both forms, `.list` and `.sources`.
    Also `apt_sources_unsigned`, the sources with an option that turns the check of signatures off.
    It hides each part of a source that can hold a password or a token.
    It refuses a source whose password seems to continue in another field.
*   [src/parse/ss.rs](src/parse/ss.rs): who can reach a port, from `ss -Hltn`, the first half of `listening`.
    Also `sockets`, which reads each socket of `ss -Hlntu --cgroup` with its unit for `listening_ports`, and the same output without `--cgroup`.
*   [src/parse/cgroup.rs](src/parse/cgroup.rs): the systemd unit in the path of a control group, for `listening_ports`.
*   [src/parse/nft.rs](src/parse/nft.rs): what the firewall does to the port, from `nft list ruleset`, the second half of `listening`.
    It also holds the reader of the tables and chains and the limit on the work, which `nft_rules.rs` and `nft_input.rs` use.
*   [src/parse/nft_rules.rs](src/parse/nft_rules.rs): the reader of one rule and the walk through the chains, for `nft.rs` and `nft_input.rs`.
    It says which source addresses, ports and protocols each match lets in.
*   [src/parse/nft_input.rs](src/parse/nft_input.rs): `firewall_input`, `seawall_tables` and the ports that accept rules name, from `nft list ruleset`.
    "Firewall values" of [docs/designs/check_library.md](../../docs/designs/check_library.md) defines the values.
*   [src/parse/nft_clear.rs](src/parse/nft_clear.rs): whether the text of `nft list ruleset` has one reading, from `nft -j list ruleset`.
    The value of a firewall fact counts only then.
*   [src/parse/approvers.rs](src/parse/approvers.rs): the keys of `/etc/seawall-target/approvers`, the line `hardware-keys-only`, the reasons of an invalid file and the value of `approver_keys`.
*   [src/parse/systemd_show.rs](src/parse/systemd_show.rs): `unit` and `active_units` from `systemctl show`.
    `active_units` leaves out the running services of Seawall's own sockets, unless one has failed.
    `mounts_at_boot` says for `mount_persisted` whether the next boot starts a mount unit.
*   [src/parse/systemd_cat.rs](src/parse/systemd_cat.rs): the options of a mount unit with its drop-ins, from `systemctl cat`, for `mount_persisted`.
*   [src/parse/fstab.rs](src/parse/fstab.rs): the options of `/dev/shm` from `/etc/fstab`, and whether another folder has a line there, for `mount_persisted`.
*   [src/parse/findmnt.rs](src/parse/findmnt.rs): `mount` from `findmnt`.
    `print_options` serves both mount facts and blanks each option that is not in `OPTION_FLAGS`.
*   [src/parse/audit_rules.rs](src/parse/audit_rules.rs): `audit_status` from `auditctl -s`, and the two ruleset facts from `auditctl -l` and the rule files.
    One reader takes the lines of both and refuses every form that it does not know.
    `ruleset` compares the rules with `AUDIT_RULES`.
    "Audit rules" of [docs/designs/check_library.md](../../docs/designs/check_library.md) lists the forms and says when a rule is covered.
*   [src/parse/timedatectl.rs](src/parse/timedatectl.rs): `time_sync` from `timedatectl show`.
*   [src/parse/config.rs](src/parse/config.rs): `config_value`, with one function for each file syntax.
    The syntaxes with include lines have their own files in [src/parse/config/](src/parse/config/): `chrony`, `rsyslog`, `ssh_client` and `aide`.
    The caller gives the texts of the included files.
*   [src/parse/pam.rs](src/parse/pam.rs): `pam_stack`, the rules of a service with its includes expanded and its unknown arguments blanked.
    A hash word of `pam_unix.so` prints as the module reads it, and so does a number of `pam_unix.so` or `pam_faillock.so`.
*   [src/parse/limits.rs](src/parse/limits.rs): `limits` from `limits.conf` and `limits.d`.
*   [src/parse/sysctl_d.rs](src/parse/sysctl_d.rs): the running value of `sysctl` on one line, and `sysctl_persisted` from the files of the `sysctl.d` folders, with the rules of `systemd-sysctl`.
*   [src/parse/cmdline.rs](src/parse/cmdline.rs): `kernel_cmdline` from `/proc/cmdline`, with the rules of the kernel.
*   [src/parse/modprobe_d.rs](src/parse/modprobe_d.rs): `kmod` from `/proc/modules` and from the output of `modprobe -n -v --show-depends`.
    It reads no file of `modprobe.d`, because `modprobe` does.
*   [src/parse/grub.rs](src/parse/grub.rs): `grub_password` from the lines of `grub.cfg`.
    In the Red Hat family, a block of that file counts only when `user.cfg` sets a password.
*   [src/parse/banner.rs](src/parse/banner.rs): `banner` from the text of a login banner.
*   [src/parse/apparmor.rs](src/parse/apparmor.rs): `apparmor` from the text of `aa-status`.
*   [src/parse/apt_config.rs](src/parse/apt_config.rs): `apt_setting` from the output of `apt-config dump`.
*   [src/parse/sudoers.rs](src/parse/sudoers.rs): `sudo_defaults` and `sudo_rules` from the output of `cvtsudoers`, and the form of each field of their lines.
    It reads bytes, and prints a byte that is not UTF-8 as its own escape.
    `include` reads an include line of a sudoers file.
    The parser refuses the whole output when a line has a form that it does not know.
*   [tests/args_tests.rs](tests/args_tests.rs), [tests/sums_tests.rs](tests/sums_tests.rs) and [tests/debver_tests.rs](tests/debver_tests.rs): each form at its edges, each refused sums file and the Debian version order of `deb-version(7)`.
*   [tests/rpmver_tests.rs](tests/rpmver_tests.rs): RPM version form, and the order on fixed pairs and on generated versions.
    RPM itself gives the same answer for each fixed pair.
*   [tests/names_tests.rs](tests/names_tests.rs): no product code outside `names.rs` has a unit name that differs between the families.
*   [tests/tables_tests.rs](tests/tables_tests.rs): the tables against the Fix column of [docs/designs/check_library_catalogue.md](../../docs/designs/check_library_catalogue.md), both ways.
    The keys of `config_value`, the entries of the tables of `pam_stack`, `kernel_cmdline`, `banner` and `apt_setting`, the mount ids and the audit rulesets must be those that the catalogue reads.
    [helper/install.md](../../helper/install.md) must list the same keys of `config_value`.
*   `tests/facts_*.rs`, one file for each file of `src/facts/` whose facts the helper reads: the arguments of the facts and their parsers.
    Each parser runs on the recorded outputs, on each rule of the shell helper that it ports and on each form that it refuses.
    [tests/common/mod.rs](tests/common/mod.rs) reads the fixtures for them.
*   [tests/config_tests.rs](tests/config_tests.rs) and [tests/pam_tests.rs](tests/pam_tests.rs): the rules of each configuration syntax, of the PAM files and of the limits files, on the files of the default machines and on made ones.
*   [tests/generated_tests.rs](tests/generated_tests.rs): every parser on generated input, from edited fixtures and from built texts whose right value is known.
*   [tests/rpmdb_tests.rs](tests/rpmdb_tests.rs): the reader of the RPM database, on files that SQLite wrote and on generated files.
    It also checks each form that the reader refuses, and each limit.
    [tests/support/rpmdb_file.rs](tests/support/rpmdb_file.rs) builds the generated files, also for the tests of [crates/helper](../helper/README.md).
*   [tests/recipe_tests.rs](tests/recipe_tests.rs): the programs, words, texts, files and modes of each recipe and its undo, compared with literal values.
    Also the step types and words that have no recipe.
*   [tests/batch_tests.rs](tests/batch_tests.rs): each input refusal at its edge, the round trip of the framing for each status, and each refused output.
*   [tests/plan_block_tests.rs](tests/plan_block_tests.rs): the exact bytes of a block, the round trip both ways, each refused form and the UTC times at their edges.
*   [tests/copy_block_tests.rs](tests/copy_block_tests.rs): the exact bytes of the block of a copy plan, its limits at their edges, each refused form, and each reason of `check`.
*   [tests/sshsig_tests.rs](tests/sshsig_tests.rs): the `ssh-keygen` signatures, each refused signature with its reason, a signature in another namespace, hardware-key signatures built from a fixed seed, and the fingerprints of an RSA and an Ed25519 public key file.
    [tests/common/signing.rs](tests/common/signing.rs) builds the signatures from the seed, also for the tests of the copy plan.
*   [tests/fixtures/](tests/fixtures/): the recorded outputs, one folder per parser, and a made file (`made.*`, and the `rsyslog.conf` of Debian) for a program that an image does not have.
    The outputs come from Debian 13 and Ubuntu 24.04, the firewall rulesets from containers, and two ufw rulesets from a container of Ubuntu 22.04.
    The files of the package facts and the `findmnt` listings come from containers of Debian 12 and 13 and Ubuntu 22.04 and 24.04.
    `almalinux-9.grub.cfg` is the output of `grub2-mkconfig` in a container of AlmaLinux 9, with a fake secret in `GRUB_CMDLINE_LINUX`.
    In each `findmnt` listing, one mount hides another.
    The line of `/home` with the fake secret is added by hand.
    The files of `rpmdb/` come from SQLite, with made-up packages, and `rpmdb_tests.rs` gives the commands that made them.
    Each fake secret `seawall-fixture-secret-<n>` stands in for a secret of a real file, and the tests check that no value and no error holds one.
*   [tests/fixtures/approvers/](tests/fixtures/approvers/): approvers files made from the committed public keys.
*   [tests/fixtures/sshsig/](tests/fixtures/sshsig/): the signature vectors, which serve no parser.
    They hold public keys, their `ssh-keygen -l` fingerprints, a plan block and its signatures, all made with `ssh-keygen`.
    The repository holds no private key.

## Add a fact

A declared fact is in the list, and the helper does not read it yet.
Its record is `FactRecord::declared` with the name, and `Fact::from_name` does not give it.
So the helper, the gateway and the area-file loader refuse it as an unknown fact.

These steps build a declared fact.
`<group>` is the name of its file in `src/facts/`.
For a fact that is not in the list, first add its line to the list in [src/facts/mod.rs](src/facts/mod.rs) and its row to "Facts" and "Sources and parsers" of [docs/designs/check_library.md](../../docs/designs/check_library.md).

1.  Write the parser in `src/parse/`, its fixtures in `tests/fixtures/` and its tests in `tests/facts_<group>.rs`.
2.  Replace the declared record in `src/facts/<group>.rs` with the full one.
    Add its unit tests there.
    When the argument is an id, add its table to [src/tables.rs](src/tables.rs).
    Each path there has a value for each family of distributions.
    One that differs is a constant in [src/names.rs](src/names.rs).
3.  Write the read in `crates/helper/src/inspect/<group>.rs`, with its unit tests.
4.  Replace the declared cases in `crates/helper/tests/common/facts/<group>.rs` with the refused and accepted calls of the fact, and give their counts.
5.  Add `crates/checks/tests/fixtures/comparisons/<fact>.txt`.
    It starts with the lines `common <n>` and `own <n>`, the numbers of the lines that follow.
    Write a line `common <comparison>` for each line of `common.txt` that fits the fact, in the same order.
    For a comparison that only this fact is tried with, write a line `own fits <comparison>` or `own refuses <comparison>`.
6.  Set the Status of the fact to `built` in "Sources and parsers", and add the fact to "Closed lists" of [docs/designs/seawall.md](../../docs/designs/seawall.md).
7.  Add the fact to the two tables of facts in [helper/install.md](../../helper/install.md): what it prints, and what the helper reads for it.
8.  Run `cargo run --locked -p xtask -- helper-build`, so that `helper/SHA256SUMS` belongs to the changed helper.
    Git ignores the file.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p protocol --locked
```
