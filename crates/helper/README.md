# crates/helper

This crate is the helper `seawall-helper`, the static binary that runs on each target, with its read side and its write side.
It answers `inspect <fact> [<argument>...]` for one fact, and `inspect batch` for a list of facts on its standard input.
It also answers `apply`, `confirm` and `reverse` for the step types that `IMPLEMENTED_STEPS` of [crates/protocol](../protocol/README.md) lists.
`apply` runs a plan only with an approver's signature over it on its standard input.
`apply cancel` uses up such a signed plan and changes nothing else on the target.
`load-tables` loads the tables of the confirmed firewall steps, for the boot unit [helper/seawall-firewall.service](../../helper/seawall-firewall.service) and the drop-in [helper/nftables-seawall.conf](../../helper/nftables-seawall.conf).
`load-ruleset` loads the operator's ruleset file and these tables as one transaction, for the drop-in [helper/nftables-seawall-ruleset.conf](../../helper/nftables-seawall-ruleset.conf).
`ask` and `serve` are the two ends of the way in, which "How a call reaches its service" describes.

It replaced an earlier POSIX shell helper, and it keeps that helper's interface.
It takes the same argument words and refuses with the same reasons.
It prints the same values and uses the same exit codes, 0, 1, 2 and 64.
It adds one exit code: `apply` exits 3 when another run of the helper holds the plan id or its nonce.
`ask` exits 4 when the answer of a service is cut, so the result is unknown.
The crate also adds the form `apply cancel` and the modes `load-tables`, `load-ruleset`, `ask` and `serve`.
The helper starts itself with the mode `look`, and nobody else uses it.

[docs/designs/check_library.md](../../docs/designs/check_library.md), "The Rust helper", gives its interfaces and code rules.
[crates/xtask](../xtask/README.md) builds the binary for `x86_64` and `aarch64`.
The same command writes the SHA-256 of each to `helper/SHA256SUMS`, which Git ignores.
[helper/install.md](../../helper/install.md) installs it on a target.

## How a call reaches its service

The forced command of each SSH key runs `seawall-helper ask` and the words of the call, as `seawall-read` or `seawall-write`.
`src/way_in.rs` holds both ends of the way in:

*   `ask` checks the words with `parse_args` and refuses the modes that only root runs.
    It answers `inspect helper_checksum` itself.
    For every other call, it connects to one socket in `/run/seawall-target` and sends the words and its standard input.
    It exits with the code of the last frame.
    With no hello from the service, it exits 1, because it sent nothing.
    With an answer that has no whole last frame, it exits 4.
*   `serve <service>` is the process that systemd starts for one connection, with the connection as its standard input.
    It greets, reads the whole request and checks it again.
    It refuses a call that belongs to another socket.
    It then runs the call, writes the output as frames, and sends the last frame with the exit code.
    A client that leaves does not stop the run.
    One line in the journal goes before the run and one after it.
    For the run, the standard input of the process is `/dev/null`.
    `nft` 1.0.9 refuses to run when `/dev/stdin` is a socket, and in the service of the firewall fix it sees the standard input of the helper there.

The frames come from `frames` of [crates/protocol](../protocol/README.md).
An earlier version used `sudo` as its way in.
The helper refuses such a call from one of the two accounts with exit 64, before it reads the words.
[helper/install.md](../../helper/install.md), "The way in", gives the sockets, the limits and the journal lines.

## How the two fixes keep off other processes

The service of the SSH fix runs as root with one capability, and sees no other process and no socket of systemd.
The service of the firewall fix has an account of its own with one capability, and sees no socket of systemd either.
[helper/install.md](../../helper/install.md), "The service of the SSH fix" and "The service of the firewall fix", lists their rights.

*   Their units refuse the system calls that can only signal, slow or look into another process.
    `@known` is the first line of their filter, so they also refuse a call that the systemd of the server does not know.
    `fcntl`, `ioctl`, `prlimit` and `prctl` can reach another process with one of their arguments.
    `src/filter.rs` allows only the arguments of these four that `sshd`, `nft`, `ss` and the helper need, and refuses every `flock`.
    So it also refuses a command that a later kernel adds.
    When a new version of one of these programs needs one more command, add it to the list there.
    It builds that filter with `seccompiler`, because the crate has no unsafe code.
*   `src/main.rs` takes the locks, sets the filter and only then lets `serve fix-ssh` or `serve fix-firewall` read the request.
    The SSH fix needs the first lock, and the firewall fix also needs the second one, of the table files.
    A client controls none of the input before that point.
    `undo ssh` and `undo firewall` do the same before they change anything.
*   `FirstLock` in `src/write.rs` carries the locks, or the reason why one is missing, to the mode that needs them.
    `serve fix-firewall` holds both locks or none.
    When the second lock is busy, it gives the first one back, waits 100 milliseconds and tries again.
    It does this for at most 60 seconds.
    So the undo of another fix does not wait behind it.
*   A run that has its whole request puts a sign on the lock file while it waits.
    The sign is a shared lock of `fcntl`.
    A service of one of the two fixes that got the lock and finds the sign gives the lock back.
    The queue of the kernel does not give this order.
    A new client can take a free lock before the run that the kernel wakes.
    An undo always puts the sign, also that of an SSH or firewall fix, and never gives the lock back.
    `load-tables` and `load-ruleset` put a sign on the file of the second lock.
*   `Service::request_wait` in `src/way_in.rs` gives the firewall fix 5 seconds for a whole request, and each other service 10.
    `load-ruleset` waits only 10 seconds for the second lock, so a client that sends nothing must end before that.

## How the two fixes reach systemd

*   `serve fix-ssh` and `serve fix-firewall` compare their rights with those of their unit in `src/sandbox.rs`, before they read a request.
    They also stop when a later mount of the server can arrive.
*   `src/main.rs` tells `RealTarget` in `src/runner.rs` that the process runs in one of these services.
    `RealTarget` then sends each call of `systemctl` and `systemd-run` to the guard of the kind, `serve guard-ssh` or `serve guard-firewall`, through `ask_guard` in `src/way_in.rs`.
    The words are a closed list, and the guard makes each unit name itself.
    A call that the guard does not have is an error.
*   The runner waits at most 30 seconds for an answer.
    When no answer says that the timer runs, `apply` stops before the change and exits 1.
*   The timer of an SSH fix is `seawall-undo-ssh@<plan id>.timer`, and its service runs `undo ssh <plan id>`.
    That of a firewall fix is `seawall-undo-firewall@<plan id>.timer`, and its service runs `undo firewall <plan id>`.
    `undo` makes the same check of its rights, waits for the locks with no limit and never stops its own service.
    `ask` and `serve` refuse the word.
*   The account fix keeps the timer `seawall-reverse-<plan id>.timer` and calls systemd itself.
    A `reverse` that root runs by hand also calls systemd itself, for each kind.

`tests/units.rs` compares the units of the two fixes and of their undos with `Recipe` in [crates/protocol](../protocol/README.md).

## How the check service reads

`serve check` runs as a plain account with no capability.
`src/inspect/service.rs` holds its `Host`, which wraps the `Host` that root uses:

*   It first reads each path as the plain account.
    When the answer is "permission denied", it asks `serve files` for the file or for the metadata of the folder.
    For a link, it asks for the path that the link leads to, because `serve files` follows none.
    It asks only for a path that `reader_gives` or `meta_id` of [crates/protocol](../protocol/README.md) allows.
    For every other closed path, the fact cannot be read.
    A home folder in a closed folder is the exception: its line in `accounts` has `closed`.
    For `sshd_config`, its drop-ins and their folder, it asks `serve read-ssh` in the same way.
*   It never starts `sshd` or `nft`.
    `serve read-ssh` runs `sshd -T`, and `serve read-firewall` runs `nft list ruleset`, as text or as JSON.
    The answer holds how the program ended, its standard error and its output, and the parsers here read it.
    The new tries of `nft` run here too.
*   It sends each fact of `ROOT_FACTS`, and `glob_meta journal_files`, to `serve check-root` and never tries it here.
    `modprobe` and `apt-config` leave out a file that they cannot read, and give no error.
    `findmnt` shows the read-only mounts of the unit in place of those of the target.
*   It refuses `/run/credentials` and `/run/systemd/incoming` before the look, because systemd changes both inside a service.

An inner call that fails, stays silent or gives a cut answer makes the fact unreadable, and the reason names the cause.
The inner calls use the frames of the way in, through `ask_inner` in `src/way_in.rs`.

`serve files` is the file reader in `src/reader.rs`.
It opens a path with no link on it, takes only regular files, and refuses a file or folder of mode 0, which is how systemd hides one.
It parses only two files: `/etc/shadow`, to take the hashes out, and `/etc/os-release`, for its `ID` line.
That line gives the family of the system, which decides the closed list.

`serve read-ssh` uses the same code with a list of its own, `ssh_reader_gives` and `SSH_META_FOLDERS`.
The programs of `serve read-ssh` and `serve read-firewall` are in `src/program_reader.rs`.
Each word is one fixed run, and no word of a request becomes an argument.

`serve check` and the three readers first compare their rights with those of their units, in `src/sandbox.rs`.
They also stop when a later mount of the server can arrive.
They answer `sandbox_missing` and read no request when one differs.

A direct `inspect` as root uses none of these services and reads everything itself.

## A path behind an automount that is not mounted

A look at such a path can start the mount and wait for it.
On a newer kernel, it gives "permission denied" in a service.
So `RealHost` in `src/inspect/mod.rs` and the readers in `src/reader.rs` ask `src/mounts.rs` first, and refuse the path with `FsError::NotMounted`.

*   The error is neither "missing" nor "denied", so no read takes the path as absent or closed.
    When a new read replaces an error by a value, give this error a case of its own.
*   `src/sshd_sight.rs` looks at each `Include`, `HostKey` and `HostCertificate` line before `sshd -T` runs.
    An SSH fix takes the same look before its first write, in its service and by hand.
    In the SSH reader, an `Include` that goes to a place that its unit hides counts too.
    `READER_HIDDEN` has these places, and a test compares the list with the unit.
    So `sshd -T` does not run there when the look cannot follow every line.
    A hidden `HostKey` is no error of the look, but the reason names it when `sshd -T` fails.
*   A link to `/dev/null` is an empty file for `sshd`, so `fsops::as_sshd` reads no line there.
    The number of the device tells, and any other device or a pipe is an error.
*   `fsops::glob_existing` gives `FsError::Pattern` for a pattern that `sshd` and the C library can read in two ways.
    A new read must not take that as a pattern without a match.
*   The list of the mounts is read once for each process.
    It has no entry for an automount that somebody makes later.
*   `approvers_file` has no such guard, because it has no error for it.
    Only root reads it, and it waits for the mount.

## How it reads a fact

The facts, the forms of their arguments and values, and the parsers come from [crates/protocol](../protocol/README.md).
This crate runs the programs, reads the files and passes their text to `protocol::parse`.
The output of `cvtsudoers` goes to the parser as bytes, and so does that of `sshd -T` for `sshd_host_keys`.
A name or a path there can hold bytes that are not UTF-8.

*   The names of some units, programs, files and folders differ between the families of distributions.
    `protocol::names` holds these names, and `src/family.rs` reads the family from the `ID` line of `/etc/os-release`.
    In the services of the firewall fix and of its undo, it reads `/usr/lib/os-release`, because their `/etc` has no such file.
    When the family has no name for what a fact reads, the fact cannot be read.
    So such a unit or file never looks like one that is absent.
    When the `ID` line is missing, repeated or malformed, only the names that both families share are known.
*   Programs run with `std::process::Command`, by the absolute path of the program table `protocol::tables::Program`.
    A program that has no path in the family of the system never starts.
    The environment is cleared, except `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`.
    Each program runs in the folder `/`, as the SSH service does.
    So `sshd -T` gives the path that the server uses for a relative `HostKey`.
    No shell runs.
*   Files are opened and `stat`ed through `rustix`.
    An open file is read with `std::fs::File`, and folders are listed with `std::fs::read_dir`.
    `helper_checksum` refuses a link on the path `/usr/local/sbin/seawall-helper`.
    The shell helper's `sha256sum` follows the link.
*   An open that must refuse a link uses `openat2` with `RESOLVE_NO_SYMLINKS`.
    A kernel before Linux 5.6 answers `ENOSYS`.
    Only then does the helper open the path one part at a time, with `openat` and `O_NOFOLLOW`.
    It refuses a link at every part and gives the same errors.
    It never falls back to a plain open.
*   Each value must have the fact's form and fit in the fact's limit, `Fact::max_output()`, else the fact cannot be read.

`config_value` and `limits` read the files of `protocol::tables::CONFIG_FILES`.
`pam_stack` reads the PAM services of `PAM_SERVICES`.
All three read the drop-ins and the included files too.
They follow links, as the programs that own the files do.
A missing file has the meaning that its program gives it.
Any other error exits 1, so an unreadable file never looks like one that sets nothing.
When `aide.conf` exists, `config_value aide` also runs `dpkg-query` once, for the version of `aide`.
The releases of `aide` read an exclusion in different ways.
When `dpkg-query` gives no version, the helper reads the file as the older releases do.

`approver_keys` reads `/etc/seawall-target/approvers` with the file checks of a signed `apply`, below.
It prints the enrolled keys, `none` or `invalid <reason>`, and exits 0 for each.
The line `hardware-keys-only` comes before the keys when the file has it.
With that line, an `ssh-ed25519` key makes the file invalid with `file_key`, here and for `apply`.

`sshd_option` runs `sshd -T` once for each read and prints the value of one keyword.
`sshd_host_keys` runs `sshd -T` too.
It prints the metadata of each listed host key file that exists, as `glob_meta` does.
`sshd_match_keywords` runs no program and reads `/etc/ssh/sshd_config` and its `Include` files with the scan that `ssh_password_login` uses.
In a `Match` block, `ssh_password_login` also reads the old name `SKeyAuthentication`, which the shell helper did not read.

`listening_ports` runs `ss -Hlntu --cgroup`, then `nft list ruleset` and `nft -j list ruleset`.
When `ss` cannot name a control group, the helper runs it again, at most 3 times in all.
A name that is still missing gives the unit `-`.
When `ss` has no `--cgroup`, as on Ubuntu 20.04, it runs `ss -Hlntu` and every unit is `-`.
Every other failure of `ss` makes the fact unreadable.

`listening`, `listening_ports`, `firewall_input` and `seawall_tables` read `nft list ruleset`.
When another program changes the rules during the listing, `nft` can fail.
`nft` 1.0.2 of Ubuntu 22.04 then sometimes exits 1 with no text.
`nft` 1.1.3 of Debian 13 sometimes exits 0, but prints a table twice and leaves out rules.

`from_ruleset` in [src/inspect/mod.rs](src/inspect/mod.rs) reads the ruleset for these four facts.
The names and texts of `nft -j list ruleset` have escapes, so it runs that command to check that no name looks like a part of a rule.
When the first read gives the unsure value of the fact, such as `allowed`, it reads the ruleset a second time at once.

When the check fails, another program can have changed the rules between the two commands.
So the helper waits 200 ms and runs both again.
The JSON has the handles of all tables, chains and rules, and the kernel gives each new one a new handle.
When the check fails again, it compares the handles with those before.
If they are the same, the rules did not change, and the fact gives its unsure value.
When the rules change in each of the 10 tries, the fact exits 1.
The pauses and the tries after the second are a part of the time for new tries.

The helper drops the listing in each of these cases:

*   `nft` exits with a code other than 0.
*   A signal ends `nft`.
*   The output has the same table twice.

It then runs `nft` again after 200 ms, at most 10 times for each read.
The first new try of the JSON waits only 5 ms.
The JSON comes right after the text, so a program that changes the rules all the time runs beside it more often.
The new tries of one helper call, a batch included, take about 5 seconds together at most.
This includes the calls that the check service makes to `serve read-firewall`.
The helper starts a new try only when one as long as the last fits into the rest of that time.
When too little of that time is left, a fact makes one try.
So the new tries do not use up the time that the gateway gives a fact or a batch.

When the last try of `nft list ruleset` or `nft -j list ruleset` fails too, the fact exits 1.
The reason has the number of tries and what the last one gave.
When `nft` exited with a code other than 0, that is the code and the first line that `nft` wrote to standard error:

```text
seawall-helper: cannot read listening: nft list ruleset failed: exit 1 (10 tries, the rules may have changed during each of them)
```

When `nft` wrote such a line, the reason gives it with the number of tries only: `(10 tries)`.

In the other cases, the text `ended by a signal`, `a table is listed twice` or `the rules changed during each of 10 tries` stands in place of the exit code.

The helper cuts the line of `nft` to 200 bytes and replaces each control character with a space.
When `nft` cannot start, the helper does not try again, and the reason has the system's error.

`apply`, `confirm` and `reverse` of a firewall step also list the tables, and a change of the rules can make that listing fail too.
The helper then lists again, with the same number of tries, the same pause and the same 5 seconds.
All listings of one call share this time, and so does the read of `listening` in `apply`.
`apply` keeps 2 of the 5 seconds for its restore.
The time limits when a new try starts, and not how long the last one runs.

An error text of `nft` ends the tries of `nft list table inet <table>` at once, because a table that is not there gives such a text.
`nft list tables` names no table, so the helper tries it again after an error text too.
When no try works, the mode fails with `nft list tables failed` or `nft list table found no table <table> after the step`.
The first reason has the error text of the last try, if `nft` gave one.

A change of the rules can also make `nft delete table` fail.
`reverse` and the restore of `apply` then run the delete and the listing again until the table is gone.
They have the same number of tries, the same pause and the same 5 seconds.
Only the listing decides, so a table that is already gone needs no new try.
A listing that fails starts a new round, also when `nft` cannot start.
When the table stays, the reason says that Seawall's rules are still loaded, and gives the command that removes them:

```text
seawall-helper: nft delete table failed, so Seawall's rules are still loaded in the table inet seawall-p1. To remove them, run "/usr/local/sbin/seawall-helper reverse p1" as root. The saved state stays
```

When the last listing failed, the reason begins with `nft list tables failed` and says that the rules can still be loaded.

`seawall_tables` lists `/etc/seawall-target/nftables/` with no link on its path.
It runs `nft` only when the folder holds a table file.

`parts` runs no program.
It looks with `lstat` for the two unit files and the start link of each socket.
A missing file counts as not there, and any other error makes the fact unreadable.

`unit` and `active_units` run `systemctl show` once each.
`active_units` passes the pattern `*` to systemctl as it is, because no shell runs.

`file_meta` and `glob_meta` take a key of `PATH_FILES` or `GLOB_PATTERNS` in `protocol::tables`, never a path.
They print the `lstat` of each path, so a link prints as a link.
`getent` gives the names of the owner and the group, once for each id.
A path that does not exist is `absent`.
Any other error makes the fact unreadable.
[helper/install.md](../../helper/install.md), "The facts", gives the values.

`account_state` runs `getent passwd` to see whether the account exists, because an account can come from a directory on the network.
The rest of its answer comes from the line of the account in `/etc/shadow`.

`accounts`, `groups`, `shells`, `root_path` and `shell_settings` read the target's account and login files and run no program.
A missing `/etc/passwd`, `/etc/shadow` or `/etc/group` exits 1, and any other missing file counts as empty.
The owner and mode of a home folder or a folder of `PATH` come from a `stat` that follows links.
For an entry of `PATH`, every folder from `/` to it and every link on the way count.
The first folder that another user owns or can write to gives the mode and owner.
Without one, they are those of the entry, or of the nearest folder above an entry that is no folder.
At a line of a login file that is not on its closed list, `shell_settings` exits 1 and names the file and the line.
[helper/install.md](../../helper/install.md), "The account and login files", gives the values and the limits of these facts.

`sudo_defaults` and `sudo_rules` read `/etc/sudoers`, put the text of each included file in the place of its include line, and give the result to `cvtsudoers -c '' -f sudoers` on its standard input.
`cvtsudoers` leaves out an included file that it cannot read, and still exits 0.
So no include line reaches it, and a line of a form that the helper does not read makes the fact unreadable.
The empty `-c` makes it ignore `/etc/cvtsudoers.conf`, which can hide rules.

The output does not name the file of a rule.
So `sudo_rules` also runs `cvtsudoers` on the text of each file of `/etc/sudoers.d` that sudo reads, and gives each rule the drop-in that holds the same text.
When `cvtsudoers` fails on a drop-in, the rules of that drop-in show under `/etc/sudoers`.

`package_versions` runs no program.
It reads dpkg's journal, the numbered files of `/var/lib/dpkg/updates/`, before `/var/lib/dpkg/status`.
dpkg removes a journal file only after the status file holds its content, so no state is lost between the two reads.
When a listed journal file is gone, the helper uses the status file alone.
It takes no lock.

`apt_sources` reads `/etc/apt/sources.list` first and then the files of `/etc/apt/sources.list.d/`, sorted by name.
It runs no program.
As apt does, it ignores a path that leads to no regular file.
`apt_sources_unsigned` reads the same files in the same way.

The files of each of these three facts have a size limit and a count limit, and the fact exits 1 above them.
[helper/install.md](../../helper/install.md), "The package facts", gives the values and the limits.

`scan` walks the local file systems in `src/scan.rs`, and each file of `src/scan/` holds one part of it.
`mounts.rs` says which mounts the walk opens and which ones it reports as unread.
It also has the guard that keeps the walk away from a path where a look can hang.
It finds the other paths of a file too.
`links.rs` follows a path through its links behind that guard.
`owners.rs` finds the name of an id, with `getent` for one that the account files do not have.
`packages.rs` finds the package of a setuid file and compares the two with `dpkg --verify`.
`answer.rs` holds the lines, with the room of each class.
`time.rs` runs a program within the time of the scan, through `run_within` of `src/run.rs`.
That function kills a program that takes too long.
The walk takes the root folder, the mounts, the clock and the programs as arguments, so the unit tests in `src/scan/tests.rs` need no root.
`mounts.rs` also gives the mounts that the walk leaves out, and `answer.rs` names them in the section `left_out`.
[helper/install.md](../../helper/install.md), "The scan of the file systems", gives the lines and the limits.
`ScanClass` in `crates/protocol/src/facts/scan.rs` reads the lines of one class back from the value, for the checks.

`sysctl` reads one file of `/proc/sys`, and `sysctl_persisted` reads the files of the `sysctl.d` folders.
Neither runs a program.
A listed file that is a link to `/dev/null` or to nothing counts as empty and still hides the files of its name.
`kernel_cmdline`, `grub_password` and `banner` read one file each.
In the Red Hat family, `grub_password` also reads `user.cfg` when `grub.cfg` uses the password of that file.
`kernel_release` calls `uname`.

`kmod` reads `/proc/modules` and then runs `modprobe -n -v --show-depends`, which loads nothing.
It reads the standard error of `modprobe` to tell a missing module from another failure.
A reason never quotes that text, because it can hold a line of `modprobe.d`.

`apparmor` runs `aa-status` only when the kernel says that AppArmor is on.
`apt_setting` runs `apt-config dump` with the one key, so no other setting of APT reaches the helper.
[helper/install.md](../../helper/install.md), "The kernel and boot facts", gives the limits of these nine facts.

`mount` runs `findmnt`.
`mount_persisted` runs `systemctl show` on the mount unit.
It runs `systemctl cat` too when the next boot starts that unit.
It also reads `/etc/fstab` and looks for a newer unit file, because systemd does not report a source that it has not read.
For `/dev/shm`, which has no unit, it reads `/etc/fstab` and runs no program.

`audit_status` runs `auditctl -s`, and prints `not-installed` when `/sbin/auditctl` does not exist.
`audit_ruleset` runs `auditctl -l`.
`audit_ruleset_persisted` reads the files of `/etc/audit/rules.d/` that `augenrules` loads, and runs no program.
`time_sync` runs `timedatectl show`.
[helper/install.md](../../helper/install.md), "The mounts and the audit rules", gives the limits of these facts.

A refusal prints `seawall-helper: <reason>` on stderr and exits 64.
A fact that cannot be read prints `seawall-helper: cannot read <fact>: <reason>` on stderr and exits 1, with nothing on stdout.

## How it reads a batch

`inspect batch` reads at most 65,537 bytes of standard input, so that a longer input is refused and never read to its end.
`parse_batch` then checks the whole input and each line, with the rules of `protocol::batch` and the argument checks of a single `inspect`.
The first check that fails refuses the whole batch with exit 64 and one line `seawall-helper: <reason>`.
A line with an unknown fact becomes an entry of its own.
So does a line with an id that has the form of the fact's table and is not in it, such as a path id of `file_meta`.
[helper/install.md](../../helper/install.md), "A batch of facts", lists the checks in their order.

`inspect::batch_on` reads the entries in order, through the same `Host` as a single `inspect`.
It writes each entry as soon as the fact is read: the header line `#seawall <index> <status> <length>`, the bytes and a line feed.
It takes the clock as a function, so the unit tests reach its deadlines with a fake clock.
An entry must start within 120 seconds, and a `scan` or an entry after it within 400 seconds.
So slow facts leave the scan its time.
`Host::set_limit` gives the same limit to the calls that the check service makes to the other services.
A program that the check service runs itself, such as `ss`, has no limit: when it hangs, no later entry starts.
`batch_on` flushes each entry, because systemd can end the service in a later one.
The binary uses the real clock.
A failed write, such as a closed pipe, stops the batch with exit 1 and the line `seawall-helper: cannot write batch`.

## How it checks a signed plan

`apply` reads its standard input after the words passed their checks, at most 8193 bytes.
The input must be at most 8192 bytes.
It holds the eleven lines of the plan block, then one armored `SSHSIG` signature from `-----BEGIN SSH SIGNATURE-----` to `-----END SSH SIGNATURE-----` and a line feed.
The helper checks it before any change, in this order.
`src/write.rs` makes the last check, and `src/signature.rs` makes the others.
It refuses with exit 64 and the line `seawall-helper: refused: <reason>`:

*   `signature_missing`: empty input, or a block with nothing after it.
    `protocol::SIGNED_PLANS_REQUIRED` is `true`, so no plan runs unsigned.
*   `plan_malformed`: more than 8192 bytes, a block that is not of the form, or bytes after the block that are not one armored signature.
*   `plan_mismatch`: the block's plan id, step type, words or guard delay differ from the words of the call.
*   `host_key_mismatch`: the block's `host-key` is not the fingerprint of any `/etc/ssh/ssh_host_*_key.pub`.
*   `approvers_file_invalid`: `/etc/seawall-target/approvers` is missing, a link or not a regular file, not owned by root, writable by its group or others, or has a line of another form.
*   `key_unknown`, `signature_invalid`: `protocol::sshsig::verify` refuses the signature.
*   `plan_expired`: the clock is past `not-after`, or `not-after` is more than 7 days and 5 minutes ahead.
*   `recipe_mismatch`: the block's `recipe` is not the checksum of this helper's own recipe for the step.
    The recipe has the unit names of the system's family.

Before the last check, the helper reads the family of the system.
When it is not known, `apply` exits 1 and the block stays unused.
In that case, `confirm`, `reverse` and the undo timer use the recipe of the Debian family.

Under the first lock, `apply` starts with two checks.
The folder of the kind must not be on a read-only file system, and no folder of the names can be lost.
When one of these checks fails, `apply` exits 1 and the block stays unused.
Then, as its first change, `apply` creates the nonce file `/var/lib/seawall-target/<kind>/signed/<nonce>` with `O_EXCL`.
An existing file gives `plan_replayed`.
The file holds the line `not-after <time>`.
`apply` syncs the file, the folder `signed/`, the folder of the kind, the state folder and its parent before it goes on.
So a power loss after a change does not let the block run again.
When the file cannot be written or a sync fails, `apply` exits 1 with nothing changed, and the block is used.
It uses the result of the claim only after the checks of the plan id.
So a saved state or a loaded timer still exits 3.
For `firewall_restrict_port`, a run by hand then waits for the second lock, with the first one held.
When that wait ends, it exits 1 and never claims again.
After that wait, it reads the clock again and refuses an expired block with `plan_expired`.
The service of the firewall fix has the second lock already.
When that lock file cannot be opened, both exit 1 here.
The block is used in each of these cases.
`apply` removes the nonce files of its kind whose `not-after` passed more than a day ago.

So a signed block runs at most once, also when a check under the lock or its step fails.
A refusal before the lock leaves no nonce file, so the same block can come again.
An `apply` that does not get the first lock claims the nonce too.
So does one in the service of the firewall fix whose wait for the second lock ends.
So a later copy of the block gets `plan_replayed`.

`apply cancel` makes the same checks, except the comparison of the recipe, and claims the nonce with the same function.
It carries out no recipe, so it can use up a plan that `apply` refused with `recipe_mismatch`.
It needs neither lock, because a claim changes nothing and `O_EXCL` lets only one claim succeed.
It exits 0, 1 or 64.
The fact `nonce` looks for the nonce file in the folder of each kind first and reads the first lock after it, through `has_entry` and `lock_is_free` of `src/fsops.rs`.
A run that changes the target claims under the lock and holds it to its end.
So `used` means that this run has ended.

The saved state of a signed `apply` gets the file `signature` with the lines `nonce <nonce>`, `key <key id>` and `block-sha256 <hex>`.
That of a firewall step also gets the file `block`, the signed input as it came.
`confirm` of a firewall step passes this file to `check_saved` in `src/signature.rs`, before the rest of the saved state.
`check_saved` makes the checks of `apply` on the form, the plan id, the step and its words.
It also checks the host key, the approver's key and the signature.
It leaves out the clock, because a `confirm` can come after `not-after`.
When a check fails, `confirm` exits 1 and changes nothing.
Its reason says when the plan has the marker `reverse-failed`, and when systemd shows no loaded timer that undoes the step.
So a false saved state in the folders of `seawall-fix-firewall` confirms no other fix.
`reverse` and `undo` need no block, because a revoked key must not stop an undo.
The plan id `signed` names the nonce folder of each kind, so the write modes refuse it with exit 1, and `pending` does not list it.

## How it changes a target

What each step type changes and how the helper undoes it is a recipe in [crates/protocol](../protocol/README.md), and `src/runner.rs` carries it out.
The state of each kind of fix is separate.
`<kind>` below is `ssh`, `account` or `firewall`, from `Kind` in `src/kind.rs`:

| Path | Mode | Holds |
| --- | --- | --- |
| `/var/lib/seawall-target/.lock` | 0600 | Nothing. It is the first lock, common to every kind |
| `/var/lib/seawall-target/<kind>/<plan id>/` | 0700 | The saved state of one plan |
| `/var/lib/seawall-target/<kind>/signed/<nonce>` | 0600 | The `not-after` of a used block |
| `/var/lib/seawall-pending/<kind>/<plan id>` | 0600, in folders of mode 0755 | Nothing. Its name tells `pending` of the saved state |

No run of a step touches the folders of another kind.
This limits a fault in the code of one kind.
The units of the SSH fix and the firewall fix also limit a helper that somebody took over.
The unit of the account fix has no such limit.
The helper does not read, move or report the state that an earlier version left directly in `/var/lib/seawall-target/`.
[helper/install.md](../../helper/install.md), "Replace an earlier helper", says how to finish the old plans first.

*   `apply` writes the saved state to a temporary folder in the folder of its kind and syncs each file and the folder.
    It then writes the name for `pending` and syncs the file, its two folders and their parent.
    It renames the temporary folder, then syncs the folder of the kind, the state folder and its parent.
    It syncs every folder in each run, also one that was there, because a run that was cut off can have made it.
    Only then does it start the guard and the step, so a reverse finds the whole saved state after a power loss.
    When a sync fails, `apply` removes the saved state and its name and exits 1 with the target as before.
*   Before the lock, `apply` and `apply cancel` make the folder of the names of the kind when the state folder of the kind is missing.
    They sync it, then make the state folder of the kind.
    They exit 1 when any kind has names and no state folder, because a missing mount can hide its saved states.
    `apply` also exits 1 when any kind has a saved state and no folder of the names, because a missing mount can hide that folder.
    `apply cancel` writes no name, so it does this only when it has to make the folders of its own kind.
    The nonce of the block is unused each time.
*   The write modes have the mask 0077, so `apply` sets the mode 0755 of the folders of the names on their descriptors.
    A folder or a file that root makes in a folder of the account `seawall-fix-firewall` gets this owner.
    It repairs the mode of a folder with the right owner: this account for the kind `firewall`, root for the others.
    It refuses a folder of another owner, a link and a path that is not a folder.
*   `confirm` and `reverse` look for the plan id in each kind.
    A saved state whose step has another kind than its folder gives exit 2.
    A saved state of the kind `firewall` does not count beside one of another kind with the same plan id.
    With a plan id in the other two kinds, `confirm` exits 2 and leaves the timer armed.
    `reverse` then handles each kind on its own, and gives the highest exit code and every reason.
    When it reversed one kind and failed in another, it exits 2, because the target is no longer as before.
    For each kind, it restores the state first, then stops the timer and the service, and removes the saved state last.
    So a run that is cut in the restore still has the timer of its plan.
*   Both lock files are opened for reading, so that a run with fewer rights can take them.
    That open also works on a read-only file system, so `is_read_only` of `src/fsops.rs` asks `fstatvfs` about the folder that a mode must change.
    A read-only folder of the kind gives exit 1 before the timer, the marker or the target is touched.
    A read-only `/etc/seawall-target` counts as a second lock that cannot be opened.
    On NFS, an exclusive lock needs a file that is open for writing, so each write mode exits 1 there.
*   The programs run as for `inspect`.
    Their standard output goes to `/dev/null`, except where the helper reads it.
*   Every file change goes through `rustix`.
    Each file and folder is opened as "How it reads a fact" says, so a link on its path is refused.
    A name changes only relative to its folder (`mkdirat`, `renameat`, `unlinkat`).
*   The drop-in `/etc/ssh/sshd_config.d/00-seawall.conf` is written to `.00-seawall.conf.new` with `O_CREAT | O_EXCL`.
    It gets owner root:root and mode 0600, is synced and is then renamed.
    The folder is synced after the rename.
    A table file and its mark are written the same way, to `.<name>.new` in its own folder, with mode 0644.
    A restore writes the saved copy to `.00-seawall.conf.new` too, with the owner, mode and times of the copy.
    It compares the bytes and syncs the file before the rename, and syncs the folder after it.
    When the plan had no earlier drop-in, a restore removes the file and syncs the folder.
*   A sync that fails never stops an undo, neither in `reverse` nor in the restore of a failed step.
    The helper first puts the file back, runs `sshd -t` and reloads sshd, or unlocks the account, or deletes the table.
    Only then does it exit 2 with a reason that names the sync, and the saved state stays for the next `reverse`.
    The timer runs its reverse once, so a stop at the sync keeps a locked-out person out.
    The lists `UNDO`, `SAVE`, `STEP` and `CONFIRM` in the tests of `src/write.rs` name each sync.
    The tests fail each one in turn, and they fail for a sync that no list names.
*   `usermod`, `chage` and `passwd` sync the new `/etc/shadow` before they rename it, but not the folder.
    So the helper syncs `/etc` after an account step and after its restore.
*   The saved state goes only when the restored state is on the disk.
    The helper renames the folder to `.<plan id>.new` and syncs the folder of the kind.
    It then removes the name for `pending`, and last what the folder holds.
    So a run that is cut off leaves the whole saved state or none, and never a saved state with no name.
    With only a part of it, a later `reverse` removes an earlier drop-in and does not put it back.
    When a sync fails or the name cannot be removed, `reverse` exits 2 and the whole saved state stays.
    A failed sync after the removal of the name changes nothing, because a power loss can then bring back only the name.
    This holds for each repeated `reverse`, also when the change is undone already.
*   A name with no saved state only keeps the plan open.
    `reverse` of its plan id clears the name under the lock and still exits 1.
    It leaves the name in three cases, and the reason then names the path.
    In the first, the plan id has an entry that is not a folder.
    In the second, the folder of the kind cannot be synced, so a removed saved state can still come back.
    In the third, the state folder or the folder of the kind is missing, so the saved state can be hidden.
    `confirm` creates and clears nothing.
*   For `firewall_restrict_port`, the three modes take a second lock after the first one, `/etc/seawall-target/.lock`.
    `load-tables` and `load-ruleset` take only the second one, so they need nothing in `/var`.
    No run takes the first lock while it holds the second, so no two runs wait for each other.
    To see whether a mode holds the write lock, look at the first one: `apply` takes it first.
*   `load-tables` waits at most 5 minutes for its lock, and `load-ruleset` at most 10 seconds.
    The run of an undo timer waits with no limit, and every other run at most 60 seconds for both locks together.
    The service of the SSH fix takes the first lock before it reads the request.
    The service of the firewall fix takes both before that, and its undo waits for both before it changes anything.
    An `apply` that does not get the first lock claims the nonce of its block without it and exits 1.
    That is an `apply` whose wait ended or whose lock file cannot be opened.
    It exits 3 when another run claimed the nonce first.
    `confirm`, `reverse`, `load-tables` and `load-ruleset` exit 1.

A write mode prints nothing on stdout.
It exits 0 when it succeeded.
Otherwise it prints `seawall-helper: <reason>` on stderr.
It exits 1 when the target is as before.
It exits 2 when the target can be changed, and then the saved state stays for a later reverse.
`apply` exits 3 when the plan id already has a saved state or a scheduled reverse.
It also exits 3 when it did not get the lock and another run had claimed the nonce of the plan.
This run changed nothing, but the run that holds the plan id or its nonce can change the target.

## How a firewall step lasts

A table that `apply` loads is gone after a reboot.
So `firewall_restrict_port` also has the table file `/etc/seawall-target/nftables/seawall-<plan id>.nft`.
The file starts with `table inet <table>` and `delete table inet <table>`, then holds the rules that `apply` loaded.
So `nft -f` on the file itself replaces the table in one transaction.

*   `apply` first runs `systemctl is-enabled seawall-firewall.service`, which must print `enabled`.
    Then `systemctl show -p DropInPaths --value nftables.service` must list the drop-in `/etc/systemd/system/nftables.service.d/seawall.conf`.
    The helper asks systemd because a file that systemd has not loaded protects nothing.
    `/proc/1/mountinfo` must show no mount of its own above the helper or the table folder, except `/`, `/usr` and `/etc`.
    The boot unit waits for no mount, so files on such a mount are not there when it starts.
    The helper reads the mounts of process 1, because the service of the fix has mounts of its own.
    The table folder must pass `fsops::check_owned_dir`, and the table file and its mark must not exist.
    Else `apply` exits 1 with no change, and the nonce is used.
*   After these checks and before the saved state, `apply` performs the list `first` of the recipe, also with a guard delay.
    It makes the table folder with `fsops::ensure_owned_dir`.
    The service of the fix cannot make it, so the install makes it, and `apply` exits 1 when it is missing.
    So each saved state that this helper makes has a table folder, and a `reverse` that finds none knows that somebody moved it.
    An earlier helper left the folder to `confirm`, so a `reverse` of its unconfirmed step can find none and fails in the same way.
*   With a guard delay, `confirm` writes the file and its mark.
    It builds the rules from the saved `step` line, never from the running ruleset.
    It requires the loaded table and what `apply` requires of the unit, the drop-in and the mounts.
    It writes the file and the mark, and only then stops the timer and the service.
    Before it writes the file, `fsops::ensure_owned_dir` syncs the table folder and its parent, also when the folder exists.
    The run that created the folder can have ended before its own sync.
    So a failed write leaves the timer running.
    Without a guard delay, `apply` writes the file after its checks, then the mark `confirmed`.
*   The mark `/etc/seawall-target/nftables/seawall-<plan id>.mark` holds one word with no line feed.
    After the table file, `confirm` writes `stopping-timer`, stops the timer, writes `confirmed`, then stops the service.
    When it cannot write `confirmed`, it still stops the service, then exits 2.
    A mark that holds `confirmed` is never changed back.
    Each write is a new file, a sync, a rename and a sync of the folder.
    So a power loss never leaves a part of a word.
    The mark is in `/etc`, beside the file, because `/var` can be mounted late or not at all.
*   A `confirm` that fails reads the mark to decide about the table file, whichever run wrote it.
    With `confirmed`, it removes nothing.
    With no mark, no `confirm` came to the stop of the timer, so the file goes.
    With `stopping-timer`, another text or a mark that cannot be read, `systemctl show -p LoadState` decides.
    Mark and file go when the timer is loaded.
    Both stay when the timer is gone or systemd does not answer.
    No guard can be left then, and a timer that still runs removes both in its reverse.
*   When a confirmed file has another text, `confirm` replaces it with `fsops::write_replace_keep`.
    That function leaves a file under the name also when the write fails.
*   When `confirm` stopped the timer but cannot stop the service, the file stays, because no guard is left.
*   `reverse` and the restore of a failed step remove the mark, then the file, then the table.
    They sync the folder after each of the first two.
    The table does not load at a boot once one of the two files is gone from the disk.
    A removal that fails does not stop the next one, because the timer runs its reverse only once.
    The mode then exits 2 with a reason that names what is left.
    The reason also says whether a restart can load the table again.
    When the folder is missing, is a link or is not a folder, both removals fail, because the files can come back with the folder.
    The table still goes, and the saved state stays for a later `reverse`.
    When the delete of the table fails, the helper tries it again, as "How it reads a fact" says.
*   `load-tables` loads each file with a valid table name whose mark is `confirmed` or `stopping-timer`, sorted, with `nft -f -`.
    The mark and the file must be regular files of `seawall-fix-firewall` that nobody else but root can write.
    The text must be the one that the recipe writes (`TableText` in [crates/protocol](../protocol/README.md)), and only the first 256 files are looked at.
    With `stopping-timer`, every check of a `confirm` had passed, and the timer can be gone.
    It gives `nft` the line `flush table` in place of `delete table`, so a loaded table stays in place during the load.
    It gives the text with `delete table` when `nft` refuses that form.
    It then requires the table in `nft list table`.
    When `nft` did not load a table, it loads all of them again, at most 5 times in all.
    Before each new try, it waits 200 ms.
    The first try always goes through all tables.
    After 5 seconds, a new try loads no further table, and the mode exits 1.
    The line can then name a table that this try loaded, because only a try through all tables clears a name.
    The limit is there because `load-ruleset` waits only 10 seconds for the lock.
    A file that cannot be used and a table that is not confirmed get no new try.
    A table that it does not load does not stop the others.
    It then exits 1 with one line that names each such table, its port and the reason.
    The port comes from the table file, also from one that fails its checks.
    It is used in the line only.
    The folder can fail its checks, and the lock can be held.
    The line then names the tables that have a file, at most 20.
*   `load-ruleset` gives `nft -f -` one text: an `include` line with the operator's file, or `flush ruleset` for `none`, then the same tables.
    It adds a last rule `drop` to each table.
    The kernel can use a new chain a moment before its `policy drop` is in force, and the rule covers that moment.
    A path that is there and is no regular file is refused, because `nft` skips an `include` of a folder with no error.
    A file that is not directly in `/etc` is read first.
    When it has an `include`, the mode loads nothing, names the line and exits 1.
    `nft` 1.1.3 looks for a relative path in the folder of the file that `-f` names, and the text on standard input has no folder.
    When `nft` refuses the text, it checks each table alone behind `flush ruleset` with `nft -c` and tries once more without those that fail.
    It exits 1 when that load fails too, or when no table was at fault.
    The loaded ruleset is then as before.
    It exits 0 and prints nothing when it left out a table, because `load-tables` runs after it and names the table.
*   `load-tables` writes nothing and never looks at `/var`.
    At boot, the root file system can be read-only and `/var` can be missing.
    It opens its lock read-only and never loads a file between the two removals of a reverse.
    Without a lock file, it loads the tables without the lock.

[helper/install.md](../../helper/install.md), "The firewall boot unit", describes the unit for the operator.

## Files

*   [src/lib.rs](src/lib.rs): `parse_args`, which checks the words of a call in the shell helper's order, and `parse_batch`, which checks the input of `inspect batch`.
    It builds on every host.
*   [src/way_in.rs](src/way_in.rs): `ask` and `serve`, the table of the sockets and the limits of a request.
    Its unit tests use a socket pair and run no mode of the helper.
*   [src/reader.rs](src/reader.rs): the file reader, the files of the SSH reader, and the form of their answers.
*   [src/program_reader.rs](src/program_reader.rs): the program runs of the SSH reader and the firewall reader, and the form of their answers.
*   [src/sshd_sight.rs](src/sshd_sight.rs): the look at the files of `sshd` before `sshd -T` runs.
*   [src/sandbox.rs](src/sandbox.rs): the check of a service's own rights at its start.
*   [src/filter.rs](src/filter.rs): the filter on the arguments of system calls for the SSH fix, the firewall fix and their undos, with the numbers of the calls for each architecture.
    An architecture that it does not know is an error, and a call of another one ends the process.
    After it sets the filter, it tries three of the calls.
    A unit test runs the program of each architecture in a small interpreter.
    Another one sets the filter, so `helper-test` leaves it out for aarch64, where QEMU does not know the system call `seccomp`.
*   [src/main.rs](src/main.rs): the thin binary.
    Off Linux, it prints `seawall-helper: Linux only` and exits 64.
*   [src/inspect/](src/inspect/): the reads behind the facts, one file for each fact or for facts that share a parser, each with its unit tests.
    `mod.rs` calls the read of a fact, and runs the batch.
    The reads are behind the `Host` trait, so that the unit tests can use a fake machine, which is in `testing.rs`.
    `service.rs` is the `Host` of the check service.
    A fact that is only declared needs a read that opens nothing and returns the error `the fact is not implemented`.
    No call reaches that read, because `parse_args` and `parse_batch` refuse the fact.
    No fact is only declared now.
    `rpm_packages` reads the RPM database, and no fact uses it yet.
*   [src/rpmdb.rs](src/rpmdb.rs): the folder of the RPM database on each release, and the read of its two files while rpm can write them.
    It reads both files twice and compares the bytes and the file times.
    When they differ or the main file is missing, it tries again after a short pause.
    It builds on every host, and its unit tests let a simulated writer change the files between the pieces of a read.
*   [src/family.rs](src/family.rs): the family of the system, which decides the names of units, programs and files.
*   [src/files.rs](src/files.rs): the reads of `config_value`, `pam_stack` and `limits`.
    It holds which files each fact opens, in which order, and what a missing file means.
    Its unit tests use the same fake machine.
*   [src/signature.rs](src/signature.rs): the checks of a signed plan behind the `SigEnv` trait, which build on every host, and on Linux the nonce store.
    Its unit tests sign blocks with keys made from a fixed seed.
*   [src/kind.rs](src/kind.rs): the three kinds of fix, the folder name of each and the kind of each step type.
    It builds on every host.
*   [src/mounts.rs](src/mounts.rs): the mounts that the helper sees, from the text of `/proc/self/mountinfo`.
    The SSH fix looks there for a folder that takes writes.
    With the same list, it finds out whether it can see the files that an `Include` line names.
    It opens no folder behind an automount, because that can start the automount.
    The reads use it to refuse a path behind an automount that is not mounted.
*   [src/write.rs](src/write.rs): `apply`, `cancel`, `confirm`, `reverse`, `load_tables` and `load_ruleset`.
    It holds what every step type shares: the order, the locks, the nonce, the marks and the exit codes.
    It starts no program, and the two lock files are the only files that it makes.
    Its unit tests cover the whole write side.
*   [src/write/by_hand_tests.rs](src/write/by_hand_tests.rs): tests that compare the commands of `seawall fix manual` with what the helper does.
    They run the commands in `/bin/sh` with stand-ins for the programs, in a temporary folder.
    When a change of a recipe fails them, change `src/by_hand.rs` of [crates/protocol](../protocol/README.md) too.
*   [src/runner.rs](src/runner.rs): carries out the actions of a recipe on the machine, behind the `Target` trait.
    The recipes are in `src/recipe.rs` of [crates/protocol](../protocol/README.md).
    The unit tests of `write.rs` give it a temporary folder, fake programs and a fixed clock.
    It also holds the time limits of `sshd` and of the reads of the SSH configuration.
    One of its tests fails when the waits of an SSH fix do not fit into the time of its service.
*   [src/saved.rs](src/saved.rs): the saved state of a plan and its name for `pending`, which it writes, reads and removes.
*   [src/run.rs](src/run.rs): runs a program and captures its standard output, or sends it to `/dev/null`, or writes to its standard input.
    `run_through` does both at the same time, so a full pipe cannot stop it.
    For the ruleset and for the listings of the write side, it also captures the standard error.
    `run_within` kills a program after a time and gives it 2 seconds to end.
    The scan uses it.
    `run_or_leave` ends the wait at its limit and does not wait for the end of the program.
    The write side uses it for each run of `sshd`, which can wait for a server on the network.
    `run_this_or_leave` does the same for the helper itself, for a read of the SSH configuration.
    A process that never ends then has no lock.
*   [src/tries.rs](src/tries.rs): the new tries of a listing of `nft`, for the facts and for the write side, and of the delete of a table.
    It starts no program.
*   [src/fsops.rs](src/fsops.rs): all file access of both sides, with the owner and mode checks and the lock.
    It also has the sign of a run that waits for the lock.
    `lock_is_free` tells whether a run holds the lock.
    `is_read_only` has a test hook, because a unit test cannot mount.
    `open_no_links` holds both ways to open with no link, and the unit tests compare them on the same paths.
    `stat_meta` follows a link at the end of a path, and `lstat_meta` does not.
*   [tests/common/](tests/common/): the refused-input list, the inputs that the helper must refuse with exit 64, each with its reason, and the calls that it must accept.
    `mod.rs` holds the cases of the modes and the steps.
    `facts/` holds the cases of the facts, one file for each file of `src/facts/` in [crates/protocol](../protocol/README.md).
    Both test files below use it, and so does the case `refused-forced` of the range test [crates/range-test](../range-test/README.md).
    So this folder uses only `protocol` and the standard library.
*   [tests/refused_input.rs](tests/refused_input.rs): runs every case on `parse_args` and every refusal of `parse_batch`, each with its reason.
    It asserts the number of cases of each mode and each fact, so a dropped case fails the test.
    A fact with no cases fails it too.
    It also holds the reasons of a signed plan to the refusal table of the design.
*   [tests/binary.rs](tests/binary.rs): runs the built binary on every case, and on inputs of `apply` and `inspect batch`.
    An accepted `apply` comes with no input, so it must be refused with exactly `signature_missing`.
    The test refuses to run as root unless `SEAWALL_HELPER_TEST_AS_ROOT=1` is set.
    With the variable, it leaves out the accepted write cases and says so, as "Test" explains.
*   [tests/units.rs](tests/units.rs): fails when a unit of the SSH fix or the firewall fix gives one right more or less than the recipe.
    It reads the units of their undos too.
*   [tests/runner_only.rs](tests/runner_only.rs): fails when a file other than the runner can start a program or change a file for a step.
    It reads the source of this crate and of `protocol`, and holds each file to a table of the names that the file can use.
    When it refuses a new step, describe the step in `src/recipe.rs` of [crates/protocol](../protocol/README.md).
    `helper-test` leaves this test out for aarch64, because the test only reads source text and `scripts/check.sh` runs it.
*   [tests/fixtures/fix-calls.txt](tests/fixtures/fix-calls.txt): the calls, syncs, reasons and files of the fixes, from the code before the recipes.
    The runs of `reverse` have a later order, with the restore before the stop of the timer.
    The undo of the firewall step tries its delete again, and has reasons of its own.
    A unit test of `write.rs` compares the helper with this list.
*   [tests/dependencies.rs](tests/dependencies.rs): fails when `helper` has a direct dependency other than `protocol`, `rustix`, `seccompiler`, `sha2` and `ed25519-dalek`, or names `ed25519-dalek` as anything but a dev-dependency.
    The helper's code reaches it through `protocol`.
*   [tests/linux_only.rs](tests/linux_only.rs): on macOS, says how many tests of this crate run on Linux only.

`inspect/`, `reader.rs`, `sshd_sight.rs`, `sandbox.rs`, `mounts.rs`, `family.rs`, `files.rs`, `write.rs`, `runner.rs`, `saved.rs`, `run.rs`, `tries.rs` and `fsops.rs` are Linux only (`#[cfg(target_os = "linux")]`), and so are their unit tests, `tests/binary.rs` and `tests/dependencies.rs`.
`tests/refused_input.rs`, `tests/runner_only.rs`, `tests/units.rs` and the tests of `lib.rs`, of `rpmdb.rs` and of the checks in `signature.rs` run on every host.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p helper --locked
```

On macOS, this runs only the portable tests, and `tests/linux_only.rs` prints how many tests run on Linux only.
A test that cannot run on this machine prints a line that starts with `skipped:`, with its place and the reason.
When `CI` is set, that test fails.
A unit test of `src/inspect/packages.rs` compares the packages that the helper reads with those of `dpkg-query`.
Both read one copy of `/var/lib/dpkg/status`, so an upgrade during the test does not change the result.
The `ci` job runs the Linux-only tests on Linux.
To check that the Linux code compiles on macOS, add the target with `rustup target add x86_64-unknown-linux-musl` and run:

```sh
cargo clippy -p helper --all-targets --locked --target x86_64-unknown-linux-musl -- -D warnings
```
