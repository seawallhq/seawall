# Copies of servers for trying a fix first

*   **Author:** Filipe Oliveira
*   **Status:** Draft
*   **Date:** 2026-12-28

--------------------------------------------------------------------------------

## Overview

This document designs copies of servers. The present tense below describes the plan. Three parts are built. The library `crates/copy-rules/` reads the rules of one server, gives each path of a folder its class, and writes the lines of the card. `crates/protocol/src/copy_block.rs` holds the form and the check of the signed plan ("The signed plan"). The package shelf is the program `seawall-copy-fetch` ([crates/copy-fetch/README.md](../../crates/copy-fetch/README.md)). No program uses the rules, the classes, the signed plan or the shelf yet. `crates/model/` uses the check for a private key from `crates/copy-rules/`. Every other part is not built yet, so nobody can make a copy.

Before a fix goes to a real server, Seawall tries it on a copy of that server:

*   **The copy is a virtual machine** on a Linux machine of the operator, with the packages, versions, settings, accounts, addresses and services of the server. A list names every known difference.
*   **Known secrets and personal data are replaced on the server, before anything leaves it.** With a backup as the source, this happens on the copy machine, and real data passes through its memory and one encrypted working file.
*   **What Seawall cannot classify stays, with a limit.** An unclassified value in a settings file leaves only with a signature for this value. A file of an unknown kind leaves only with a signature that names the file, or its kind in one folder. Program code in a signed folder, named text files and the bodies in an exported database structure are searched, but their other text is not judged. A secret there that no list, form or rule recognizes leaves readable, also when its key is called `password`.
*   **A file with a private key or a list of password hashes never leaves, when Seawall knows the form of the secret.** Homes and rows stay too, except a single folder or table that a person names, and a folder below `/home` also needs a change by root on the server. An exported database structure leaves with its real names.
*   **Nothing that leaves depends on the value of a secret, except the stop** and two things that show by their form: a token in program code, and a private key or a list of password hashes in a file. When Seawall cannot keep this rule, it makes no copy and tells the reason only to root. The rule does not hold for a secret that no list recognized.
*   **The copy has no way out.** Its network cable ends in a program of Seawall that has no network itself. Seawall tests this once, at the build, before any content goes in.
*   **A person signs for each copy**, or once for up to 7 copies, and the server checks the signature itself. The card names each exception to the rules first.
*   **No part of Seawall gets an account in a database.** A person exports the table structure with one printed command.
*   **The approver sees what the copy shows and what it cannot show**, for the fix in front of them. There is no score.
*   **The copy is encrypted with a key that is only in memory.** It ends after 24 hours, or after the signed time of at most 7 days, or when the copy machine restarts.

The copy lowers the risk of a fix. It replaces neither the approval, nor the health checks, nor the undo. It has no real rows, no real visitors and no real load, so it cannot show a fault that needs one of these.

## Vocabulary

The vocabulary of the base design holds ([seawall.md](seawall.md#vocabulary)). This design adds these words:

*   **Server:** the real server, a target of the scope file.
*   **Copy machine:** the Linux machine of the operator on which copies run. It can be the tool's machine.
*   **Copy:** one virtual machine made from one server.
*   **Group:** copies of servers that belong together, on one closed network.
*   **Rules:** the file `copy.toml`, which says what is allowed to leave each server, and how.
*   **Stand-in:** a made-up value that replaces a secret or a name.
*   **Marker:** a fixed text that takes the place of a value that is not clear.
*   **Place for a secret:** a file, a key or a position that a list or the rules name as holding a secret.
*   **Wire:** the program that is the whole network of a group.
*   **Door:** the one way in, for connections from the copy machine into a copy and never back.
*   **Trial:** one fix, applied and undone on a copy.
*   **Look:** a signed run that counts what a copy lets out and sends no content.
*   **Stop:** the end of a run because a secret cannot be kept apart from normal text.

## The Problem

A health check sees only what it tests, and an undo helps only after the damage. A trial on a copy shows more, before the server is touched.

A copy brings risks of its own. A server holds passwords, keys and personal data, and a copy spreads them to a second machine. A copy that can reach the network can send mail to real people or write into a real database. A copy that somebody forgets stays readable. This design is mostly about these three risks.

## Goals

| Goal | Claim | Mechanism | Limit |
| --- | --- | --- | --- |
| C1 Little leaves | Only what a class or a signed rule allows leaves the server, with known secrets and personal data replaced | Classes of files, a sorter without rights on the server, a search of everything before it is sent | Seawall cannot promise that no secret is left. An unclassified settings value or a file of an unknown kind needs a signature. The other text of signed program folders, of named text files and of the bodies in a database structure is not judged, so a secret there that nothing recognizes leaves readable. The names in a database structure stay real. With a backup, the sorting happens on the copy machine |
| C2 Equal output | Nothing that leaves depends on the value of a secret, except the stop | Random stand-ins at places that are chosen without the value, one sentence for every stop, a lock after it | It does not hold for a secret that no list recognized. In program code, a token can be found by its form, and its stand-in then shows this form. A file that holds a private key or a list of password hashes stays behind as a whole, and the list says so |
| C3 No way out | A copy reaches nothing but the other copies of its group | A cable that ends in the wire, empty networks for QEMU and the wire, a test before content goes in | The test covers normal traffic. It does not show that QEMU or the kernel has no flaw |
| C4 A person signs | No server gives out anything without a signed plan | A signature in a namespace of its own, checked by the reader on the server | One signature allows up to three readings for each copy. For a backup, the copy machine checks the plan |
| C5 A useful trial | The approver sees what a fix did on the copy, and what a copy cannot show | The same gateway, executor and helper as on a server, and a comparison of server and copy | The copy machine reports the result, and Seawall does not check it |
| C6 A short life | A copy ends on time, and its content is unreadable afterwards | Encryption with a key in memory only, two clocks, a checked deletion | Memory in a snapshot or in a hibernation file is outside it |

## Non-Goals

*   No real rows, home folders, mail or uploads in a copy by default.
*   No container as a copy.
*   No score for how equal a copy is.
*   No installation of packages on a server.
*   No proof that the database of a backup can be restored.
*   No approval through a trial. A copy is no target, so "No fix applied without approval" of the base design stays true for every target.

## What the tool claims

"Seawall found no known secret in the copy. It cannot promise that there is none." So a copy is treated as if it held personal data: a closed network, encryption, a short life and a checked deletion.

**What leaves without being classified:**

*   In a settings file, a value that the server cannot classify does not leave without a signature for this value.
*   A file of an unknown kind does not leave without a signature that names the file, or its kind in one folder. A compiled program needs a signature for the single file.
*   Program code in a folder that a person signed for leaves after the replacement and the search. Its other text is not judged. A named text file, or one of a named kind, is treated the same way unless its name says settings or logins. A secret there that no list, form or rule recognizes leaves readable, also when its key is called `password`. The card counts the keys that sound like a secret.
*   No rule lets out a file with a private key or a list of password hashes in a form that Seawall knows. [crates/copy-rules/README.md](../../crates/copy-rules/README.md#known-forms), "Known forms", lists these forms. A secret in another form can leave from a known settings place, such as `/etc/nginx`, or when a signed rule names its file or its folder. So a copy can hold a list of passwords in an unknown form when a signed rule names the folder of the list. A folder below `/home` also needs a change by root on the server. From a backup, no home folder gets into the copy.
*   The database structure that a person exported leaves with the real names of its tables, columns, types and accounts. Default values are judged like settings. The bodies of functions, views, triggers and events are treated like program code, with the same limit.

**What `worked` means:** on this copy, at this time, the fix was applied, its health checks passed, the wire's own test of the ports agreed, a restart changed nothing and the undo brought every compared file and setting back. It does not mean that the fix works on the server.

**What a copy never shows:** real load, real data, real visitors, partners on the internet, a login by a person with their own key, and a fault that comes after days. It also has no real hardware, firmware, disk layout or network card, and nothing of the hoster's own firewall and console. Without `/dev/kvm`, it shows nothing about time, because a slow start can look like a fault.

**What "proven deletion" can mean:** nobody can prove that a disk forgot something. As long as the copy machine was not taken over, Seawall can show that the content was only ever written encrypted or kept in memory, and that the key is gone. NIST SP 800-88 calls this cryptographic erase and sets conditions for it: no sensitive data was stored in plain text before, and no backup of the keys exists outside control. Seawall claims no conformity.

**What the wire test shows:** the closed network held for normal traffic, at the build. The record says "reported by the copy machine", because a copy machine that was taken over can report anything.

## Open Questions

*   **How much of a real server stays "not clear", and how many servers get a stop?** Nobody has counted it. The sorter runs first on the servers of the range and on one real server, and only counts leave that server. The owner decides again when one of these is true:
    *   Fewer than 9 of 10 changed lines in known settings files go through.
    *   A main service does not start with what is left.
    *   A server needs more than 5 lines of `secret_at` or `not_secret` before no secret stops it. WordPress and Laravel as they are downloaded must need none.
    *   A program does not answer, although the rules name the kinds of files that it needs.

These limits are choices. No other question is open.

## Critical User Journeys (CUJs)

### CUJ C1: Make a copy

*   **Given**: The copy part is installed on the server `web1`, and a copy machine is set up.
*   **When**: An approver signs a first look with empty rules. The operator reads its numbers and writes the rules. An approver signs a second look, which shows what these rules let out. The operator runs `seawall copy plan web1`. For a database, a person with root on the server runs the printed command. An approver reads the card and runs `seawall copy approve`.
*   **Then**: The copy machine tests an empty machine on the wire, takes the sorted data and builds the copy. `seawall copy show` lists what was replaced, by file and key and without values, and what is missing.

### CUJ C2: Try a fix

*   **Given**: A copy of `web1` and a plan for a fix of `web1`.
*   **When**: The operator runs `seawall copy try <copy> <plan>`.
*   **Then**: The fix runs on a fresh layer of the copy, with its health checks, a restart and its undo. The card of the real fix shows the result, marked "(not signed)". The approver still decides.

### CUJ C3: A stop because of a secret

*   **Given**: A password on `web1` is an ordinary word that also stands in normal text.
*   **When**: A copy is made.
*   **Then**: The search comes before the sending, so nothing is sent. The tool gets one sentence that names no cause. Root on `web1` runs `sudo seawall-copy-source why`, changes the password or gives the operator a line for the rules, and releases the server. New rules need a new signature.

### CUJ C4: Take a plan back

*   **Given**: A signed copy plan that is no longer wanted, or a copy machine that nobody trusts any more.
*   **When**: `seawall copy cancel` runs.
*   **Then**: The server refuses the plan from then on, and a reading that runs stops before the next file. The call does not go through the copy machine. For a plan of a backup, `copyd` on the copy machine refuses it instead.

### CUJ C5: A copy from a backup

*   **Given**: A backup tool that writes a tar stream, and an owner who wants no new part on the server.
*   **When**: On the copy machine, the operator pipes the stream into `seawall copy take <copy>`.
*   **Then**: The sorter on the copy machine sorts the stream, and the copy is built as in CUJ C1. The backup password never reaches Seawall.

## Technical Plan (Architecture)

### Decisions

| Topic | Decision | Source |
| --- | --- | --- |
| Copies | Copies of real servers are allowed, in the closed form of this design | Owner, 2026-12-26 |
| Reader | A service that can read nearly every file and change none is allowed on a server, off by default | Owner, 2026-12-26 |
| Data | Rows, homes, mail and uploads stay on the server, except a single table or folder that a person names | Owner, 2026-12-26 |
| Trials | A fix can be tried on a copy without an approver's signature, with a key that works only in this copy | Owner, 2026-12-26 |
| Copies for one signature | One, or up to 7 within 7 days when the person chooses it | Owner, 2026-12-26 |
| No hardware virtualization | Allowed, with a warning | Owner, 2026-12-26 |
| Life | 24 hours, at most 7 days | Owner, 2026-12-26 |
| Files with a private key | Stay on the server as a whole, as a named exception to the rule of equal output | Owner, 2026-12-28 |
| Container images | A public registry is asked only for images that the signed rules name | Owner, 2026-12-28 |
| Start image | An official cloud image of the release that is older than the server, pinned by its checksum. A newer one only when no older one exists. No system built from the archive | Trial build |

### The way of a copy

```text
 REAL SERVER                               COPY MACHINE
 +---------------------------------+       +--------------------------------------------+
 | file reader   (reads any file,  |       | copy-pull   has the SSH key for servers    |
 |   |            no network)      |  SSH  |   |                                        |
 |   v                             |------>|   v                                        |
 | sorter        (no right,        | sorted| copyd       has the disk keys, no network  |
 |   ^            no network)      |  data |   |                                        |
 |   |                             |  only |   v                                        |
 | database file (table structure, |       | copy-vm@    the copy, empty network        |
 |                made by a person)|       |   || cable                                 |
 +---------------------------------+       | copy-net@   the wire, empty network        |
                                           |                                            |
   package archives ---------------------->| copy-fetch  internet, no key, no copy      |
   (public packages only)                  +--------------------------------------------+
```

After the signature, the copy machine starts an empty virtual machine and tests that nothing gets out of it. Only then does it take the sorted data, the list of packages first, straight into this machine. Then it gets the public packages. The machine installs them, puts the data over them and restarts, and Seawall checks the copy.

### Who can do what

| Who | Can | Cannot |
| --- | --- | --- |
| Operator, also an agent with this role | Run a look that an approver signed. Write rules, make a plan, start a signed copy, list and show copies, try a fix, delete a copy, which takes back the uses that are left | Sign for a look or a copy |
| Approver | Sign or decline a look or a copy, and take a plan back | Let out a file with a private key or a list of password hashes in a form that Seawall knows or, alone, a folder below `/home` |
| Root on the server | Install and remove the part, list the keys that sign, export a database structure or a table, read the cause of a stop and release the server, show one home folder to the reader | |
| Root on the copy machine | Read the cause of a stop of a backup, and release its target | |

### What is copied

**The rule: nothing leaves the server unless a line of the rules or a built-in class lets it.**

| Class | What leaves the server | What the copy gets |
| --- | --- | --- |
| A. Packages: all files that a package installed | Name, version and install date. For each file one word: "same", "changed" or "judged" | The package from a signed public archive. A package that is in none is a gap |
| B. Known settings that are not "same": nginx, Apache, SSH, PostgreSQL, MariaDB, Postfix, PHP, systemd, cron, sudo, firewall, network, sysctl | The text, with secrets and personal data replaced | The text |
| C. Secret stores: `/etc/shadow`, `/etc/gshadow` and their backups, private keys, keytabs, token files | Kind, place, owner and mode, never the content | New ones, made in the copy |
| D. Own programs, such as `/srv/app` | Only folders that the rules name, and in them only the kinds in "Files of own programs" | The files |
| E. Data: rows, `/home`, uploads, mail, logs, backups, caches | How many, of which type. A person can name one table or one folder that leaves | Made-up data of the same shape |
| F. Everything else | Folder, ending and number | Nothing. The gap is listed |

*   **No checksum of a file leaves the server**, because a checksum of a file with a short password lets somebody test guesses. "Same" means "as its package installed it", and not "public". A file with a place for a secret is always "judged". That is decided from the path and the rules alone: every file below `/etc` but a few known ones without such a place, and elsewhere a file whose kind or name is on a list of settings. A settings file outside `/etc` with another name, such as `users.txt`, is not recognized, so its word can change with a password in it. "Changed" also covers a file for which the package recorded nothing, such as a link. Seawall compares the MD5 that `dpkg` recorded, because `dpkg` records no other checksum. The crate `md-5` computes it.
*   **Public is only what the copy machine finds in a signed list** of Debian, of Ubuntu or of an archive that the rules name. The content of a "same" file comes from there and never from the server.
*   **A look gives names only for files that otherwise leave.** For all others it gives the folder, the ending from a closed list and the number, and never a size. For files that stay because they hold a private key or a list of password hashes, it gives only the folder and the number too. It does not say whether the server stops a copy.
*   **Links leave as links.** The reader never opens a link and never walks through one, except from `/bin`, `/sbin`, `/lib`, `/lib32`, `/lib64` and `/libx32` to the folders below `/usr`. The target is judged as a path of its own. The build makes a link only when its target exists in the copy, or when it points to `/dev/null`, which switches a unit off. Every other link is a gap on the list.
*   **Never copied:** `/proc`, `/sys`, `/dev`, `/run`, `/tmp`, swap, core dumps, the state of Seawall and its approvers file. The copy gets a fresh install of the same helper with new keys.

**The order of the answers.** Several rows of the table can fit one path. The first of these that fits counts:

1.  A place that is never copied, and a socket, a pipe or a device: F.
2.  A secret store, by its place or by the name of the file: C. A file of a package that only its name makes a secret store, and that lies in no named folder, is A and "judged".
3.  A raw database folder: E. It is known by its place, or by a file `PG_VERSION`, `ibdata1` or `aria_log_control` in it. No rule opens it.
4.  A file that the rules name: B when its place or its kind is one of settings, else D.
5.  A folder of a known framework for uploads, caches, sessions or logs, or a `.git` folder, inside a named folder: E, whatever `also` says. Only the part of the path below the named folder counts.
6.  A known place of settings: B. A file of a package there is A when it is "same" and has no place for a secret.
7.  A folder that the rules name: D for program code, settings and the kinds of `also`, E for data and texts, F for every other kind.
8.  A file of an installed package: A.
9.  A place for data, such as `/home`, `/var/log` or a volume: E.
10. Everything else: F.

After that, the content of a file can only take it away. A file with a private key in a known form is C. The key can be in text form anywhere in the file, or the file can be a key or a key store in binary form. A file with a line of a name, a colon and a password hash in a known form is C too, because it is a copy of `/etc/shadow` or a password file of a web server under another name. A hash at another place of a line does not count here: the search in "Finding and replacing" deals with it. A compiled program that the rules do not name, or a file over 32 MiB, is F. A second name (hard link) of a file in a secret store or a database has the class of the first. A second name of a file in a home counts by its own place, because package managers such as pnpm link program files from a cache in a home.

**A link does not open a place.** When a link moves a secret store, a database, a home or a place that is never copied, its target keeps the class of the place. This also holds for a link inside such a place, for a link whose name says that the file is a secret, and when a folder on the way to the target is a link. A home moves only with `/home` itself or with a link directly below it. People also link from their home to a program or to `/`, and such a link does not close the program. A link in a home whose name says that it is a secret, such as `.ssh` or `.pgpass`, does close its target, because the keys can lie there. So a user of the server can keep a program folder, or with a link to `/` everything, out of the copy. Nothing more leaves through such a link.

**A bind mount is a limit.** It gives a folder a second name, and the library that reads a folder does not see that. So a rule can open a home, a secret store or a database under its second name, without a change by root. The check of the content still counts there. The reader of a live server closes this, and it is not built yet.

**No report confirms a guess.** Seawall reports a rule whose place is missing or stays. It never reports that the key of a rule is missing from its file, because the word in the rule can be a guess at a secret there.

**The families of systems.** The lists of the installed packages, the form of an archive and the form of its key stand behind one interface, by family. The family of Debian and Ubuntu is built. The Red Hat family is refused.

**Host names, domains and the server's own addresses stay real**, and so do port numbers and the names of other servers. So the settings work without a change, and a reader of the copy learns whose server it is. A domain can also be the name of a person. The card says so. The signed list `own` names the operator's public addresses. Every other public address can point to a person and is replaced: one network by one stand-in network of the same size from `198.18.0.0/15` or `2001:db8::/32`, and an address inside it by a random place there. Private ranges and ranges larger than a /16 stay. When the block is full, no copy is made (`address_block_full`), and the operator puts networks that are no secret into `own`. One IPv6 network of size /32 fills the whole block, so a server that names the large networks of a provider needs this.

**Account names** stay when a list inside Seawall or a `keep_name` of the rules holds them. Every other account becomes `user-1`, `user-2` and so on.

### Two sources: the live server or a backup

| | From the live server | From a backup |
| --- | --- | --- |
| Rights on the server | One new part that can read nearly every file | None |
| Load on the server | Some, limited | None |
| How new | Now | The time of the backup |
| Where real data is sorted | On the server | On the copy machine, in memory and one encrypted working file |
| Who checks the signed plan | The server | The copy machine |
| Special file rights | Read | Borg does not export ACLs and extended attributes |
| What it says about the backup | Nothing | Its files can be read and a server can start from them. It does not show that the database can be restored |

The live way comes first, then the backup way. The backup way takes a tar stream from the operator's own tool:

```sh
restic -r <repository> dump latest / | seawall copy take <copy>
borg export-tar <repository>::<archive> - | seawall copy take <copy>
```

The command runs on the copy machine, so the stream passes through no other machine of Seawall. It goes directly to the same sorter, a service without a network. The sorter needs to know all secrets before it writes the first text. So it keeps settings and programs in one working file, encrypted with a key in memory, until the copy is built. It drops rows, homes, keys and uploads as they pass and only counts them. A server with a database needs a dump in text form in the backup, because a raw database folder is not opened. A stream whose public host key is not the one of the plan is refused. This finds mistakes and is no proof.

The rule of equal output holds here too, and `copyd` keeps it. It takes at most 3 streams for each copy and 20 for a look. After a stop, it takes no stream of this server for any plan until root on the copy machine has run `why` and `release`. The lock and the counts are on disk and stay over a restart.

### The parts on the server

| Part | Account | Right | Input |
| --- | --- | --- | --- |
| Way in, `copy.sock` in `/run/seawall-target` | `seawall-copy`, a login account with a forced command | None | The signed plan and the rules |
| Sorter, `seawall-copy-sort@` | `seawall-copy-sort` | None, and no network | What the reader gives |
| File reader for copies, `seawall-copy-read@` | `seawall-copy-read` | `CAP_DAC_READ_SEARCH` | The signed plan, the rules, then one path at a time |

As in the check service, the part that can read understands nothing, and the part that understands has no right.

*   **The reader checks the signature, not the sorter.** It checks the plan, its end time and the checksum of the rules before it reads a file. Before each file, it looks again at the end time, the used nonces and the approvers file.
*   It opens only paths that a class or the rules allow. For `/etc/shadow`, it gives the kinds of passwords and never a hash. It looks for a private key anywhere in a file and then gives only the answer "private key".
*   Its unit puts an empty folder in the place of `/home` (`TemporaryFileSystem=/home:ro`) and hides the `.ssh` folder of root, the database folders, the other hash files, the state of Seawall and the SSH host keys under their usual names. To copy a program from a home folder, root adds a drop-in with `BindReadOnlyPaths=` for this one folder. This does not work below a path of `InaccessiblePaths=`, so `/home` is not on that list. The signed rules alone cannot open `/home`. A backup has no such way: the sorter drops every home folder there, also one that the rules name.
*   It can write only its own small state folder, with the count of readings and the lock.
*   The server cannot know whether a transfer really broke, so each copy has at most 3 readings.
*   The other lines of the units are those of `helper/seawall-files@.service`, with the self-check `sandbox_missing`.

Reader and sorter are a second program, `seawall-copy-source`, and not modes of the helper. So a server without this part carries no code that can read everything out, and the helper keeps its few dependencies. The program is a static Rust binary without `unsafe`, built, compared and reviewed like the helper. The part is off by default, and `helper/install.md` gives its install steps by hand. A removal keeps the used nonces until the last end time, or says how long to wait, so that no old plan works again after a new install.

#### The database file

**Seawall gets no account in a database.** A person who administers the database runs a command that `seawall copy plan` prints:

```sh
sudo -v
sudo -u postgres pg_dump --schema-only --no-comments --no-subscriptions shop \
  | sudo seawall-copy-source put structure shop
sudo -u postgres pg_dumpall --roles-only --no-role-passwords \
  | sudo seawall-copy-source put roles
sudo mariadb-dump --no-data --routines --events --single-transaction shop \
  | sudo seawall-copy-source put structure shop
```

*   **`put` takes a structure and refuses rows.** It also refuses a text without the closing line of the dump program, because a pipe does not report that the first program broke off. A table with real rows that the rules name comes with `put table`.
*   Only root and the reader can read the file. `seawall-copy-source remove inputs` deletes it.
*   Comments are dropped. The comments that MariaDB executes (`/*! ... */` and `/*M! ... */`) are read as statements, because a dump holds triggers and views in them. "What the tool claims" says how the rest is judged. Passwords in the options of foreign servers and in events are places for secrets.
*   The card shows the age of the structure and warns after 7 days.
*   For MariaDB, the rights of the database accounts are not copied. Each account that a setting names gets all rights on its database in the copy, and the list says so.

#### The signed plan

The approver signs a block with the namespace `seawall-copy`. So a copy signature is never valid for a fix, and a fix signature never for a copy.

```text
seawall-copy 1
target web1
host-key SHA256:...
copy c-41d0
source live
rules <SHA-256 of the rules for web1>
taker SHA256:<key of the copy machine>
max-bytes 2000000000
lifetime 86400
times 1
not-after 2026-12-29T12:00:00Z
nonce ...
```

`crates/protocol/src/copy_block.rs` holds the block and its check. The framing, the target name, the fingerprints, the time and the nonce have the forms of the plan block of a fix ([check_library.md](check_library.md), "Approver-signed plans"). The other fields have these forms:

*   `copy`: `c-` and 4 to 32 lower-case hexadecimal digits.
*   `source`: `live`, `backup` or `look`.
*   `rules`: 64 lower-case hexadecimal digits.
*   `max-bytes`, `lifetime` and `times`: a decimal with no sign and no leading zero. `max-bytes` is at least 1. `lifetime` is at least 1, also for a look, where nothing uses it.

| Limit | Value |
| --- | --- |
| Life of a copy | 24 hours by default, at most 7 days |
| Copies for one signature (`times`) | 1 by default, at most 7. A look has `times 0` |
| Readings of the server | 3 for each copy, at most 21 for one signature |
| Looks for one signature | 20 |
| `not-after` | At most 7 days and 5 minutes ahead, as for a fix |
| Streams of a backup | 3 for each copy, 20 for a look |

The check makes these comparisons in this order, and the first one that fails gives the reason of the refusal:

| Reason | When |
| --- | --- |
| `plan_malformed` | The bytes are not a block of this form, or `lifetime` or `times` is outside its limit. `times` is 0 for a look and only there |
| `plan_mismatch` | `source` is not the run that is asked for. So a plan for a look gives no copy, and a plan for a backup opens nothing on the server |
| `host_key_mismatch` | `host-key` is none of the server's host keys, or for a backup none of those in the stream |
| `taker_mismatch` | `taker` is not the enrolled key of the copy machine |
| `rules_mismatch` | `rules` is not the checksum of the rules of this run |
| `key_unknown` | The key of the signature is not in the approvers file |
| `signature_invalid` | The signature is not valid for these bytes in the namespace `seawall-copy` |
| `plan_expired` | The clock is past `not-after`, or `not-after` is too far ahead |

The check does not compare `target` and `copy`. `host-key` binds the server. The caller takes both names from the signed block, or compares them with its request itself. The caller also keeps the used nonces and the counts of readings, looks, streams and bytes.

The server and `copyd` both refuse a block over a limit. The server and `copy-pull` both count the bytes, and each ends a copy above `max-bytes`. The server compares `taker` with the key that root enrolled there. A look needs a signed plan too, bound to its rules like every other plan. New rules need a new signature, and a server with other rules refuses with `rules_mismatch`.

**Taking a plan back.** `seawall copy cancel` uses up the nonce on the server. A decline does the same, and so does the deletion of a copy by command when uses are left. The end of a copy by its time does not, so the other copies of this signature stay possible. The account `seawall-copy` takes a second key for this one word, which only the executor of the tool holds. When root removes a key from the approvers file of the server, all plans of this key end there.

**For a backup, `copyd` checks the plan, so the cancel goes to `copyd`.** It keeps the used nonces on the disk of the copy machine until the end time of the plan, also over a restart and after the copy is deleted. It reads the approvers file of the copy machine, and a key that root removes there ends its plans. A copy machine that was taken over can ignore all of this.

#### The card

The command builds the card and the signed checksum from the same text of the rules. The card starts with the number of copies and readings. Then it names, never shortened, each line of the rules that lets something out or trusts something: a kept value (`keep`), a value that is no secret (`not_secret`, with the value), a kept name (`keep_name`), a folder, a kind of file in a folder, a single file, a table with real rows, a home folder, an `own` address, a place for a secret (`secret_at`), an archive with its key, an image that a registry is asked for (`image`), a `pair` and a script with its checksum. Each kind of rule in the code must give its line, or the program does not build. **A rule that the card cannot show makes the approval fail.**

The card also says what stays, how many files in which folder stay because they hold a private key or a list of password hashes, what is replaced, what is not clear, what can go wrong, what stays real, the load on the server, the copy machine with its key, and when the copy is deleted. Numbers come from the last look with the same rules and are marked "(not signed)".

#### The record

The gateway stays the only writer. The new lines come with the next free version of the record.

| Line | Holds |
| --- | --- |
| `approval` with `copy_approve`, `copy_look` or `copy_cancel` | Copy id, checksum of the rules, taker, end time, key |
| `copy`, state `started`, before the server is asked. Without this line, no copy starts | The same ids |
| `copy`, state `ready`, `failed` or `unknown` | Numbers for each class, bytes, the result of the wire test, checksums of the lists |
| `copy_trial` | Checksum of the recipe, the result, checksum of the result file |
| `copy`, state `deleted` or `not_deleted` | Reason, what was checked, the name of the disk key |

No line holds a path, a name or a value. The lists of file and folder names are files in the content store of the gateway. **They stay with the record after the copy is deleted**, because they show what left the server. For a stop because of a secret, the reason is always `ask_root_on_server`. What the copy machine says is marked "reported by the copy machine" and is not signed.

#### Load on the server

| Limit | Value |
| --- | --- |
| Processor | 25% of one processor, at the lowest priority |
| Memory | 512 MB, without swap |
| Reading and sending | 20 MB a second |
| Time | 4 hours |
| A busy server | The run waits while `/proc/pressure` says that work was stalled for more than 10% of the last minute. Without these files, only the other limits hold, and the list says so |

These values are choices that nobody has measured. A file that changes while it is read is read again, up to three times. After that it stays behind, or gives a stop when it has a place for a secret. The copy is not a photo of one moment, and the list says how long the reading took.

### The rule of equal output

**Take any secret on the server and change its value to any other. Nothing that leaves is allowed to change, except random stand-ins.** There are three exceptions: the stop, the form of a token that was found by its form in program code, and a file that holds a private key or a list of password hashes, which stays behind as a whole. "What leaves" means everything: content, lists, words such as "same", sizes, counts, reasons, the numbers of a look, the record and the card.

*   **Stand-ins** are random, have the form of the place and never of the value, and stand only at places for secrets. A token that was found by its form in program code is different: there the form makes the place, and the stand-in has the length of this form.
*   **Two places get the same stand-in because of what they are for**, never because their values are equal. Settings with the same host, port and database account are joined. For other secrets, the rules name the `pair`.
*   **Files stay behind by their kind**, never because a secret was found in one. The one exception is a file that holds a private key: it stays behind as a whole. The card gives the number of these files and their folder, and the list of the finished copy names each one with the words "private key". So the copy machine learns only that the file holds a key. A file that holds a list of password hashes stays behind in the same way, with the words "a list of password hashes". A program that needs this file can fail to start in the copy until a person deals with it.
*   **The only size** is that of everything that leaves, rounded, without files that have a place for a secret. Counts are numbers of places. Lists are in the order of the paths.

**The stop.** Before anything is sent, the sorter searches all of it for each secret. When a secret still stands somewhere, it cannot be kept apart from normal text, and nothing is sent. Only a file with a place for a secret can stop a run later, when it changes during the sending, as "Finding and replacing" says. Every stop because of a secret gives the same sentence and names no cause: "A secret on web1 is easy to guess, stands in an unexpected place, or stands in a file that keeps changing. Root on web1 can see it with `sudo seawall-copy-source why`." For a backup, the sentence names the copy machine.

**Each stop locks the server until root releases it.** The reader writes the lock before the answer goes out. The lock names the file with its owner, the line and the key, and never the value. A sorter that ends by itself without a result sets the lock too. A connection that is closed from outside sets none, unless a secret was found before the break. Root reads the place with `why` and changes the password, or gives the operator a line for the rules: `secret_at` for a place, or `not_secret` for a value that is no secret. `release` ends the lock.

**What still can be learned.** A value in program code that was replaced because of its form is known to have this form. A file that stays behind with the words "private key" is known to hold one. A stop says once that some secret of this server is weak or stands at an unexpected place. A stop during the sending can also show which file changed. Somebody who can write into a folder that leaves, and also sees the results, can narrow a list of values to one part, until the first stop locks the server. One signature allows at most 21 readings.

The range case `copy-guess` makes each copy twice, with two values of one secret, and compares all that leaves. In a case with a stop, the second value stops for another reason, and both answers must be equal.

| Case | The secret | What must hold |
| --- | --- | --- |
| 1 | An ordinary word, such as an account name | A stop. No path or name is replaced |
| 2 | Short, and also in public files | The same sentence as in case 1, and no list of files |
| 3 | A database password beside other values for the same account | One stand-in for all lines of the account |
| 4 | Digits only | The normal stand-in, because the key decides |
| 5 | Still the default of its public package | "Judged" and a stand-in, as for each other value |
| 6 | In the settings of an in-house package | Only one word for each file leaves |
| 7 | The example key of the public code of a program | A stop, or for a listed sample text a stand-in at the known place |
| 8 | Also in a file of a program folder | A stop with the lock. A look does not tell it |
| 9 | Empty | In a setting, a stand-in. For a login account, a stop |
| 10 | Also in a compiled program, a package name or a table name | A stop. No single file is held back |
| 11 | With special characters, a space or a line break | The same output as for a simple password |
| 12 | In a backup | The copy machine keeps the lock over all later streams |
| 13 | In a file that keeps changing, or in a file name | A stop for the file. A look treats names by the kind of file |

### Finding and replacing

The sorter reads everything that can leave three times. The first pass collects the values at places for secrets. The second makes the text and searches it, always to its end, and sends nothing. The third makes the same text again and sends it. A file that changed in between stays behind, or gives a stop when it has a place for a secret.

**A stop in the third pass comes after a part was sent.** The second pass searched the part that was sent. This part does not count, and the copy machine throws it away. The one sentence names no cause here either, but the place where the data ends can show the copy machine which file changed.

**Places for secrets** are found in five ways:

*   **A file** that is secret by its job, such as a keytab, `.pgpass` or `.my.cnf`.
*   **A known key** of a format, such as `requirepass` or the password part of a database address.
*   **The name of a key**, such as `password`, `token` or `salt`, as a whole word from a fixed list. In program code, it counts only in files whose name says settings, such as `config.php`.
*   **A line `secret_at`** of the rules.
*   **A form in program code:** tokens with a known start, JSON web tokens, password hashes, and long text of high variety under a key that sounds like a secret.

**In other program code, a name alone makes no place.** WordPress has 426 places in its code under names such as `password` or `auth`, with values such as `basic` or nothing. These values leave as they are, the card counts them, and `seawall copy show` lists file and key.

**No character of a secret changes how a file is read.** The parser finds the place by its key, takes the widest piece that can belong to the value, and writes the whole piece new, with letters and digits only. In an `.env` file, the piece is the rest of the line with its continuation. In YAML, it is the value with its indented block. A web address with a login counts as a secret as a whole. A line with a place that cannot be read gets the marker as a whole.

**The answers for a value** in a settings file, in this order. In program code, only answers 2 and 3 count, at the places above.

1.  A known key with a closed list of words: the value stays.
2.  A place for a secret: a stand-in, whatever the value looks like. When only the name of an unknown key says "secret", the marker.
3.  A personal detail with a certain form, such as an e-mail address, a phone number, or a bank account or card number with a correct check digit: replaced. In program code, a card number only under a known key.
4.  Clear under a known key, such as a number, a path or an account name where the key expects it: the value stays.
5.  Everything else, and each value under an unknown key: **it does not leave**. The copy gets the marker, and the list names file and key. When a service cannot start with the marker, the file of the public package takes its place.

| Example | Answer |
| --- | --- |
| `password = 48213377` in a known format | 2: stand-in |
| `AUTH=on` in an `.env` file | 2, unknown key: marker, no stop |
| `REDIS_PASSWORD=null` in an `.env` file | 2: stand-in, no stop |
| `'auth' => 'basic'` in ordinary program code | No place: stays, and is counted |
| `customer_no = 20817` under an unknown key | 5: marker |
| `listen 8080` in nginx | 4: stays |
| `db_user = shop`, when the password is also `shop` | 4: stays. Then the search finds it: stop |

Comments are dropped. The operator can add a value that is not clear to the rules (`keep`), and the search still runs over it.

**Values that are not searched elsewhere** are words such as `null`, `yes` or `0`, a closed list of well-known sample texts such as `changeme`, and a value with a signed `not_secret`. A real password that is such a sample text stays readable where it stands a second time, and the card says so. A line `not_secret` names the file, the value and, where the text has one, the key. When the key stands twice in the file, or a value without a key does, the line is refused. A place of a `pair` cannot also stand in `keep` or `not_secret`. Any other value at this place later is a stop.

#### Files of own programs

| Kind | What happens |
| --- | --- |
| Program code and templates, from a closed list of endings | Leaves after the search. Places for secrets, e-mail addresses, phone and bank account numbers are replaced. Other text is not judged |
| Known settings, such as `.env`, `.ini`, `.toml` and `.yaml` | Judged line by line, with the names of the usual frameworks as known keys |
| Compiled programs and libraries | Stay, unless the rules name the single file |
| Data and texts, such as `.csv`, `.sql`, `.json`, `.log`, pictures and archives | Stay, unless the rules name the file or the kind in one folder (`also`) |
| Everything else | Stays |

A text file that leaves by `also` or by its name is treated like program code. When its name says settings or logins, such as `auth.json`, it is judged like a settings file. Folders for uploads, caches and sessions of the known frameworks stay class E. An ending does not show that a file is harmless: a `.php` file can hold a list of customers. Names of people in free text cannot be found reliably. This is why rows, homes, mail, uploads and logs stay behind.

#### Stand-ins

| Real | Stand-in | Limit |
| --- | --- | --- |
| Password | Random, 20 characters. Joined by account or `pair` | Fits only between services in the copy |
| Token, API key | Random, with the length of its known key or rule, or of the form by which it was found in program code. Else 32 characters | Without `pair`, two places with one token do not fit |
| Private key with a certificate | A new key, and a certificate with the same names and time left, from an authority that exists only in this copy or group | A program that pins the old certificate fails |
| SSH host keys | New keys of the same types | |
| Keys of people for the login | None, or new public keys without a private half | Nobody can log in with them |
| Password of a login account | The same kind and method, with a random password | The age of the password is lost |
| Login name of a person | `user-1`, in all known settings. The full name and the phone number are empty | A name in program code is not found |
| E-mail address | `person-1@mail-1.example` | Joined only inside the settings of mail |
| License key, cloud identity | A random value | The list names the service that does not start |

The sorter forgets the stand-ins after the run.

#### Four looks at the result

1.  **At the exit.** The sorter searches for each secret as it is, with URL and JSON escapes, in hex and in Base64.
2.  **In the copy.** Before anyone uses the copy, a second scanner with other rules looks for forms of secrets. It leaves out files that are byte for byte those of the signed package, and exactly the exceptions that a person signed. For a place with a stand-in or a new key, the build gives it the stand-in or the public half of the key. Both are made up, so this list holds no real value. The scanner leaves out a hit there only when exactly this value stands at the place. A real token at such a place is a hit. The scanner judges a file that a package or the first start made in the copy less strictly. Such a file gives a hit only when the found text also stands in something that came from the server. A hit is `leftover_found`, and **the copy is deleted**.
3.  **In the range.** A test looks for planted secrets in the raw disk, the record, the journal, the memory folders and the content store. gitleaks looks at the same copy as an outside judge.
4.  **By the person.** `seawall copy show` lists what was replaced, without values.

No look finds a secret that is split, packed, encrypted or turned into another form, a secret that no list recognized, or a name of a person in program code.

### Made-up data

*   **Rows** are made up from the types and the rules of each table. The number comes from the rules or from a printed command that counts, and is at most 10,000 for a table by default.
*   **A reference table** can leave with its real rows when a person names it and exports it. A mail address, phone number or bank number in it stops the copy. Names of people in it are not found.
*   **Uploads and homes** are filled with small files of the same types, as many as the rules say.
*   **A script of the operator** can make what a program needs, such as an administrator account. It runs only in the copy, and the signed rules hold its checksum. A script with another checksum does not run, and the build ends.
*   **`fill = "by_script"`** lets the script run first, in an empty database. WordPress needs this: with the real structure and no rows, its installer refuses. After the script, Seawall adds the tables that are missing and lists those that differ. Settings that stand in rows, such as the active plugins, are not copied, so the script must set what matters.

### The virtual machine

The copy is always a virtual machine, because a container shares the kernel of the copy machine and cannot show kernel settings, modules, mounts, the firewall and the start. Containers of the server run inside the virtual machine.

**Without `/dev/kvm`, everything works, slower and with one barrier less.** QEMU says that users "must not rely on QEMU to provide guest isolation or any security guarantees" in this mode. The empty network, the plain account and the filters of the unit remain. The operator must write `without_kvm = true`, and the card and `copy show` say "without hardware separation". The limits of `copyd` and of the test programs are four times as long there. The limits of the helper and the delay of the undo stay. When one is too short, the trial says `too slow to tell`.

**The build:**

1.  The copy machine makes an encrypted disk from the start image. A small second disk, read-only, brings the build program for the first start and is taken away before the base is saved.
2.  The content comes in over a serial channel and never lies unencrypted on the copy machine. The channel closes for good after the build.
3.  The build program writes the accounts first, so that files keep their owner numbers. It installs the exact package versions and removes packages that the server does not have.
4.  It puts settings, programs, new keys and made-up data over them, and installs the helper with new keys and the approvers file of this copy.
5.  It changes what the form needs, each on the list of differences: the disk table, the name of the network card, the machine id, no agent of the hoster.
6.  It restarts, and the checks run. The state after good checks is the **base**. Each trial works on a layer over the base and throws the layer away.

### The closed network

QEMU passes the traffic of the one network card over a local socket to the wire (`-netdev stream`). The wire is a Rust program that uses the library `smoltcp` (license 0BSD) for TCP/IP. Seawall creates no bridge, no virtual network card and no firewall rule on the copy machine, so no such rule can be wrong. Three barriers stand against a wrong setting:

1.  The virtual machine has one card, and its cable ends in the wire. No shared folder and no USB join it to the copy machine. The arguments of QEMU come from a closed type in the code.
2.  QEMU runs in an empty network (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`), as a plain account, with its own call filter.
3.  The wire runs in an empty network too.

An empty network does not close socket files, and systemd says that a unit must not rely on `PrivateNetwork=` alone. So every unit of the copy machine gets an empty `/run`, looks at its own network and `/run` at its start, and stops with `sandbox_missing` when it sees more than it needs.

On the wire, a copy reaches the other copies of its group. A name gets the address of a group member or a stand-in address. A stand-in takes mail, counts it and throws it away. Everything else is "refused" at once, and the wire counts each attempt by copy, address and port. The list shows what the server depends on.

**The door.** Door, test gateway and test executor share a small private network with only a loopback (`JoinsNamespaceOf=`), where the door listens with the port numbers of the server. No other local account of the copy machine can use it. The door starts first, and a test gateway that does not reach it ends the trial with `door_not_reached`. Its connections come from the address of the tool, because many servers allow SSH only from there. A copy cannot open a connection to the door. **The door always accepts a connection**, before it tries the copy, so an open port there proves nothing. A trial is `worked` only when the wire's own test of the ports in the copy agrees.

**The test before content goes in:**

1.  The empty machine that becomes the copy tries to reach a list of places by TCP, UDP and ping, with IPv4 and IPv6: the server, each other target, the tool, the copy machine, the local router, DNS servers, public addresses, cloud metadata and neighbors.
2.  The same program must reach a listener that Seawall opens on the wire for this. **A test that cannot fail counts as "not tested"** (`wire_not_tested`) and never as closed.
3.  Seawall reads the facts of the running units from outside: their networks, sockets, `/run` and the arguments of QEMU.
4.  The count of the wire must match the attempts.

**No content goes in before this test passed.** One failure ends the build with `wire_open`. The test runs once, at the build. At each later start, also for a trial, only step 3 runs again, and the network is not tested a second time. When the barrier does not hold, real servers see a few harmless connection attempts of the test.

### The copy machine

| Part | Network | Holds |
| --- | --- | --- |
| `seawall-copyd` | None | The disk keys, states, end times, results |
| `seawall-copy-pull` | SSH to the servers | The SSH key for copies |
| `seawall-copy-fetch` | Internet | Nothing |
| `seawall-copy-vm@N` | Empty | One copy and its key while it runs, `/dev/kvm` |
| `seawall-copy-net@N` | Empty | The traffic of one group |
| `seawall-copy-door@N` | Private, only a loopback | The connections into the copies of one group. `CAP_NET_BIND_SERVICE`, for ports below 1024 |
| Test gateway and test executor, for each N | The same private network | The keys of one trial |

*   There are at most 16 places with a number N. systemd starts the service of a place for a connection to its socket, so `copyd` needs no right to start anything. Each place has an account of its own (`DynamicUser=yes` with `User=svm-%i`). Without `User=`, systemd drops the number, and all places share one account.
*   `copyd` hands over the disk, the cable, the key and the signed end time as open files. When the connection closes, the machine ends.
*   The real gateway reaches `copyd` over SSH with a key of its own and a forced command, also when both are on one machine.
*   A machine of its own is the recommendation. When tool and copies share a machine, a taken-over machine also has what [docs/threat-model.md](../threat-model.md) lists for the tool.

### Packages

*   `copy-fetch` gets exact versions from the dated archives. `snapshot.debian.org` holds "all past and current packages" of Debian. The service of Ubuntu has each date after 1 March 2023 and intends to keep at least 2 years.
*   **A name from the server is looked up locally first**, in the signed lists of the archive. Only names that stand there are asked for, so the name of an in-house package is never sent. The keys of Debian and Ubuntu are part of Seawall, and the key of another archive stands in the signed rules. No key comes from the server.
*   For Ubuntu, the install date of a package chooses the dated list. For a package without a date, Seawall tries the first day of each month backwards, at most 24 lists. A version that is not found is listed, and the copy gets the nearest later one.
*   The packages go onto a shelf on the copy machine and into the copy over the serial channel. The package tool inside the copy checks the signatures of the archive itself. Only the end date of the old lists is not checked.
*   A package without any archive is a gap, and its files can come as an own program.

### Groups

A group in the rules names up to 5 servers that belong together. Each member is a virtual machine of its own on one wire, with its real addresses. Each server needs its own signed plan, and one card shows them all.

*   The same secret gets a different stand-in on each server, because no key for stand-ins is shared. The copy machine joins database passwords by role, host and port, and everything else by a `pair` line. Only stand-ins travel this way. A shared secret without a pair does not fit, and the list names the refused attempt.
*   Each copy has a certificate authority of its own, and all members of a group trust each other's.
*   The members are read one after the other, and the card says how many minutes lie between them.

### Containers on a server

A server that runs its services in Docker gets a copy that does the same. The compose files, settings and environment of the containers go through the sorter. For an image, its name and digest leave. **Seawall asks a public registry only for images that the signed rules name** (`image`), and the card shows each one. Such an image comes to the copy through the shelf. The copy takes an image only when it has the digest that came from the server. A volume is class E, so its content stays and the copy gets made-up data. Every other image is a gap on the list, and nobody is asked for it. Private registries, Podman and Kubernetes are not covered.

### How equal the copy is

After the build, Seawall compares packages, files by their word, the facts of the helper, the results of the checks, services, ports, the kernel, and what the copy tried to reach. Each difference is on a list. Reading a server changes some facts, such as `active_units` and the list of journal files, so the comparison leaves these out by a fixed list. Accounts are compared by number, because names of people are stand-ins in the copy.

Facts, packages, services and ports of the server are read again before a trial and before the approval, with the normal read rights. The files are not compared again, because that needs a new signature. The card gives the time of the file comparison.

Each kind of fix has a list, beside its recipe in `crates/protocol`, of what matters for it. A kind without a list cannot be tried.

| Fix | Must be the same | Never shown by a copy |
| --- | --- | --- |
| Turn off SSH login with a password | OpenSSH version, SSH settings, PAM for SSH, login accounts | Who has a key in the home folder, and who still logs in with a password |
| Restrict a port | Firewall rules, listening ports, versions of `nft` and the kernel | Which partners use the port, the hoster's firewall |
| Lock an account | The account, its groups, cron jobs, processes and files | Whether a person or another machine still uses it |

### Trying a fix

`seawall copy try <copy> <plan>` uses the same programs as a real fix. The copy machine runs a second gateway and executor with their own accounts, scope file, keys and record.

1.  Start a fresh layer over the base, and keep its facts and the checksums of its files. Ask each page and port that the rules name, and keep status, length and checksum of the answers.
2.  Run the check. The copy must have the same finding, or the trial ends with `not tried`. A server can refuse kinds of fixes with its target allow file once that file exists ([check_library.md](check_library.md), "Rules of the helper", rule 7). Then a refused fix is `not tried` too.
3.  Plan the same step with the same words and undo delay. The checksum of a recipe covers the plan id, so the trial computes it again for the id of the real plan and compares that one.
4.  Sign with the key of this copy, apply, run the health checks and confirm. sshd can close a connection right after the SSH fix, so the programs try again.
5.  Ask the pages again, and let the wire test the port of the fix and each port that was open before. For a port rule, it tries an allowed and a forbidden address. Restart the copy and compare again.
6.  Undo the fix, compare every fact and file with step 1, and throw the layer away.

**The key of a copy counts only in that copy.** `copyd` makes it, and only the approvers file inside this copy names it. A copy has another target name and host key than the server, so no signature works in both. The record calls the run a trial and never an approval.

**The trial mode has no defaults.** A gateway without `--executor-socket` takes the path of the normal installation today. So in the trial mode each option must be given, and the start refuses every normal path and group. The test executor refuses a target whose name does not start with `copy-` or whose address is not in its private loopback.

What a trial writes stays in a memory file system that cannot be swapped out. The real gateway gets the result and the facts of the copy, compares them in memory and keeps only the list of what differs, without values. The facts of the server never go to the copy machine.

The card of the real fix shows:

```text
Tried on     Copy c-41d0, made today at 08:10, tried at 08:31
a copy       Reported by the copy machine, not checked by Seawall (not signed)
             worked     the change, the health checks, a restart
             undone     every file and setting was as before
             same       SSH version, all SSH settings, login accounts
             different  Nothing that this fix touches.
                        12 other differences: [v] shows them
             not shown  2 accounts of people have a password. A copy
                        cannot show whether they also have a key.
```

The words are fixed: `worked`, `failed`, `too slow to tell` or `not tried`, with a reason. A trial is "out of date" after 24 hours or after a changed fact that matters. **A failed or missing trial does not block an approval**, and the card shows a failure first. No trial shortens a health check or the undo timer.

### Storage, life and deletion

*   **Encryption.** Each disk, each layer and the working file of a backup has a random key of 256 bits. The disks use LUKS inside the qcow2 format of QEMU, which encrypts the content and not the header of the file.
*   **Keys only in memory.** QEMU gets a key through a pipe, never as an argument or a file. The units use no swap and write no core dumps. **The copy machine must not hibernate**, because that writes its memory to disk. Seawall cannot see from inside a virtual machine that its host sleeps.
*   **The end.** The end time runs in `copyd` and a second time beside QEMU, also when `copyd` hangs. Both use a clock that goes on during sleep. The unit has a last limit of 8 days, 7 for the life and one for the build. A copy that a person wants to keep needs a new signed plan.
*   **The deletion** stops the test programs, the door, the machines and the wire, forgets the keys, removes the files, and then looks for a process, unit, file, door, memory folder or package shelf that is left. After a crash, the next start does the same.
*   When a step fails, the record says `not_deleted`, `seawall status` shows it, and **no new copy starts** on this machine until it is solved.
*   **The deletion does not cover** the lists of names in the record, a snapshot or a backup that includes the memory of the copy machine, the database files that a person put on the server, or content that a person took out by hand.

### Failure cases

| Case | What happens |
| --- | --- |
| The connection to the server breaks | The content is thrown away. Up to 3 tries for each copy, with no lock |
| A value under a secret name is no secret and stops the copy | The operator writes `not_secret`, and an approver signs the new rules |
| The structure of a database is missing | The copy has an empty database, and the list says so |
| The SSH key for copies is stolen | `seawall copy cancel` for each open plan. Then root removes the key |
| A settings or program file also holds a private key or a list of password hashes | It stays as a whole, and the card says so. The program can fail to start in the copy until a person deals with it |
| A package version is nowhere | The nearest later one, on the list. When the fix relies on it, `not tried` |
| A service does not start in the copy | On the list. When the fix touches it, `not tried` |
| The copy machine is full | The build does not start, by an estimate, or fails and is deleted |
| `copyd` cannot reach the gateway | The copy still ends on time. The record gets the line later, with both times |

### The law

This is no legal advice. It says what the design assumes and what a lawyer must confirm for the operator.

*   Replacing names does not make data free. Under the GDPR, it stays personal data while somebody can find the person with further information (Article 4(5), Recital 26). Seawall aims for data that nobody can trace back, because rows, homes, mail and logs stay behind. It cannot promise this.
*   Making the copy is itself a use of personal data and needs a reason. Article 32 asks for tests of the security measures.
*   Article 5 asks to take little and to keep it short, which this design aims for.
*   A firm that does this for a customer needs it in the contract (Article 28).

Questions for the operator's lawyer:

1.  Is the security of the server reason enough, and does the list of processing activities (Article 30) or the privacy notice need a line?
2.  Does a copy from a backup need more than one from the live server?
3.  Does a firm need a new contract clause, and can the copy machine stand at the firm?
4.  Is a risk assessment needed (Article 35), such as with health data?
5.  Is the loss of a copy with a missed personal detail a case to report within 72 hours (Article 33)?
6.  Do names of employees in settings need the works council?
7.  Do the licenses of the software on the server allow a second, short-lived installation?

### Threat model

| If this is compromised | The attacker can | The attacker cannot |
| --- | --- | --- |
| The way in on the server, `seawall-copy` | Pass on or hold back signed plans and the sorted data that goes through it | Read a file without a signed plan |
| The sorter | Read and send what this signed copy is allowed to read, unsorted | Open a file itself. Reach a network other than its one connection |
| The file reader for copies | Read every file on the server, except those that its unit hides. With a flaw before or in the signature check, the attacker needs no signed plan | Change a file outside its own state folder |
| `seawall-copyd` | Read all copies on this machine, and lie about states, trials and deletions | Reach a server. Make a server accept a plan that nobody signed. For a backup, `copyd` itself is the check |
| `seawall-copy-pull`, or the SSH key for copies | Use a plan that a person signed, with all its readings. Lose a copy or send a false one | Get more than the signed plan allows. Change a server |
| `seawall-copy-fetch`, an archive or a registry | Offer false packages and images, and see which public packages, and which images that the signed rules name, are asked for | Pass the check of the package signature or of the image digest in the copy |
| `seawall-copy-vm@N`, a break out of one copy | Read that copy and its key | Reach another place with another account, or a network other than the wire of its group. A flaw in the kernel removes this limit |
| `seawall-copy-net@N`, the wire | Read and change the traffic of one group, and lie about counts and ports | Reach another network |
| `seawall-copy-door@N` | Connect into the copies of one group, and read the traffic of the test gateway to them | Reach another network |
| Test gateway or test executor | Give a false result of a trial | Reach the real executor. Sign for a server |
| The gateway of the tool, with its key to the copy machine | Start, try and delete copies within signed plans. Read results and lists, and show false ones | Sign a copy plan. Change a signed one |
| The executor of the tool, with the key for a cancel | Take copy plans back | Do anything else at the account `seawall-copy` |
| The whole copy machine | Read the copies that run, use the SSH key for copies within signed plans, and lie about the wire, the trials and the deletion. For a backup, read the stream | Change a server, unless the tool runs on the same machine |
| An account that writes into a folder that leaves | Cause a stop each time, so that root must look. When it also sees results, narrow a list of values to one part until the first stop | Learn a value from a copy that was made |

The real servers trust no word of the copy machine. An owner who does not want the reader on a server uses the backup way, and then trusts the copy machine with real data.

### Test range

*   **Servers to copy:** a new role `source` on each of the four releases, with a web server, a database, mail, cron, two personal accounts, an own program and about 200 planted secrets and personal details. A list of the plants is the answer key.
*   **A copy machine:** the units run on the GitHub-hosted runner itself, with Ubuntu 24.04, once with and once without `/dev/kvm`, in a workflow of their own. **Debian 13 and arm64 as copy machines are "not tested"**, because no CI job has them. They need a run by hand before each release.
*   **A witness:** a network on the runner that plays the real server, its database and its mail server, and records all traffic. Each run first checks that the witness does see a packet that is sent on purpose.
*   The short cases run for each pull request, and all cases run daily. The order "wire test before content, key gone before `deleted`" gets a TLA+ model.

## Alternatives Considered

### Copy the whole disk and clean it on the copy machine

*   **Pros**: Exact, with little to build on the server.
*   **Cons**: All secrets and personal data leave the server first.
*   **Decision**: Rejected.

### A snapshot of the disk from the hoster

*   **Pros**: No part on the server and no load.
*   **Cons**: The same as for the whole disk, and it differs for each hoster.
*   **Decision**: Rejected.

### Real rows with replaced names

*   **Pros**: Programs find data as they expect it.
*   **Cons**: Free text, rare values and combinations still point to people. It needs the right to read all rows.
*   **Decision**: Rejected. Rows are made up.

### A container as the copy

*   **Pros**: Fast, and it needs no `/dev/kvm`.
*   **Cons**: It cannot show the kernel, the start, mounts and modules. The shared kernel is the border.
*   **Decision**: Rejected. A wrong `worked` is worse than none.

### An account for Seawall in the database

*   **Pros**: No command by a person, and a structure that is always new.
*   **Cons**: Measured on PostgreSQL 14 and 17 and MariaDB 10.6 and 11.8, each account can change, lock, fill or read something, or the dump program refuses it.
*   **Decision**: Rejected. A person exports the structure.

### One stand-in wherever a value stands, or for equal values

*   **Pros**: Everything that fitted together still fits.
*   **Cons**: An ordinary word as a password becomes readable, and guesses can be tested.
*   **Decision**: Rejected. Places are joined by what they are for.

### Checksums of files that are the same as their package

*   **Pros**: An exact comparison.
*   **Cons**: An in-house package can hold a password, and the server cannot prove that a package is public.
*   **Decision**: Rejected. One word leaves for each file.

### Stand-ins computed from the real value with a key

*   **Pros**: Equal secrets on several servers fit without a `pair`.
*   **Cons**: Whoever has the key can test guesses, and for a group the copy machine has it.
*   **Decision**: Rejected. Stand-ins are random.

### A separate network made with firewall rules

*   **Pros**: Known tools, and no program for the network.
*   **Cons**: One wrong or flushed rule opens it.
*   **Decision**: Rejected for the wire.

### QEMU's own network with `restrict=on`

*   **Pros**: One option of QEMU.
*   **Cons**: QEMU then needs a network of its own. There is no count of attempts and no second copy.
*   **Decision**: Rejected for the wire.

### New names and addresses for all servers

*   **Pros**: A copy does not show whose server it is.
*   **Cons**: Every setting must change, and the copy then tests other settings.
*   **Decision**: Rejected. The card says what stays real.

### The backup tools inside Seawall

*   **Pros**: One command for the operator.
*   **Cons**: Seawall then holds the password to all backups of all time.
*   **Decision**: Rejected. Seawall takes a tar stream.

### One score for how equal the copy is

*   **Pros**: Read at a glance.
*   **Cons**: It hides the one difference that matters.
*   **Decision**: Rejected. The card names what matters for this fix.

### A signed approval for each trial

*   **Pros**: A person decides about each run.
*   **Cons**: The person signs twice for one fix, and learns to sign without reading.
*   **Decision**: Rejected by the owner. The key of a copy signs a trial.

--------------------------------------------------------------------------------

## Non-Functional Requirements

*   **Privacy.** The package archives see the address of the copy machine and the exact versions of the public packages of a whole server, also old ones with known holes. This is more than a normal update tells. A mirror of the operator avoids this for the packages, and the card says which way is used. Names of in-house packages are never sent. For a server with containers, the public registries see the address of the copy machine, and the name and digest of each image that the signed rules name. No registry gets the name of any other image.
*   **The machine.** Linux with systemd, Debian 13 or Ubuntu 24.04, and a processor of the same kind as the server. A Mac or Windows machine can host a Linux virtual machine for it.
    *   Memory: for each copy, the memory of the server or what the rules say, at least 1 GB, plus 2 GB. A copy with less memory than the server is listed as different, and below 1 GB the build refuses. This is tight without `/dev/kvm`: there, the unit of a virtual machine with 2 GB used up to 4.7 GB during the build, with file cache.
    *   Disk: about 3 times what the copied systems use without data. This is an estimate.
*   **Times.** Measured in a trial build with throwaway code, on GitHub-hosted runners with Ubuntu 24.04, on made-up servers with 589 packages (Debian 13) and 738 packages (Ubuntu 24.04):

    | | With `/dev/kvm` | Without it |
    | --- | --- | --- |
    | Build, without downloads | 2 to 5 minutes | 21 to 50 minutes |
    | Trial of a fix | About 1 minute | 5 to 10 minutes |

    The packages of the made-up Ubuntu server took 2 to 3 minutes more to download, and the slowest build took 52 minutes with its downloads. With clearly more packages, a build without `/dev/kvm` can pass 60 minutes.
*   **Licenses.** QEMU is GPL-2.0. Seawall starts the program of the distribution and ships none of it. `smoltcp` is 0BSD, a license that `deny.toml` does not allow yet. Its version is chosen on the day that the wire is added.
*   **Rollback.** The part on a server and the copy machine can be removed at any time. Checks and fixes work without them.
*   **Uninstall.** On a server, the removal takes away the program, the units, the accounts, the key files, the lock and the database files. Used nonces stay until the last end time. On the copy machine, the removal deletes all copies first. The used nonces of backup plans stay there until the last end time, or the removal says how long to wait.

## Assumptions

Nobody has tried these claims. Each names the run that checks it.

*   **A1.** Door, test gateway and test executor join one private network when the door starts first: `copy-try`.
*   **A2.** Numbered places have accounts of their own: `copy-rights`, with two places at the same time.
*   **A3.** systemd passes `noswap` on to a memory file system: `copy-delete`.
*   **A4.** The tar stream of Restic keeps ACLs and extended attributes. This is open, and `copy-backup` finds out.
*   **A5.** The limits of load keep a real server usable: `copy-load`.
*   **A6.** A program can keep the rule of equal output and the rule for reading a value. So far this is reasoning: `copy-guess` and `copy-read`.
*   **A7.** A machine with no `/dev/kvm` at all acts like the measured runners, which have it and used QEMU's translation: a run by hand on such a machine.
*   **A8.** A real or larger server builds like the made-up ones: the count of "Open Questions" and the first copy of a real server.
*   **A9.** The wire holds for IPv6 and ping, which the trial build did not send: `copy-wire-empty`.
*   **A10.** The firewall fix can be tried on a copy, as the SSH fix and the account fix were: `copy-try`.
*   **A11.** Several copies run at once on one wire: `copy-group`.
*   **A12.** The calls stay in the limits of the gateway. In the trial build they went straight to the helper: `copy-try`.
*   **A13.** A new attempt after a closed SSH connection is enough. No measured run needed it: `copy-try`.
*   **A14.** A start image that is newer than the server works without `/dev/kvm`, as it did with it: the job without `/dev/kvm`. The trial build used only images about three weeks newer than the packages.
*   **A15.** The dated archives hold the versions of real servers, and 24 lists are enough for a package without a date: `copy-equal`.
*   **A16.** The dumps of PostgreSQL 15 and 16 are like those of 14 and 17: `copy-works` on all four releases.
*   **A17.** Debian 13 and arm64 work as copy machines: the run by hand before each release.
*   **A18.** A server that runs its services in Docker works as a copy: `copy-containers`.
*   **A19.** One folder below `/home` can be shown to the reader while the rest stays hidden: `copy-rights`.

## Risks and Mitigations

| Risk | Mitigation | What remains |
| --- | --- | --- |
| 1. A secret or a personal detail in a form that nobody thought of is in the copy | Settings values that are not clear stay behind. Closed network, encryption, short life | Settings and named program folders can hold one |
| 2. A flaw in the reader opens nearly every file of the server | The signature check sits in the reader. The part is off by default | Any flaw in the reader. One before or in this check needs no signed plan. The backup way avoids the reader |
| 3. The copy calms people too much, and a fix that worked there fails on the server | The card says each time what was not shown | Data, load and people |
| 4. The first copy of a server needs work, because every changed settings line is judged | Lists of known keys, and the count of "Open Questions" | Not known before real servers were tried |
| 5. Without `/dev/kvm`, the separation is weaker, by the words of QEMU | A setting that the operator must write, and a warning on the card | Not removed |
| 6. A flaw in QEMU or in the kernel opens the closed network | Plain accounts, empty networks, call filters | Not removed |
| 7. A hostile copy machine uses all three readings of each copy | The card says the number | Not removed |
| 8. Names of people in program code, secrets in changed forms and a password in ordinary program code leave readable | Known keys, settings files, forms and `secret_at`. The card counts keys that sound like a secret | The operator must name the real ones |
| 9. A secret at two places is not joined by itself, so a service in the copy refuses | Joined by database account, or by `pair` | The copy does not show that a password in a setting is wrong |
| 10. Some servers get no copy at first, because a password is weak or stands at an unexpected place | `why` names the place to root | Root changes it, or the operator names the place |
| 11. A copy machine that was taken over lies about isolation, trials and deletion | "Reported by the copy machine" in the record and on the card | Not removed |
| 12. A program that was changed together with the list of `dpkg` is not found | None | The copy has the original |
| 13. An account that writes into a folder that leaves blocks all copies of this server | Nothing leaks. `why` names the owner of the file | Root must look each time |
| 14. A person signs `not_secret` for a real secret | The card names file, key and value first | Depends on the approver |
| 15. A copy of a program that keeps its settings in rows is only as good as the script | The list names what was not copied | Depends on the operator |
| 16. A look shows a secret in the name of a file that leaves | Names of all other files are not told | Not removed |

## Additional Resources

*   QEMU: [Security](https://www.qemu.org/docs/master/system/security.html), [Invocation](https://www.qemu.org/docs/master/system/invocation.html), [Disk formats](https://www.qemu.org/docs/master/system/qemu-block-drivers.html), [License](https://www.qemu.org/docs/master/about/license.html)
*   systemd: [systemd.exec](https://man7.org/linux/man-pages/man5/systemd.exec.5.html), [systemd.unit](https://man7.org/linux/man-pages/man5/systemd.unit.5.html), [systemd.resource-control](https://man7.org/linux/man-pages/man5/systemd.resource-control.5.html), and the account of a unit with `DynamicUser=` in [unit.c](https://github.com/systemd/systemd/blob/v257/src/core/unit.c)
*   Linux: [capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html), [pressure files](https://docs.kernel.org/accounting/psi.html), [clocks](https://man7.org/linux/man-pages/man2/clock_gettime.2.html)
*   Package archives: [Debian](https://snapshot.debian.org/), [Ubuntu](https://snapshot.ubuntu.com/), and going back to an older package in [dpkg](https://man7.org/linux/man-pages/man1/dpkg.1.html)
*   Backups: [Restic](https://restic.readthedocs.io/en/stable/050_restore.html), [Borg](https://borgbackup.readthedocs.io/en/stable/usage/tar.html)
*   Databases: [pg_dump](https://www.postgresql.org/docs/current/app-pgdump.html), [roles of PostgreSQL](https://www.postgresql.org/docs/current/predefined-roles.html), [mariadb-dump](https://mariadb.com/docs/server/clients-and-utilities/backup-restore-and-import-clients/mariadb-dump)
*   Network: [smoltcp](https://crates.io/crates/smoltcp), and the reserved address blocks in [RFC 6890](https://www.rfc-editor.org/rfc/rfc6890)
*   Deletion: [NIST SP 800-88 Rev. 2](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf)
*   Law, on a site that is not official: [Article 4](https://gdpr-info.eu/art-4-gdpr/), [Article 5](https://gdpr-info.eu/art-5-gdpr/), [Article 28](https://gdpr-info.eu/art-28-gdpr/), [Article 30](https://gdpr-info.eu/art-30-gdpr/), [Article 32](https://gdpr-info.eu/art-32-gdpr/), [Article 33](https://gdpr-info.eu/art-33-gdpr/), [Article 35](https://gdpr-info.eu/art-35-gdpr/) and [Recital 26](https://gdpr-info.eu/recitals/no-26/) of the GDPR
*   Programs with logins or links beside their code: [Composer](https://getcomposer.org/doc/articles/authentication-for-private-packages.md), [Certbot](https://eff-certbot.readthedocs.io/en/stable/using.html), [systemctl](https://man7.org/linux/man-pages/man1/systemctl.1.html)

## Future Improvements

These are deferred, not dropped:

*   Settings of a program that stand in rows, such as the active plugins of WordPress. Until then, the script sets them.
*   A comparison of WordPress and other public programs with their public release, so that only changed files are judged.
*   Finding programs that were changed together with the list of `dpkg`.
*   The table structure without a person's command. It needs an account in the database.
*   Raw database folders from a backup. Real rows are then on the copy machine for minutes, so a lawyer's answer comes first.
*   Other databases: MySQL 8, Redis, MongoDB and SQLite.
*   Looking into archives such as `.jar` and `.zip`. Until then, a Java program is "not clear".
*   Container images from a private registry.
*   Debian 11, Ubuntu 20.04 and Ubuntu 26.04.
*   Servers that are neither Debian nor Ubuntu.
*   More than 5 copies in a group, and groups over several copy machines.
*   The result of a trial inside the signature of a fix.
*   Copies on the page of `seawall web`.

A rehearsal of package updates is a later use of copies and needs its own design. This one gives it a copy from a backup, a base with layers, restarts with a new kernel, a second package shelf with a later date and the deletion. A rehearsal on made-up rows does not show that a database with real rows survives a new file format.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

Paths are relative to the repository root.

### Target Files to Create/Modify

*   **Rules and sorter:** `crates/copy-rules/` holds the rules, the classes and the lines for the card, which are built, and the formats and the search, which are not built yet. The check for a private key moved there from `crates/model/src/filter.rs`. The other form rules of that file move with the sorter.
*   **Signed plan:** `crates/protocol/src/copy_block.rs` (Create) and `src/sshsig.rs` (Modify). The lists of what matters for a fix stand beside `src/steps.rs` and `src/recipe.rs`.
*   **Server:** `crates/copy-source/` (Create) is the program `seawall-copy-source`. `helper/` gets its units and install steps. `crates/xtask/` builds and compares it. The accounts of the part join `checks-library/accounts.toml` and the lists that no fix touches.
*   **Copy machine:** `crates/copyd/`, `crates/copy-pull/`, `crates/copy-fetch/`, `crates/copy-net/` and `crates/copy-guest/` (Create), with units in `packaging/` and steps in `docs/install.md`. `crates/copy-guest/` holds the programs that run inside a copy: the wire test, the build, made-up rows and the second scanner.
*   **Tool:** `crates/gateway/src/copy_flow.rs` and `copy_compare.rs` (Create), the trial mode in `crates/gateway/` and `crates/executor/` (Modify), and `crates/cli/src/commands/copy.rs` (Create).
*   **Record:** `crates/evidence/src/event.rs`, `scripts/verify_chain.py` and `docs/evidence-schema.md` (Modify).
*   **Tests:** `range/` and `crates/range-test/` (Modify), `specs/Copy.tla` and `.github/workflows/copies.yml` (Create). `scripts/check-integration.sh` and `.github/workflows/integration.yml` are gate files, so each change to them stands alone and needs the owner's acceptance.
*   **Dependencies:** `md-5` 0.11.0 is in `crates/copy-rules/`. `smoltcp` is new, with its license in `deny.toml`. `rcgen` moves from the tests into a product program, for the certificates. `docs/dependencies.md` names each one when a crate uses it.

No person can copy a real server before the second scanner, the cancel, the check and the removal of `seawall-copy-source` work. Until then, only tests make copies, of test servers and with test keys.

### Verification Plan

Each promise has a range case that can fail.

| Case | Passes when |
| --- | --- |
| `copy-secrets` | No plant is in the raw disk, the record, the journal or the content store, and the number of wrong replacements stays below a fixed limit. The second scanner accepts each stand-in, and finds a planted token that is put back at the place of its stand-in |
| `copy-unclear` | Plants in unknown formats and in each kind of data file stay on the server and are listed, and each example of "Finding and replacing" gives its answer. A settings file and a program file that hold a private key stay as a whole, the card gives their number and folder, and no look gives their names |
| `copy-guess` | The thirteen cases of "The rule of equal output" hold, those of a backup with a stream |
| `copy-public` | No content and no checksum of an in-house or changed package leaves as "public" |
| `copy-exceptions` | Each kind of rule, and the number of copies and readings, stands on the card |
| `copy-wire-empty` | An empty machine reaches nothing, and a seeded second card, network or socket file in any unit makes the case fail |
| `copy-wire-hour` | The witness sees nothing while a full copy runs its jobs, sends mail and calls its database for an hour, daily |
| `copy-rights` | Each new service gets exactly the rights of its table, and without a signed plan the reader opens nothing. With the drop-in, it sees one folder below `/home` and no other |
| `copy-equal` | Facts, packages, services and ports of server and copy are equal, except for a fixed list |
| `copy-works` | The own program reads from the database in the copy with the replaced password, with the second scanner on |
| `copy-wordpress` | A server with nginx, PHP, MariaDB and WordPress gives a copy whose front page, login and new post work, with rules and commands only |
| `copy-links` | Enabled sites and units and certificate links work, a masked unit does not start, and a link without a target is listed |
| `copy-read` | Each place in each format gives the same output for a password with special characters as for a simple one |
| `copy-try` | Each of the three fixes works and is undone exactly, and a fix that breaks a service or closes a port on purpose is `failed` |
| `copy-delete` | After a deletion, an end by time, a sleep, a kill of each service and a restart, no process, key, memory folder or readable content is left |
| `copy-cancel` | A plan that was taken back or whose key root removed is refused, and a cancel stops a transfer before the next file. For a backup, `copyd` refuses the plan, also after a restart and after the copy is deleted. After one of several copies ends by its time, the next one can be made |
| `copy-load` | A program on the server that answers requests during a copy stays within a fixed limit of its normal time |
| `copy-group` | Web and database servers work together as copies, with private and with public addresses, and a missing member is refused and listed |
| `copy-containers` | A web program, a database and a proxy in containers start in the copy and answer, no content of a volume leaves the server, and an image that the rules do not name is listed and asked for nowhere |
| `copy-backup` | A stream of Restic and of Borg gives the same copy as the live way, except for a fixed list, and a stop holds until root of the copy machine releases it. A home folder in the stream is dropped, also when the signed rules name it |
