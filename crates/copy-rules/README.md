# crates/copy-rules

This crate decides which files of a server can go into a copy. It reads the rules of one server, `copy.toml`, and a folder with the files of the server. Each path gets one class and the reason. The crate also writes the lines of the card that an approver reads before signing.

It implements "What is copied" and "The card" of [docs/designs/copies.md](../../docs/designs/copies.md), and the part of "Finding and replacing" that checks the rules. The copy of a server is not built yet, and no program uses the rules or the classes. [crates/model](../model/README.md) uses the check for a private key, `forms::has_private_key`.

The crate changes no file, opens no network connection and starts no program.

## Rules

The file holds one `[[server]]` entry. Only `name` is required, so rules with nothing else are valid.

```toml
[[server]]
name = "web1"
folders = ["/srv/app"]
files = ["/opt/tool/run"]
also = [{ folder = "/srv/app/lists", kinds = [".csv"] }]
own = ["192.0.2.0/24"]
keep_name = ["shop"]
keep = [{ file = "/srv/app/app.ini", key = "mode" }]
secret_at = [{ file = "/srv/app/app.ini", key = "pin" }]
not_secret = [{ file = "/srv/app/app.ini", key = "greeting", value = "hello" }]
pair = [[{ file = "/srv/app/app.ini", key = "token" }, { file = "/srv/app/job.ini", key = "token" }]]
archive = [{ url = "https://deb.example.net/shop", suite = "stable", components = ["main"], key = "<fingerprint of 40 or 64 hex digits>" }]
```

| Key | What it says |
| --- | --- |
| `name` | The name of the server in the scope file |
| `folders` | Program code and settings in this folder leave |
| `files` | This one file leaves |
| `also` | Files of this kind leave too, in a folder that `folders` opens |
| `own` | A public address or network of the operator, which stays readable. A network has no host bits and is never `/0` |
| `keep_name` | An account name that stays readable |
| `keep` | A value that nothing can classify, and that stays as it is |
| `secret_at` | A place for a secret |
| `not_secret` | A value that is no secret. `value` is required. `key` is left out only for a text without keys |
| `pair` | Two places with the same secret |
| `archive` | A package archive with the key that signs it |

An unknown key, a second server and a rule that stands twice are errors. So is a place of a `pair` that `keep` or `not_secret` keeps readable. The value of a `not_secret` is never a private key or a password hash in a known form. The text has at most 256 KiB. An error names the line and never quotes the rules.

No rule can open these places:

*   A secret store, such as `/etc/shadow`, `/etc/ssl/private`, a `.ssh` folder, a file `*.key` or a key store `*.keystore`. A password file such as `.htpasswd` or `.htdigest` is one too. A hash file such as `shadow` counts in every folder `etc`, also in `/srv/chroot/etc`.
*   A raw database folder, such as `/var/lib/mysql`.
*   A place that is never copied, such as `/proc`, `/tmp` or the state of Seawall.
*   A folder that holds one of them, such as `/etc` or `/var`.
*   The place to which a link moves one of them. The parse cannot see such a link. So the rules are accepted, the files stay, and a report names the rule.
*   `/home` as a whole. A folder below `/home` also needs root on the server.

## Classes

| Class | What it is |
| --- | --- |
| A | A file of an installed package. It has a word: "same", "changed" or "judged" |
| B | Known settings |
| C | A secret store |
| D | A file of an own program that the rules let out |
| E | Data |
| F | Everything else |

"What is copied" of the design gives the order in which the classes are tried. Three rules hold at every step:

*   A path that no list and no rule names is F.
*   The content of a file only takes away. A file with a private key or a list of password hashes in a [known form](#known-forms) is C, whatever the rules say.
*   Nothing follows a link. A link has the class of its own place, and its target shows only as a class.

The word "judged" means that the file has a place for a secret. The path and the rules decide it before the file is opened, so the word never depends on a secret there.

## Known forms

The crate finds a private key or a password hash only in a form of this table. A secret in another form can leave from a known settings place, such as `/etc/nginx`, or when a signed rule names its file or its folder. So a copy can hold a list of passwords in an unknown form when a signed rule names the folder of the list.

| What | Known by |
| --- | --- |
| A private key in text form, anywhere in a file | The `BEGIN` line of a PEM, OpenSSH or SSH2 key, or the first line of a PuTTY key. `Private-key-format:` of BIND, `AGE-SECRET-KEY-` of `age` and `ed25519v1-secret` of a Tor service |
| An identity of `age` in upper or lower case | `AGE-SECRET-KEY-1`, `AGE-SECRET-KEY-PQ-1`, or `AGE-PLUGIN-` with the name of a plugin and `-1`. At least 20 characters of a key follow |
| A private key behind the name of its option, as in a file of WireGuard | `PrivateKey`, `private-key` or `private_key` in upper or lower case. A `=`, a `:` or a quotation mark follows, and then a key of exactly 43, 64 or 76 base64 characters. A `.netdev` file with such a key stays as a whole |
| A private key in binary form | A whole DER key at the start of the file, or the start of a Java key store or a KeePass database |
| A secret file by its name | The lists in [src/places.rs](src/places.rs), such as `*.key`, `*.private`, `privatekey` and `*-privatekey` |
| A list of password hashes | A line with a name, the first colon of the line and directly after it a hash of the list below. A `!` or a `*` of a locked account can stand before the hash |

These hashes are known:

*   `$<name>$...`, such as `$6$...`, also with a number of rounds in the name, as in `$md5,rounds=904$...`.
*   A scheme in braces, such as `{SSHA512}...`, `{CRAM-MD5}...` or `{x-issha, 1024}...`. One part of the name is `ARGON2`, `ARGON2D`, `ARGON2I`, `ARGON2ID`, `BCRYPT`, `CRYPT`, `ISSHA`, `MD5`, `PBKDF2`, `SCRAM`, `SCRYPT`, `SHA`, `SMD5` or `SSHA`, with or without a number. The parts stand between `-`, `.`, `_`, `@`, commas and spaces, and the name holds only letters, digits and these signs. A name with other parts or other signs counts when another hash of this list follows it, as in `{ldap}{SSHA}...`. At most two names in braces can stand before a hash. A `!` or a `*` can stand before each name and behind it.
*   `pbkdf2:sha...`, `pbkdf2_sha...`, `scrypt:...` and `SCRAM-SHA-...`, each with a `$` in the rest.
*   The name of a scheme of Django before a whole `$<name>$` hash, such as `argon2$argon2id$...`.
*   `*` with 40 hexadecimal digits of MySQL, and `md5` with 32 of PostgreSQL.

These rules hold for each form but the third one, which needs only its start and the `$`:

*   The hash consists of letters, digits and the signs `./$=,+-_`. Behind braces, it has at least 8 of them. Behind `$<name>$`, it has at least 22, or at least 8 with one more `$`.
*   A space, a colon or the end of the line follows the hash.
*   A `"`, a `'` or a `;` can follow it too, when only spaces, `,`, `;`, `]` or `}` stand behind that sign up to the end of the line. So the line `- "anna:$6$..."` of a YAML file counts.
*   Before one of these three signs, `$<name>$` counts only with a name of this list: `1`, `2`, `2a`, `2b`, `2x`, `2y`, `3`, `5`, `6`, `7`, `apr1`, `argon2d`, `argon2i`, `argon2id`, `bcrypt-sha256`, `gy`, `H`, `md5`, `P`, `pbkdf2`, `pbkdf2-sha256`, `pbkdf2-sha512`, `S`, `scrypt`, `sha1` and `y`. A number of rounds can follow the name after a comma. Settings such as `"$scheme:$host$uri$args";` hold three variables in the same form.
*   Another end does not count, because program code holds such texts too. Examples are a comment behind a closing quote, and several users on one line, as in `["anna:$6$...", "bob:$6$..."]`.
*   A name in braces, a name between two `$` and a name of Django have at most 32 signs. Between two `$`, a name holds letters, digits, `-`, `,` and `=`. A name of Django holds letters, digits, `-` and `_`.
*   A `$` that is written twice does not count, as in `anna:$$apr1$$...` of a Docker Compose file.
*   Upper case and lower case count the same.

## Use

```rust
let rules = Rules::parse(&text, Family::Debian)?;
let card = rules.card();
let listing = rules.for_server(&shown_homes)?.read(root)?;
let look = listing.look();
```

*   `shown_homes` holds the folders below `/home` that root on the server has opened. The caller fills it. A rule for any other place below `/home` is refused.
*   `listing.reports()` names each rule whose place is missing, stays, is a link or is of another kind. A file that stays because of a private key or a list of password hashes gets no report. A look does not name it either.
*   No report says that a key of `keep`, `secret_at`, `not_secret` or `pair` is missing from its file. The word in the rule can be a guess at a secret, and such a report confirms a right guess.
*   `look` gives the names of the files that leave through `folders`, `files` and `also`. For every other file it gives the folder, the class, the ending from a closed list and the number. Files below a data place count at its top folder. So a look shows no name of a person below `/home`.
*   An error of `read` can depend on the content of a file, such as a key that stands twice. A program that reads a server treats each error as a stop and does not pass it on.

## Limits

*   The folder must not change during a read. A live server needs a reader of its own, which is not built yet.
*   Class B does not say that a parser for the file exists.
*   A private key in another form is known only by the name of its file. So a renamed `secring.gpg` is not found. A key that is only base64 text is not found under another name either. Examples are `client-key-data` of a kubeconfig file, a `PresharedKey` of WireGuard and a WireGuard key without the name of its option.
*   A password hash at another place of a line is not found. The search inside a file has to replace the hash there, and it is not built yet. Examples are:
    *   A map of users: `anna: $6$...` in YAML, with a space after the colon, or `"anna": "$6$..."` in JSON. Such a line has the form of a setting, such as `password: $6$...`.
    *   A list of users on the line of its key in YAML: `users: "anna:$apr1$..."`.
    *   A user list of PgBouncer (`"anna" "SCRAM-SHA-256$..."`), Caddy (`anna $2y$...`) or HAProxy (`user anna password $6$...`).
    *   A line of a CSV file (`1,anna,$2y$...`) or of LDIF (`userPassword: {SSHA}...`).
*   A hash without a mark is not found. Examples are an old DES hash, a bare MD5, and the lines of a renamed `htdigest` or `smbpasswd` file.
*   A hash in a rare spelling is not found. Examples are `$pbkdf2_sha512$...`, `$sm3$...` or `$sha256$...` before a quote, a tab behind the closing quote, `\$6\$...` in a shell script, and a hash inside a command or a function call.
*   Three variables in a row at the end of a line, such as `key:$host$uri$name`, can look like a hash. The file then stays, and no report says so.
*   In the value of a `not_secret`, a name between two `$` that is not on the list of names counts as a variable when only small letters follow, as in `$scheme$proxy_host$request_uri`. With a digit or a capital letter behind it, as in `$host$uri/v2/index`, the value is refused, also when it is no secret. A placeholder with the name of a scheme, such as `{git_sha}`, is refused too.
*   A second name (hard link) of a file in a home counts by its own place. So a rule for a program folder also lets out a file there that has another name in a home. The crate does not close this, because package managers such as pnpm link program files from a cache in a home.
*   A bind mount gives a folder a second name, and the crate does not see that. So a rule can open a home, a secret store or a database under its second name, without a change by root. The files then have the class of the second name, but the check of the content still counts. The reader of a live server has to close this, and it is not built yet.
*   Another secret inside a program file is not found. When a token in a program file of a package changes, its word goes from "same" to "changed".
*   Outside `/etc`, a settings file of a package is "judged" only when its kind or its name is on a list. `app.conf.default` and every `.json` and `.xml` file are on it. A name such as `users.txt` is not, and its word can go from "same" to "changed" with a password in it.
*   A link directly below `/home` moves the home of a person to its target. A link deeper in a home moves no home, because people also link from there to a program or to `/`.
*   A link in a home closes its target when its name says that it is a secret, such as `.ssh` or `.pgpass`. So a user of the server can keep a program folder out of a copy, or everything with a link to `/`. When a folder or a file of the rules stays for this reason, a report names the rule. When only one file in an opened folder stays, no report says so.
*   A file that a package installed and that is no longer there gets no entry and no word.
*   A raw database folder outside the fixed places is known only by a file `PG_VERSION`, `ibdata1` or `aria_log_control`. A folder of another database, or a single database file that was copied elsewhere, is not recognized.
*   Only Debian and Ubuntu are supported. The Red Hat family is refused.

## Files

*   [src/rules.rs](src/rules.rs): the form of `copy.toml`, its checks and the rules for one server.
*   [src/card.rs](src/card.rs): the line of each rule on the card. A new kind of rule does not build without its line.
*   [src/path.rs](src/path.rs): the form of a path, and the folders that moved below `/usr`.
*   [src/places.rs](src/places.rs): the closed lists of places, names and kinds of files.
*   [src/accounts.rs](src/accounts.rs): the account names that say nothing about a person.
*   [src/forms.rs](src/forms.rs): the forms of a private key and of a password hash.
*   [src/class.rs](src/class.rs): the classes, the words and the reasons.
*   [src/tree.rs](src/tree.rs): the walk through a folder, and the class of each path.
*   [src/look.rs](src/look.rs): what a look shows.
*   [src/system/](src/system/): what differs between the families of systems, with the package lists of `dpkg`.
*   [tests/](tests/): the rules and the card, the classes, the package lists, and the readers on generated input. Each test makes its server in a temporary folder.

## Test

Run the tests of this crate from the repository root:

```sh
cargo test -p copy-rules --locked
```
