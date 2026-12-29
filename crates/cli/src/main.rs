//! `seawall`: the command line of Seawall.
//!
//! The record and scope commands are `init`, `scope check`, `evidence verify`, `evidence export
//! <dir>` and `evidence anchor <file>`. `evidence verify` checks the record of the installation,
//! or with `<record>` a copy or a whole folder made for an auditor. The approver's key commands
//! are `key create` and `key show`. `probe key` makes the SSH key pair for the gateway's connection
//! to the probe. The check commands are `check`, which asks the gateway to
//! start a run of the checks of its built-in library and follows the run until it ends, `status`,
//! which reads the latest state of each check from the record, or with `--run <corr>` asks the
//! gateway about one run, and `report`, which asks the gateway for the state of each target by
//! area and exposure. `discover <domain>` asks the gateway to check the mail and DNS settings of a
//! domain and to search for its hosts, and with `--wait` follows the run in the record. `domain hosts
//! <domain>` lists the hosts of the record.
//! The fix commands are `fix plan`, `fix approve`, `fix export`, `fix manual`, which prints the
//! commands of a plan for a person, `fix reverse`, `fix settle`, `stop` and `resume`, `retest`,
//! which asks the gateway to run again the checks behind closed findings, open findings that
//! only a person can fix and open findings with a declined plan, and every check with
//! `retest = "always"` on every target, and
//! `uninstall`, which removes the tool's own files. The commands of the security data are
//! `advisories import`, which makes the gateway read new data, and `advisories status`, which shows
//! how old the data in use is. `web` serves the page to the person who started it, until a signal
//! ends it. `model statement` prints what the programs of Seawall can send, from the settings file
//! of the model service and from its unit. `target setup` writes the file that the setup program of a
//! server reads. Every command accepts `--json`, and every one but a
//! `web` that started ends by printing the latest fingerprint: `fingerprint: <64 hex>` as the last
//! line of standard output, or `fingerprint: unknown` when the command did not learn it. With
//! `--json`, standard output is one JSON object on one line with `ok`, `error`, `detail`, the
//! fields of the command and `fingerprint`.
//!
//! Exit codes: 0 when the command did what it asked and, for `scope check`, `retest` and
//! `status`, every result is `clean`, for `status` without the targets that have left the scope
//! file. `check` and `status --run` exit with the run's `exit`,
//! and `report` with the answer's, which the gateway gives. `discover` exits 0 when the run started,
//! and with `--wait` when the run completed in its time with a check and every check is `clean`.
//! `domain hosts` exits 0 when the record has a host of the domain.
//! `commands/fix.rs` and `commands/control.rs` give the exit 0
//! of the fix commands. `advisories import` and `advisories status` exit 0 when every release has
//! data that is not stale. `model statement` exits 0 when the settings file is missing or valid,
//! also when systemd gives no answer. 1 for any other result. 2 for a usage error.
//!
//! `--version` prints the version and the release name on standard output, like `--help` without a
//! fingerprint line, and exits 0.
//!
//! This file holds the parser, the dispatch and the exit code. Each command group has its module
//! in `commands/`. `gateway.rs` is the socket client, `output.rs` prints the text or the `--json`
//! line, and `record.rs` reads the record directly.

mod commands;
mod gateway;
mod output;
mod record;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::LazyLock;

use clap::{Parser, Subcommand, ValueEnum};

const DEFAULT_SOCKET: &str = "/run/seawall/gateway.sock";
const DEFAULT_RECORD: &str = "/var/lib/seawall/record";
const DEFAULT_ETC: &str = "/etc/seawall";
const DEFAULT_SCOPE: &str = "/etc/seawall/scope.toml";
const DEFAULT_KEYS: &str = "/var/lib/seawall/keys";
const DEFAULT_GATEWAY_USER: &str = "seawall-gw";
const DEFAULT_EXECUTOR_USER: &str = "seawall-exec";
const DEFAULT_MODEL_CONFIG: &str = "/etc/seawall/model.toml";

/// What `--version` prints after the program name. `crates/xtask` sets `SEAWALL_RELEASE_TAG` for a
/// build with a release name.
static VERSION: LazyLock<String> =
    LazyLock::new(|| version_text(option_env!("SEAWALL_RELEASE_TAG")));

/// The version of the crate and the release name. An empty name counts as none.
fn version_text(release: Option<&str>) -> String {
    let release = release
        .filter(|name| !name.is_empty())
        .unwrap_or("not a release build");
    format!("{} {release}", env!("CARGO_PKG_VERSION"))
}

/// The command line of Seawall.
#[derive(Debug, Parser)]
#[command(name = "seawall", about = "The command line of Seawall", version = VERSION.as_str())]
struct Cli {
    /// Print one JSON object on one line instead of text lines.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create the installation identifier and the two SSH key pairs.
    Init {
        /// The configuration folder, which gets the file `installation`.
        #[arg(long, default_value = DEFAULT_ETC)]
        etc: PathBuf,
        /// The key folder, which gets `gw/read`, `exec/write`, `read.pub` and `write.pub`.
        #[arg(long, default_value = DEFAULT_KEYS)]
        keys: PathBuf,
        /// The record folder, read for the fingerprint.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
        /// The user of the gateway service, owner of the read key.
        #[arg(long, default_value = DEFAULT_GATEWAY_USER)]
        gateway_user: String,
        /// The user of the executor service, owner of the write key.
        #[arg(long, default_value = DEFAULT_EXECUTOR_USER)]
        executor_user: String,
    },
    /// Create or show the approver's signing key.
    Key {
        #[command(subcommand)]
        command: KeyCommand,
    },
    /// Make the SSH key of the gateway for the probe.
    Probe {
        #[command(subcommand)]
        command: ProbeCommand,
    },
    /// Ask the gateway about the scope.
    Scope {
        #[command(subcommand)]
        command: ScopeCommand,
    },
    /// Prepare the setup of a target.
    Target {
        #[command(subcommand)]
        command: TargetCommand,
    },
    /// Read the record.
    Evidence {
        #[command(subcommand)]
        command: EvidenceCommand,
    },
    /// Ask the gateway to run its checks against each target, or the one named, and follow the
    /// run until it ends.
    Check {
        /// The name of one target. Without it, every target of the scope file.
        #[arg(long)]
        target: Option<String>,
        /// The profile of every target of this run. Without it, each target's profile in the
        /// scope file.
        #[arg(long)]
        profile: Option<String>,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Print the latest state of each check and target from the record, or one run of check.
    Status {
        /// The record folder.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
        /// The scope file: a target that it does not hold does not count for the exit code.
        /// Without it, /etc/seawall/scope.toml for the default record folder, and none for another
        /// folder.
        #[arg(long)]
        scope: Option<PathBuf>,
        /// Ask the gateway about this run of check instead: its corr, as check prints it.
        #[arg(long, conflicts_with_all = ["record", "scope"])]
        run: Option<String>,
        /// With --run, also print the lines of the target named with --target.
        #[arg(long, requires_all = ["run", "target"])]
        results: bool,
        /// The target whose lines --results prints.
        #[arg(long, requires = "results")]
        target: Option<String>,
        /// The gateway's socket, for --run. Without it, /run/seawall/gateway.sock.
        #[arg(long, requires = "run")]
        socket: Option<PathBuf>,
    },
    /// Print the state of each target, or the one named, from its latest complete run of check
    /// with the profile of the scope file: its findings by rank, and its counts by exposure and
    /// area.
    Report {
        /// The name of one target. Without it, every target of the scope file.
        #[arg(long)]
        target: Option<String>,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Check the mail and DNS settings of one proved domain of the scope file, and search for its
    /// hosts. The gateway starts the run and answers at once.
    Discover {
        /// The domain.
        domain: String,
        /// Follow the run until it ends, and print each check with its state and what the search found.
        #[arg(long)]
        wait: bool,
        /// The record folder, for --wait.
        #[arg(long, default_value = DEFAULT_RECORD, requires = "wait")]
        record: PathBuf,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// List what the record says about a domain.
    Domain {
        #[command(subcommand)]
        command: DomainCommand,
    },
    /// Plan, approve, reverse or settle the fix of a finding.
    Fix {
        #[command(subcommand)]
        command: FixCommand,
    },
    /// Make the gateway refuse new plans and finish no further steps of running ones.
    Stop {
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Clear a stop. Only a person in the approvers group can run it.
    Resume {
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Ask the gateway to run again the checks behind closed findings, open findings that only
    /// a person can fix and open findings with a declined plan, and every check with `retest = "always"` on every target.
    Retest {
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Import the security data of the distributions, or show how old it is.
    Advisories {
        #[command(subcommand)]
        command: AdvisoriesCommand,
    },
    /// Open the page for yourself: print an address of 127.0.0.1 that works once, for 2 minutes,
    /// in a browser on this machine. The page shows the state of your servers. It runs until Ctrl-C,
    /// and it has no option for another address or port.
    Web,
    /// Say what Seawall sends to a model.
    Model {
        #[command(subcommand)]
        command: ModelCommand,
    },
    /// Remove the tool's own files from this machine, as root, and print the commands that
    /// remove what the tool placed on each target. The record stays.
    Uninstall {
        /// A folder put before every path, for tests only: systemctl and chown still act on
        /// this machine.
        #[arg(long, default_value = "/")]
        root: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum AdvisoriesCommand {
    /// Make the gateway read the data that seawall-fetch wrote, and print the result and the
    /// state of the data of each release.
    Import {
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Print the time, the age and the source of the data of each release.
    Status {
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum ModelCommand {
    /// Print what the programs of Seawall can send, to which address and under which settings, and
    /// what Seawall does not control. It sends nothing, and any user can run it.
    Statement {
        /// The settings file of the model service. A missing file means that models are off.
        #[arg(long, default_value = DEFAULT_MODEL_CONFIG)]
        config: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum DomainCommand {
    /// Print each address of each host that discover found, with its class, provider, owner and reverse
    /// name, and each host that is gone.
    Hosts {
        /// The domain.
        domain: String,
        /// The record folder.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum FixCommand {
    /// Plan the fix of one finding and print the whole plan: what changes, why, with which rights, what
    /// can go wrong and how to undo it. It changes nothing on the target.
    Plan {
        /// The name of the target of the finding.
        target: String,
        /// The check id of the finding.
        check: String,
        /// The key of the finding's item in `seawall check --json`, such as an account name, a
        /// port, a keyword of the SSH server, the path id `sshd_config`, the full path of a file
        /// or `"ssh_client Ciphers"`, in quotation marks because it is one argument. Leave it out
        /// when the key is the name of the fact.
        argument: Option<String>,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Show each pending plan on the terminal and ask: approve, decline, show the commands, or do
    /// nothing. Enter does nothing. Only after an "a" for every plan, sign and apply them, one after
    /// the other. Only a person in the approvers group can run it.
    Approve {
        /// The plan ids, in the order to apply them.
        #[arg(required = true)]
        plans: Vec<String>,
        /// The approver's key file, locked with a passphrase that you type on the terminal.
        /// Without it, ~/.config/seawall/approver_ed25519.
        #[arg(long, conflicts_with = "signatures")]
        key: Option<PathBuf>,
        /// Sign with /usr/bin/ssh-keygen instead, for a hardware key. It uses no ssh-agent and no
        /// askpass program.
        #[arg(long, value_enum, conflicts_with = "signatures")]
        signer: Option<Signer>,
        /// Take each signature from <folder>/<plan id>.plan.sig, made on another machine. This
        /// needs no terminal and no key, and asks nothing.
        #[arg(long)]
        signatures: Option<PathBuf>,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Print each plan and write its block to <folder>/<plan id>.plan, to sign on another machine.
    Export {
        /// The plan ids.
        #[arg(required = true)]
        plans: Vec<String>,
        /// The folder of the files. It is created when it is missing.
        #[arg(long)]
        out: PathBuf,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Print the commands with which a person makes the change of a plan, and takes it back, without
    /// Seawall. It changes nothing and approves nothing.
    Manual {
        /// The plan id.
        plan: String,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Show a pending plan on the terminal, ask for a reason and decline it: the plan can then never
    /// run. The record gets the decline, and the command prints the commands to make the change by
    /// hand. Only a person in the approvers group can run it.
    Decline {
        /// The plan id.
        plan: String,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Reverse a plan. Only a person in the approvers group can run it.
    Reverse {
        /// The plan id.
        plan: String,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
    /// Settle every plan of a target whose end is unknown, after a person repaired the cause. It
    /// applies and reverses nothing.
    Settle {
        /// The name of the target.
        target: String,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

/// The program that signs with `--signer`.
#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
enum Signer {
    /// /usr/bin/ssh-keygen -Y sign.
    #[value(name = "ssh-keygen")]
    SshKeygen,
}

#[derive(Debug, Subcommand)]
enum KeyCommand {
    /// Write a new Ed25519 key pair, encrypted with a passphrase that it asks for twice.
    Create {
        /// The key id: 1 to 32 of a-z, 0-9 and -, not starting with -.
        #[arg(long, value_parser = key_id)]
        id: String,
        /// The key file, and <file>.pub. Without it, ~/.config/seawall/approver_ed25519.
        #[arg(long)]
        key: Option<PathBuf>,
    },
    /// Print the approver line of the key: <key id> <key type> <base64 public key> <user>.
    Show {
        /// The key file, whose <file>.pub is read. Without it,
        /// ~/.config/seawall/approver_ed25519.
        #[arg(long)]
        key: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum ProbeCommand {
    /// Write a new SSH key pair for the gateway's connection to the probe, as root, after init.
    /// It never replaces a key. No program uses the key yet.
    Key {
        /// The configuration folder of init, whose file `installation` marks a finished init.
        #[arg(long, default_value = DEFAULT_ETC)]
        etc: PathBuf,
        /// The key folder of init, which gets `gw/probe` and `probe.pub`.
        #[arg(long, default_value = DEFAULT_KEYS)]
        keys: PathBuf,
        /// The user of the gateway service, owner of the probe key. It must own the folder `gw`.
        #[arg(long, default_value = DEFAULT_GATEWAY_USER)]
        gateway_user: String,
    },
}

/// Checks a key id for clap.
fn key_id(id: &str) -> Result<String, String> {
    if protocol::sshsig::valid_key_id(id) {
        Ok(id.to_string())
    } else {
        Err("a key id is 1 to 32 of a-z, 0-9 and -, not starting with -".into())
    }
}

#[derive(Debug, Subcommand)]
enum ScopeCommand {
    /// Check that each target, or the one named, answers with its pinned host key and the
    /// shipped helper.
    Check {
        /// The name of one target. Without it, every target of the scope file.
        target: Option<String>,
        /// The gateway's socket.
        #[arg(long, default_value = DEFAULT_SOCKET)]
        socket: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum TargetCommand {
    /// Write <name>.setup, the file that seawall-setup reads on the server: the name of the target
    /// and the public read key. It needs no root, and it never replaces a file.
    Setup {
        /// The name of the target in the scope file.
        name: String,
        /// The scope file.
        #[arg(long, default_value = DEFAULT_SCOPE)]
        scope: PathBuf,
        /// The key folder of init, with read.pub.
        #[arg(long, default_value = DEFAULT_KEYS)]
        keys: PathBuf,
        /// The folder that gets the file.
        #[arg(long, value_name = "FOLDER", default_value = ".")]
        out: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum EvidenceCommand {
    /// Check the chain of the record, or a folder made for an auditor.
    Verify {
        /// The record folder of the installation.
        #[arg(
            long,
            default_value = DEFAULT_RECORD,
            conflicts_with_all = ["copy", "anchor", "content", "manifest"]
        )]
        record: PathBuf,
        /// A copy of a record to check instead: the folder that holds the record files. For an
        /// audit folder, give its folder record with --content and --manifest. The command then
        /// reads only the files that it is given.
        #[arg(value_name = "RECORD")]
        copy: Option<PathBuf>,
        /// The file with the fingerprint that the copy must end at. Keep it outside the audit
        /// folder.
        #[arg(long, requires = "copy")]
        anchor: Option<PathBuf>,
        /// The content folder of the audit folder. It is not read when the file list says that
        /// content is left out.
        #[arg(long, requires_all = ["copy", "manifest"])]
        content: Option<PathBuf>,
        /// The file list of the audit folder, manifest.json.
        #[arg(long, requires_all = ["copy", "content"])]
        manifest: Option<PathBuf>,
    },
    /// Copy the record files to a new folder and check the copy.
    Export {
        /// The folder to create. It must not exist.
        dir: PathBuf,
        /// The record folder.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
    },
    /// Write the last fingerprint of the record to a file, to keep off the machine.
    Anchor {
        /// The anchor file, replaced whole.
        file: PathBuf,
        /// The record folder.
        #[arg(long, default_value = DEFAULT_RECORD)]
        record: PathBuf,
    },
}

/// Where `fix approve` takes its signatures from.
fn approve_source(
    key: Option<&std::path::Path>,
    signer: Option<Signer>,
    signatures: Option<PathBuf>,
) -> Result<commands::approve::Source, output::Outcome> {
    use commands::approve::Source;
    if let Some(folder) = signatures {
        return Ok(Source::Folder(folder));
    }
    let path = commands::key::key_path(key)
        .map_err(|detail| output::Outcome::failure("key_invalid", detail, None))?;
    Ok(match signer {
        Some(Signer::SshKeygen) => Source::SshKeygen(path),
        None => Source::Key(path),
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let outcome = match cli.command {
        Command::Init {
            etc,
            keys,
            record,
            gateway_user,
            executor_user,
        } => commands::init::init(&etc, &keys, &record, &gateway_user, &executor_user),
        Command::Key { command } => match command {
            KeyCommand::Create { id, key } => commands::key::create(key.as_deref(), &id),
            KeyCommand::Show { key } => commands::key::show(key.as_deref()),
        },
        Command::Probe {
            command:
                ProbeCommand::Key {
                    etc,
                    keys,
                    gateway_user,
                },
        } => commands::probe::key(&etc, &keys, &gateway_user),
        Command::Scope {
            command: ScopeCommand::Check { target, socket },
        } => commands::scope::scope_check(&socket, target.as_deref()),
        Command::Target {
            command:
                TargetCommand::Setup {
                    name,
                    scope,
                    keys,
                    out,
                },
        } => commands::target::setup(&name, &scope, &keys, &out),
        Command::Evidence { command } => match command {
            EvidenceCommand::Verify {
                record, copy: None, ..
            } => commands::evidence::evidence_verify(&record),
            EvidenceCommand::Verify {
                copy: Some(copy),
                anchor,
                content,
                manifest,
                ..
            } => commands::evidence::evidence_verify_folder(
                &copy,
                content.as_deref().zip(manifest.as_deref()),
                anchor.as_deref(),
            ),
            EvidenceCommand::Export { dir, record } => {
                commands::evidence::evidence_export(&record, &dir)
            }
            EvidenceCommand::Anchor { file, record } => {
                commands::evidence::evidence_anchor(&record, &file)
            }
        },
        Command::Check {
            target,
            profile,
            socket,
        } => commands::check::check(&socket, target.as_deref(), profile.as_deref(), cli.json),
        Command::Status {
            record,
            scope,
            run,
            target,
            socket,
            ..
        } => match run {
            Some(corr) => commands::status::run(
                socket.as_deref().unwrap_or(Path::new(DEFAULT_SOCKET)),
                &corr,
                target.as_deref(),
                cli.json,
            ),
            None => {
                let scope = status_scope(&record, scope);
                commands::status::status(&record, scope.as_deref())
            }
        },
        Command::Report { target, socket } => commands::report::report(&socket, target.as_deref()),
        Command::Discover {
            domain,
            wait,
            record,
            socket,
        } => {
            let record = wait.then_some(record.as_path());
            commands::discover::discover(&socket, &domain, record, cli.json)
        }
        Command::Domain {
            command: DomainCommand::Hosts { domain, record },
        } => commands::domain::hosts(&record, &domain),
        Command::Fix { command } => match command {
            FixCommand::Plan {
                target,
                check,
                argument,
                socket,
            } => commands::fix::plan(&socket, &target, &check, argument.as_deref()),
            FixCommand::Approve {
                plans,
                key,
                signer,
                signatures,
                socket,
            } => match approve_source(key.as_deref(), signer, signatures) {
                Ok(source) => commands::approve::approve(&socket, &plans, &source, cli.json),
                Err(outcome) => outcome,
            },
            FixCommand::Export { plans, out, socket } => {
                commands::approve::export(&socket, &plans, &out, cli.json)
            }
            FixCommand::Manual { plan, socket } => commands::manual::manual(&socket, &plan),
            FixCommand::Decline { plan, socket } => commands::decline::decline(&socket, &plan),
            FixCommand::Reverse { plan, socket } => commands::fix::reverse(&socket, &plan),
            FixCommand::Settle { target, socket } => commands::fix::settle(&socket, &target),
        },
        Command::Stop { socket } => commands::control::stop(&socket),
        Command::Resume { socket } => commands::control::resume(&socket),
        Command::Retest { socket } => commands::retest::retest(&socket, cli.json),
        Command::Advisories { command } => match command {
            AdvisoriesCommand::Import { socket } => commands::advisories::import(&socket),
            AdvisoriesCommand::Status { socket } => commands::advisories::status(&socket),
        },
        Command::Web => {
            let paths = web::Paths {
                record: DEFAULT_RECORD.into(),
                scope: std::path::Path::new(DEFAULT_ETC).join("scope.toml"),
                socket: DEFAULT_SOCKET.into(),
            };
            commands::web::web(paths, cli.json)
        }
        Command::Model {
            command: ModelCommand::Statement { config },
        } => commands::model::statement(&config),
        Command::Uninstall { root } => commands::uninstall::uninstall(&root),
    };
    outcome.print(cli.json);
    ExitCode::from(outcome.code)
}

/// The scope file of `status`. The default one belongs to the default record: against the record of
/// another installation, it would take every target out of the exit code.
fn status_scope(record: &Path, scope: Option<PathBuf>) -> Option<PathBuf> {
    scope.or_else(|| (record == Path::new(DEFAULT_RECORD)).then(|| DEFAULT_SCOPE.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("seawall").chain(args.iter().copied()))
    }

    #[test]
    fn the_version_names_the_release() {
        let version = env!("CARGO_PKG_VERSION");
        assert_eq!(version_text(Some("v1.2.3")), format!("{version} v1.2.3"));
        let none = format!("{version} not a release build");
        assert_eq!(version_text(None), none);
        assert_eq!(version_text(Some("")), none);
    }

    #[test]
    fn json_goes_before_or_after_the_command_words() {
        let commands: [&[&str]; 48] = [
            &["init"],
            &["key", "create", "--id", "alice-laptop"],
            &["key", "show"],
            &["key", "show", "--key", "k"],
            &["probe", "key"],
            &[
                "probe",
                "key",
                "--etc",
                "e",
                "--keys",
                "k",
                "--gateway-user",
                "u",
            ],
            &["fix", "approve", "p1", "p2", "--key", "k"],
            &["fix", "approve", "p1", "--signer", "ssh-keygen"],
            &["fix", "approve", "p1", "--signatures", "sigs"],
            &["fix", "export", "p1", "p2", "--out", "plans"],
            &["fix", "export", "p1", "--out", "plans"],
            &["fix", "manual", "p1"],
            &["fix", "decline", "p1"],
            &["scope", "check", "web-1"],
            &["check"],
            &["check", "--target", "web-1"],
            &["check", "--profile", "strict"],
            &["check", "--target", "web-1", "--profile", "baseline"],
            &["status"],
            &["status", "--run", "r0123456789abcdef"],
            &[
                "status",
                "--run",
                "r1",
                "--results",
                "--target",
                "web-1",
                "--socket",
                "s",
            ],
            &["report"],
            &["report", "--target", "web-1", "--socket", "s"],
            &["evidence", "verify"],
            &["evidence", "verify", "record"],
            &[
                "evidence",
                "verify",
                "--anchor",
                "a",
                "--content",
                "c",
                "--manifest",
                "m",
                "record",
            ],
            &["evidence", "export", "out"],
            &["evidence", "anchor", "anchor.txt"],
            &["discover", "a.example", "--socket", "s"],
            &["discover", "a.example", "--wait", "--record", "r"],
            &["domain", "hosts", "a.example"],
            &["domain", "hosts", "a.example", "--record", "r"],
            &["fix", "plan", "web-1", "ssh-password-login"],
            &["fix", "plan", "web-1", "default-account-unlocked", "admin"],
            &["fix", "approve", "p0123456789abcdef"],
            &["fix", "reverse", "p0123456789abcdef"],
            &["fix", "settle", "web-1", "--socket", "s"],
            &["target", "setup", "web-1"],
            &["stop"],
            &["resume"],
            &["retest"],
            &["advisories", "import"],
            &["advisories", "status", "--socket", "s"],
            &["web"],
            &["model", "statement"],
            &["model", "statement", "--config", "c"],
            &["uninstall"],
            &["uninstall", "--root", "t"],
        ];
        for words in commands {
            let mut before = vec!["--json"];
            before.extend_from_slice(words);
            let mut after = words.to_vec();
            after.push("--json");
            for args in [before, after] {
                let cli = parse(&args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
                assert!(cli.json, "{args:?}");
            }
            assert!(!parse(words).unwrap().json);
        }
    }

    #[test]
    fn status_takes_a_run_and_check_a_profile() {
        let cli = parse(&["status", "--run", "r1", "--results", "--target", "web-1"]).unwrap();
        match cli.command {
            Command::Status {
                run,
                results,
                target,
                socket,
                ..
            } => {
                assert_eq!(run.as_deref(), Some("r1"));
                assert!(results);
                assert_eq!(target.as_deref(), Some("web-1"));
                assert_eq!(socket, None);
            }
            other => panic!("{other:?}"),
        }
        match parse(&["check", "--profile", "strict"]).unwrap().command {
            Command::Check {
                target, profile, ..
            } => {
                assert_eq!(target, None);
                assert_eq!(profile.as_deref(), Some("strict"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parser_refuses_bad_command_lines() {
        for args in [
            &["frobnicate"][..],
            &["evidence", "export"],
            &["evidence", "anchor"],
            &["evidence", "verify", "r1", "r2"],
            &["evidence", "verify", "--anchor", "a"],
            &["evidence", "verify", "--anchor", "a", "--record", "r"],
            &["evidence", "verify", "--record", "r", "f"],
            &["evidence", "verify", "--content", "c", "f"],
            &["evidence", "verify", "--manifest", "m", "f"],
            &["evidence", "verify", "--content", "c", "--manifest", "m"],
            &[
                "evidence",
                "verify",
                "--content",
                "c",
                "--manifest",
                "m",
                "--record",
                "r",
            ],
            &["scope"],
            &["check", "web-1"],
            &["check", "--target"],
            &["status", "web-1"],
            &["discover"],
            &["discover", "a.example", "b.example"],
            &["discover", "a.example", "--record", "r"],
            &["domain"],
            &["domain", "hosts"],
            &["domain", "hosts", "a.example", "b.example"],
            &["fix"],
            &["fix", "plan"],
            &["fix", "plan", "web-1"],
            &["fix", "plan", "web-1", "open-port", "8080", "extra"],
            &["fix", "approve"],
            &["fix", "reverse"],
            &["fix", "settle"],
            &["fix", "settle", "web-1", "db-1"],
            &["fix", "approve", "p1", "--signatures", "s", "--key", "k"],
            &[
                "fix",
                "approve",
                "p1",
                "--signatures",
                "s",
                "--signer",
                "ssh-keygen",
            ],
            &["fix", "approve", "p1", "--signer", "gpg"],
            &["fix", "export", "p1"],
            &["fix", "export", "--out", "plans"],
            &["fix", "manual"],
            &["fix", "manual", "p1", "p2"],
            &["key"],
            &["key", "create"],
            &["key", "create", "--id", "Alice"],
            &["key", "create", "--id", "-a"],
            &["key", "create", "--id", &"a".repeat(33)],
            &["key", "show", "extra"],
            &["probe"],
            &["probe", "key", "extra"],
            &["probe", "key", "--keys"],
            &["probe", "key", "--etc"],
            &["stop", "now"],
            &["resume", "now"],
            &["retest", "now"],
            &["retest", "--target", "web-1"],
            &["advisories"],
            &["advisories", "import", "now"],
            &["advisories", "status", "--target", "web-1"],
            &["model"],
            &["model", "statement", "extra"],
            &["model", "statement", "--config"],
            &["check", "--profile"],
            &["status", "--results"],
            &["status", "--run", "r1", "--results"],
            &["status", "--run", "r1", "--target", "web-1"],
            &["status", "--results", "--target", "web-1"],
            &["status", "--socket", "s"],
            &["status", "--run"],
            &["status", "--run", "r1", "--record", "r"],
            &["report", "web-1"],
            &["report", "--target"],
            &["report", "--run", "r1"],
            &["web", "--port", "1"],
            &["web", "0.0.0.0"],
            &["uninstall", "now"],
            &["uninstall", "--root"],
            &[],
        ] {
            let err = parse(args).expect_err(&format!("{args:?}"));
            assert_eq!(err.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn probe_key_parses_with_and_without_options() {
        for (words, expected) in [
            (
                &["probe", "key"][..],
                (DEFAULT_ETC, DEFAULT_KEYS, DEFAULT_GATEWAY_USER),
            ),
            (
                &[
                    "probe",
                    "key",
                    "--etc",
                    "e",
                    "--keys",
                    "k",
                    "--gateway-user",
                    "u",
                ],
                ("e", "k", "u"),
            ),
        ] {
            let Command::Probe {
                command:
                    ProbeCommand::Key {
                        etc,
                        keys,
                        gateway_user,
                    },
            } = parse(words).unwrap().command
            else {
                panic!("not probe key");
            };
            assert_eq!(etc, PathBuf::from(expected.0));
            assert_eq!(keys, PathBuf::from(expected.1));
            assert_eq!(gateway_user, expected.2);
        }
    }

    #[test]
    fn scope_check_defaults() {
        let cli = parse(&["scope", "check"]).unwrap();
        let Command::Scope {
            command: ScopeCommand::Check { target, socket },
        } = cli.command
        else {
            panic!("not scope check");
        };
        assert_eq!(target, None);
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
    }

    #[test]
    fn evidence_verify_defaults() {
        let Command::Evidence {
            command:
                EvidenceCommand::Verify {
                    record,
                    copy,
                    anchor,
                    content,
                    manifest,
                },
        } = parse(&["evidence", "verify"]).unwrap().command
        else {
            panic!("not evidence verify");
        };
        assert_eq!(record, PathBuf::from(DEFAULT_RECORD));
        assert_eq!((copy, anchor, content, manifest), (None, None, None, None));
    }

    #[test]
    fn check_parses_with_and_without_target() {
        let Command::Check {
            target,
            profile,
            socket,
        } = parse(&["check"]).unwrap().command
        else {
            panic!("not check");
        };
        assert_eq!(target, None);
        assert_eq!(profile, None);
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
        let Command::Check { target, .. } = parse(&["check", "--target", "web-1"]).unwrap().command
        else {
            panic!("not check");
        };
        assert_eq!(target.as_deref(), Some("web-1"));
    }

    #[test]
    fn report_parses_with_and_without_target() {
        let Command::Report { target, socket } = parse(&["report"]).unwrap().command else {
            panic!("not report");
        };
        assert_eq!(target, None);
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
        let Command::Report { target, .. } =
            parse(&["report", "--target", "web-1"]).unwrap().command
        else {
            panic!("not report");
        };
        assert_eq!(target.as_deref(), Some("web-1"));
    }

    #[test]
    fn fix_plan_parses_with_and_without_an_argument() {
        let Command::Fix {
            command:
                FixCommand::Plan {
                    target,
                    check,
                    argument,
                    socket,
                },
        } = parse(&["fix", "plan", "web-1", "ssh-password-login"])
            .unwrap()
            .command
        else {
            panic!("not fix plan");
        };
        assert_eq!(
            (target.as_str(), check.as_str(), argument),
            ("web-1", "ssh-password-login", None)
        );
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
        let Command::Fix {
            command: FixCommand::Plan { argument, .. },
        } = parse(&["fix", "plan", "web-1", "default-account-unlocked", "admin"])
            .unwrap()
            .command
        else {
            panic!("not fix plan");
        };
        assert_eq!(argument.as_deref(), Some("admin"));
    }

    #[test]
    fn fix_approve_reverse_stop_and_resume_parse() {
        let Command::Fix {
            command:
                FixCommand::Approve {
                    plans,
                    key,
                    signer,
                    signatures,
                    socket,
                },
        } = parse(&["fix", "approve", "p1", "p2", "--socket", "gw.sock"])
            .unwrap()
            .command
        else {
            panic!("not fix approve");
        };
        assert_eq!(plans, ["p1", "p2"]);
        assert_eq!(socket, PathBuf::from("gw.sock"));
        assert_eq!((key, signer, signatures), (None, None, None));
        let Command::Fix {
            command: FixCommand::Approve { key, signer, .. },
        } = parse(&[
            "fix",
            "approve",
            "p1",
            "--key",
            "k",
            "--signer",
            "ssh-keygen",
        ])
        .unwrap()
        .command
        else {
            panic!("not fix approve");
        };
        assert_eq!(
            (key, signer),
            (Some(PathBuf::from("k")), Some(Signer::SshKeygen))
        );
        let Command::Fix {
            command: FixCommand::Export { plans, out, .. },
        } = parse(&["fix", "export", "p1", "--out", "o"])
            .unwrap()
            .command
        else {
            panic!("not fix export");
        };
        assert_eq!((plans, out), (vec!["p1".to_string()], PathBuf::from("o")));
        let Command::Key {
            command: KeyCommand::Create { id, key },
        } = parse(&["key", "create", "--id", "a-1"]).unwrap().command
        else {
            panic!("not key create");
        };
        assert_eq!((id.as_str(), key), ("a-1", None));
        let Command::Fix {
            command: FixCommand::Reverse { plan, .. },
        } = parse(&["fix", "reverse", "p2"]).unwrap().command
        else {
            panic!("not fix reverse");
        };
        assert_eq!(plan, "p2");
        let Command::Stop { socket } = parse(&["stop"]).unwrap().command else {
            panic!("not stop");
        };
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
        assert!(matches!(
            parse(&["resume"]).unwrap().command,
            Command::Resume { .. }
        ));
    }

    #[test]
    fn retest_and_uninstall_parse() {
        let Command::Retest { socket } = parse(&["retest"]).unwrap().command else {
            panic!("not retest");
        };
        assert_eq!(socket, PathBuf::from(DEFAULT_SOCKET));
        let Command::Retest { socket } = parse(&["retest", "--socket", "gw.sock"]).unwrap().command
        else {
            panic!("not retest");
        };
        assert_eq!(socket, PathBuf::from("gw.sock"));
        let Command::Uninstall { root } = parse(&["uninstall"]).unwrap().command else {
            panic!("not uninstall");
        };
        assert_eq!(root, PathBuf::from("/"));
        let Command::Uninstall { root } = parse(&["uninstall", "--root", "t"]).unwrap().command
        else {
            panic!("not uninstall");
        };
        assert_eq!(root, PathBuf::from("t"));
    }

    #[test]
    fn advisories_import_and_status_parse() {
        for (words, given) in [
            (&["advisories", "import"][..], None),
            (&["advisories", "status"], None),
            (&["advisories", "import", "--socket", "s"], Some("s")),
            (&["advisories", "status", "--socket", "s"], Some("s")),
        ] {
            let Command::Advisories { command } = parse(words).unwrap().command else {
                panic!("not advisories");
            };
            let (word, socket) = match command {
                AdvisoriesCommand::Import { socket } => ("import", socket),
                AdvisoriesCommand::Status { socket } => ("status", socket),
            };
            assert_eq!(word, words[1]);
            assert_eq!(socket, PathBuf::from(given.unwrap_or(DEFAULT_SOCKET)));
        }
    }

    #[test]
    fn model_statement_parses_with_and_without_a_config() {
        for (words, given) in [
            (&["model", "statement"][..], "/etc/seawall/model.toml"),
            (&["model", "statement", "--config", "c"], "c"),
        ] {
            let Command::Model {
                command: ModelCommand::Statement { config },
            } = parse(words).unwrap().command
            else {
                panic!("not model statement");
            };
            assert_eq!(config, PathBuf::from(given));
        }
    }

    #[test]
    fn status_defaults() {
        let Command::Status {
            record,
            scope,
            run,
            results,
            target,
            socket,
        } = parse(&["status"]).unwrap().command
        else {
            panic!("not status");
        };
        assert_eq!(record, PathBuf::from(DEFAULT_RECORD));
        assert_eq!(scope, None);
        assert_eq!(status_scope(&record, None), Some(DEFAULT_SCOPE.into()));
        // The record of another installation is not held to the scope file of this one.
        assert_eq!(status_scope(Path::new("copy"), None), None);
        let given = Some(PathBuf::from("s.toml"));
        assert_eq!(status_scope(Path::new("copy"), given.clone()), given);
        assert_eq!(run, None);
        assert!(!results);
        assert_eq!(target, None);
        assert_eq!(socket, None);
    }
}
