//! The container of one release: its image, its start, the commands in it and its removal. It runs
//! on a test machine only, and it touches no container and no image that is not its own.

use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::run::{Ended, Failure, run};
use crate::services::{Release, Service};

const NAME: &str = "seawall-lock-lab";
const DOCKERFILE: &str = include_str!("../images/Dockerfile");

/// Where the program and the mark of the lab are in the container.
pub const PROGRAM: &str = "/usr/local/sbin/seawall-lock-lab";
pub const MARK: &str = "/etc/seawall-lock-lab";

const SHORT: Duration = Duration::from_secs(60);
const BUILD: Duration = Duration::from_secs(45 * 60);

/// The file name of the lock beside the unit.
const DROP_IN: &str = "50-seawall-lock-lab.conf";

pub fn hex(bytes: impl AsRef<[u8]>) -> String {
    let mut out = String::new();
    for byte in bytes.as_ref() {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// The program `docker`, or a stand-in in a test.
#[derive(Debug, Clone)]
pub struct Docker(Vec<String>);

impl Default for Docker {
    fn default() -> Self {
        Self(vec!["docker".to_string()])
    }
}

impl Docker {
    fn run(&self, words: &[&str], input: &[u8], limit: Duration) -> Result<Ended, Failure> {
        let mut command = Command::new(&self.0[0]);
        command.args(&self.0[1..]).args(words);
        run(&mut command, input.to_vec(), limit)
    }

    /// Runs a command that must work. The error names the step.
    fn must(
        &self,
        step: &str,
        words: &[&str],
        input: &[u8],
        limit: Duration,
    ) -> Result<String, String> {
        match self.run(words, input, limit) {
            Ok(ended) if ended.code == Some(0) => Ok(ended.text()),
            Ok(ended) => Err(format!("{step} failed: {}", last_lines(&ended.errors()))),
            Err(e) => Err(format!("{step} failed: {e}")),
        }
    }

    /// The machine type of the containers, as Rust names it.
    pub fn machine_type(&self) -> Result<&'static str, String> {
        let words = ["version", "--format", "{{.Server.Arch}}"];
        match self.must("docker version", &words, &[], SHORT)?.trim() {
            "arm64" => Ok("aarch64"),
            "amd64" => Ok("x86_64"),
            other => Err(format!("the lab knows no machine type {other:?}")),
        }
    }

    /// The image of a release, built when this machine does not have it.
    fn image(&self, release: &Release) -> Result<String, String> {
        let tag = tag(release);
        let known = self.run(&["image", "inspect", &tag], &[], SHORT);
        if known.is_ok_and(|ended| ended.code == Some(0)) {
            return Ok(tag);
        }
        eprintln!("building the image {tag}, which takes some minutes");
        let release = format!("RELEASE={}", release.name);
        let words = ["build", "--tag", &tag, "--build-arg", &release, "-"];
        self.must(
            "the build of the image",
            &words,
            DOCKERFILE.as_bytes(),
            BUILD,
        )?;
        Ok(tag)
    }

    /// Removes the images of the lab for a release, and no other.
    pub fn remove_images(&self, release: &Release) -> Result<Vec<String>, String> {
        let filter = format!("reference={NAME}:{}-*", release.name);
        let words = [
            "images",
            "--filter",
            &filter,
            "--format",
            "{{.Repository}}:{{.Tag}}",
        ];
        let list = self.must("the list of the images", &words, &[], SHORT)?;
        let tags: Vec<String> = list.lines().map(str::to_string).collect();
        for tag in &tags {
            self.must("the removal of an image", &["rmi", tag], &[], SHORT)?;
        }
        Ok(tags)
    }
}

fn last_lines(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(20)..].join("\n")
}

/// Another Dockerfile gives another tag, so a run never uses an image of an older one.
fn tag(release: &Release) -> String {
    let digest = hex(Sha256::digest(DOCKERFILE));
    format!("{NAME}:{}-{}", release.name, &digest[..12])
}

/// Builds this program for the containers, as one static file. It is built at each start, so it is
/// never missing or old.
pub fn static_program(machine_type: &str) -> Result<PathBuf, String> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let folder = workspace.join("target");
    let target = format!("{machine_type}-unknown-linux-musl");
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .current_dir(&workspace)
        .args([
            "build",
            "--release",
            "--locked",
            "-p",
            "lock-lab",
            "--target",
            &target,
        ])
        .arg("--target-dir")
        .arg(&folder)
        .env(
            "CARGO_ENCODED_RUSTFLAGS",
            "-C\u{1f}target-feature=+crt-static\u{1f}-C\u{1f}linker=rust-lld",
        );
    match run(&mut command, Vec::new(), BUILD) {
        Ok(ended) if ended.code == Some(0) => {}
        Ok(ended) => {
            return Err(format!(
                "cargo build failed: {}",
                last_lines(&ended.errors())
            ));
        }
        Err(e) => return Err(format!("cargo build failed: {e}")),
    }
    Ok(folder.join(target).join("release").join(NAME))
}

/// A running container of the lab. It is removed when this value goes away.
#[derive(Debug)]
pub struct Machine {
    docker: Docker,
    name: String,
    pub release: Release,
    machine_type: &'static str,
    mark: String,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let words = ["rm", "--force", &self.name];
        if let Err(e) = self
            .docker
            .must("the removal of the container", &words, &[], SHORT)
        {
            eprintln!("{e}\nremove it with: docker rm --force {}", self.name);
        }
    }
}

impl Machine {
    /// Starts the container of a release with systemd in it.
    pub fn start(release: Release) -> Result<Self, String> {
        let docker = Docker::default();
        let machine_type = docker.machine_type()?;
        let program = static_program(machine_type)?;
        let machine = Self::open(docker, release, machine_type, &program)?;
        // A restart of a service during its first start can hang, so the lab waits for the end of the
        // boot. A failed unit that the lab does not use does not matter.
        machine.shell(
            "until systemctl show -p Version >/dev/null 2>&1; do sleep 0.2; done\n\
             state=$(timeout 90 systemctl is-system-running --wait) || [ \"$state\" = degraded ]\n\
             systemctl stop exim4.service iscsid.socket iscsid.service 2>/dev/null || true",
            Duration::from_secs(120),
        )?;
        Ok(machine)
    }

    fn open(
        docker: Docker,
        release: Release,
        machine_type: &'static str,
        program: &Path,
    ) -> Result<Self, String> {
        let image = docker.image(&release)?;
        let name = format!("{NAME}-{}", release.name);
        let label = format!("{NAME}={}", release.name);
        // Docker refuses a second container with this name, so a run never touches another one.
        let words = [
            "run",
            "--detach",
            "--rm",
            "--privileged",
            "--cgroupns=private",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/run/lock",
            "--name",
            &name,
            "--label",
            &label,
            &image,
        ];
        docker
            .must("the start of the container", &words, &[], SHORT)
            .map_err(|e| {
                format!("{e}\nafter a run that was killed, remove its container with: docker rm --force {name}")
            })?;
        let mut random = [0; 16];
        let read = fs::File::open("/dev/urandom")
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut random));
        let machine = Self {
            docker,
            name,
            release,
            machine_type,
            mark: hex(random),
        };
        read.map_err(|e| format!("/dev/urandom: {e}"))?;
        let goal = format!("{}:{PROGRAM}", machine.name);
        let program = program.to_string_lossy();
        machine.docker.must(
            "the copy of the program",
            &["cp", &program, &goal],
            &[],
            SHORT,
        )?;
        machine.write(MARK, &machine.mark)?;
        machine.shell(&format!("chmod 0400 {MARK}"), SHORT)?;
        Ok(machine)
    }

    pub fn machine_type(&self) -> &'static str {
        self.machine_type
    }

    /// Runs a program in the container and gives its result, whatever its exit code is.
    pub fn exec(&self, words: &[&str], limit: Duration) -> Result<Ended, Failure> {
        let mut all = vec!["exec", &self.name];
        all.extend(words);
        self.docker.run(&all, &[], limit)
    }

    /// Runs a shell script that must work.
    pub fn shell(&self, script: &str, limit: Duration) -> Result<String, String> {
        let words = ["exec", &self.name, "sh", "-euc", script];
        self.docker.must(&format!("`{script}`"), &words, &[], limit)
    }

    /// Starts a shell script and does not wait for it.
    pub fn background(&self, script: &str) -> Result<(), String> {
        let words = ["exec", "--detach", &self.name, "sh", "-c", script];
        self.docker
            .must(&format!("`{script}`"), &words, &[], SHORT)
            .map(|_| ())
    }

    pub fn write(&self, path: &str, text: &str) -> Result<(), String> {
        let script = "mkdir -p \"$(dirname \"$1\")\" && cat >\"$1\"";
        let words = [
            "exec",
            "--interactive",
            &self.name,
            "sh",
            "-euc",
            script,
            "sh",
            path,
        ];
        let step = format!("the write of {path}");
        self.docker
            .must(&step, &words, text.as_bytes(), SHORT)
            .map(|_| ())
    }

    /// Runs one step of a plant. The mark shows it that it is in the container of the lab.
    pub fn plant(&self, step: &str, kind: &str, unit: &str) -> Result<(), String> {
        let words = [
            "exec", &self.name, PROGRAM, "plant", &self.mark, step, kind, unit,
        ];
        self.docker
            .must(&format!("plant {step} {kind}"), &words, &[], SHORT)
            .map(|_| ())
    }

    /// Puts a lock on a service, or takes it off. The service has the change only after its next
    /// start, so the caller must restart it.
    pub fn lock(&self, service: Service, text: Option<&str>) -> Result<(), String> {
        let unit = service.unit(&self.release);
        let path = format!("/etc/systemd/system/{unit}.d/{DROP_IN}");
        match text {
            Some(text) => self.write(&path, &self.release.fill(text, self.machine_type))?,
            None => _ = self.shell(&format!("rm -f '{path}'"), SHORT)?,
        }
        self.shell("systemctl daemon-reload", SHORT).map(|_| ())
    }

    /// Starts a service again. The limits of systemd on the number of starts do not count here.
    pub fn restart(&self, service: Service) -> Result<(), String> {
        let unit = service.unit(&self.release);
        let script = format!(
            "systemctl reset-failed '{unit}' || true\n\
             timeout 90 systemctl restart '{unit}' ||\n\
             {{ echo \"exit code $?\"; journalctl -q -u '{unit}' -n 20 -o cat; exit 1; }} >&2"
        );
        self.shell(&script, Duration::from_secs(120)).map(|_| ())
    }
}

/// Whether a plant may run here: the file that the lab made holds the value that the lab gave.
pub fn in_the_lab(file: &Path, value: &str) -> Result<(), String> {
    match fs::read_to_string(file) {
        Ok(text) if !value.is_empty() && text == value => Ok(()),
        _ => Err("a plant runs only in the container of the lab".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::testing::Tree;
    use crate::services::RELEASES;

    /// A stand-in for docker that writes its calls into a file.
    fn stand_in(tree: &Tree, script: &str) -> Docker {
        let calls = tree.path("calls");
        let script = format!("echo \"$1\" >>'{}'; {script}", calls.display());
        Docker(["sh", "-c", &script, "docker"].map(str::to_string).to_vec())
    }

    fn calls(tree: &Tree) -> Vec<String> {
        let text = fs::read_to_string(tree.path("calls")).unwrap();
        text.lines().map(str::to_string).collect()
    }

    #[test]
    fn a_failed_build_starts_no_container() {
        let tree = Tree::new("build");
        let docker = stand_in(&tree, "[ \"$1\" != image ] && [ \"$1\" != build ]");
        let error = Machine::open(docker, RELEASES[0], "aarch64", Path::new("/none")).unwrap_err();
        assert!(error.contains("the build of the image failed"), "{error}");
        assert_eq!(calls(&tree), ["image", "build"]);
    }

    #[test]
    fn a_container_of_another_run_stays() {
        let tree = Tree::new("second");
        let docker = stand_in(&tree, "[ \"$1\" != run ]");
        let error = Machine::open(docker, RELEASES[0], "aarch64", Path::new("/none")).unwrap_err();
        assert!(
            error.contains("docker rm --force seawall-lock-lab-debian-13"),
            "{error}"
        );
        // Nothing removed it.
        assert_eq!(calls(&tree), ["image", "run"]);
    }

    #[test]
    fn a_step_without_an_answer_ends_at_its_limit() {
        let tree = Tree::new("limit");
        let docker = stand_in(&tree, "case $1 in exec) sleep 60 ;; esac");
        let machine = Machine {
            docker,
            name: "a".to_string(),
            release: RELEASES[0],
            machine_type: "aarch64",
            mark: String::new(),
        };
        let limit = Duration::from_millis(300);
        let error = machine.shell("true", limit).unwrap_err();
        assert!(error.contains("`true` failed: no answer"), "{error}");
        // The end of the run removes the container.
        drop(machine);
        assert_eq!(calls(&tree), ["exec", "rm"]);
    }

    #[test]
    fn a_lock_that_was_not_written_is_not_loaded() {
        let tree = Tree::new("drop-in");
        let machine = Machine {
            docker: stand_in(&tree, "[ \"$1\" != exec ]"),
            name: "a".to_string(),
            release: RELEASES[0],
            machine_type: "aarch64",
            mark: String::new(),
        };
        let error = machine.lock(Service::Nginx, Some("[Service]")).unwrap_err();
        assert!(error.contains("50-seawall-lock-lab.conf failed"), "{error}");
        drop(machine);
        assert_eq!(calls(&tree), ["exec", "rm"]);
    }

    #[test]
    fn a_plant_runs_only_with_the_value_of_the_lab() {
        let tree = Tree::new("mark");
        let file = tree.path("mark");
        assert!(in_the_lab(&file, "a").is_err());
        assert!(in_the_lab(&file, "").is_err());
        tree.write("mark", "b");
        assert!(in_the_lab(&file, "a").is_err());
        assert!(in_the_lab(&file, "b").is_ok());
        tree.write("mark", "");
        assert!(in_the_lab(&file, "").is_err());
    }
}
