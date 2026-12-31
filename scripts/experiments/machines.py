"""Experiments A and B of .github/workflows/ci-experiments.yml, on the host of the machines.

machines.py prepare <release> <folder>   makes the prepared disk of a release, such as debian-13, with its kernel
machines.py monitor <release> <folder>   runs monitor.py on a machine of this disk
machines.py boots <release> <folder> [<rounds> [<minutes>]]
                                         measures the starts and the restarts from this disk, and starts no new round
                                         after so many minutes

The records go to <folder>/records.jsonl, one line at a time, so a run that is cut off keeps what it measured. table.py
judges them. It needs Python 3.11, QEMU, qemu-img, mkfs.vfat, mcopy, curl and ssh, and no root. The machines get no
secret, and only this host reaches them.

EXPERIMENT_ACCEL=tcg runs without /dev/kvm, to try the script. EXPERIMENT_WAIT sets the limit of each wait in seconds.
"""

import concurrent.futures
import hashlib
import json
import os
import pathlib
import re
import selectors
import socket
import subprocess
import sys
import time
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
ACCEL = os.environ.get("EXPERIMENT_ACCEL", "kvm")
# After this, a machine counts as one that never answers.
WAIT = int(os.environ.get("EXPERIMENT_WAIT", "120"))
AT_ONCE = (1, 3, 4)
PORT = 2300
BOOT_ID = "/proc/sys/kernel/random/boot_id"

USER_DATA = """#cloud-config
disable_root: false
ssh_authorized_keys: ["{key}"]
"""
# The state of a prepared disk: cloud-init does not run again, and no job of apt starts at a boot.
SEAL = """set -eu
if ! command -v nft >/dev/null; then
  apt-get -q update
  DEBIAN_FRONTEND=noninteractive apt-get -q install -y --no-install-recommends nftables
fi
nft --version
python3 --version
systemctl mask apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service
touch /etc/cloud/cloud-init.disabled
sync
"""


class NoAnswer(Exception):
    """A machine that did not answer in time."""


def pin(release, text):
    """The address and the checksum of the image of a release, from range/machines.toml."""
    data = tomllib.loads(text)
    for machine in data["machine"]:
        if machine["distribution"].replace(" ", "-") == release:
            image = data["image"][machine["image"]]
            return image["url"], image["sha256"]
    raise SystemExit(f"machines.py: range/machines.toml has no machine of {release}")


def options(line):
    """The options of the kernel without the ones that the boot loader adds for itself."""
    return " ".join(word for word in line.split() if not word.startswith(("BOOT_IMAGE=", "initrd=")))


def run(*command, **more):
    return subprocess.run([str(word) for word in command], check=True, **more)


class Machine:
    """One QEMU process with the devices of range/up.sh, without its firmware, its second disk and its agent."""

    def __init__(self, folder, name, port, disk, direct, seed=None):
        self.folder, self.name, self.port = folder, name, port
        self.console = folder / f"{name}.console"
        self.log = folder / f"{name}.qemu.log"
        self.console.unlink(missing_ok=True)
        cpu = "host" if ACCEL == "kvm" else "max"
        command = f"qemu-system-x86_64 -name {name} -machine q35 -accel {ACCEL} -cpu {cpu} -m 1024 -smp 1".split()
        command += ["-display", "none", "-monitor", "none", "-serial", f"file:{self.console}"]
        command += ["-drive", f"if=virtio,format=qcow2,file={disk}"]
        if seed:
            command += ["-drive", f"if=virtio,format=raw,file={seed}"]
        # A fixed place on the bus, so that the network interface keeps its name without the seed.
        command += ["-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{port}-:22"]
        command += ["-device", "virtio-net-pci,netdev=net0,mac=52:54:00:12:34:56,addr=0x10"]
        if direct:
            command += ["-kernel", folder / "vmlinuz", "-initrd", folder / "initrd"]
            command += ["-append", (folder / "cmdline").read_text()]
        with open(self.log, "wb") as log:
            self.started = time.monotonic()
            self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log)

    def ssh(self, command, limit=30, **more):
        return subprocess.run(
            ["ssh", "-F", "/dev/null", "-i", self.folder / "key", "-p", str(self.port)]
            # The key of the host is new in each run, and only this host reaches the port.
            + ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
            + ["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none"]
            + ["-o", f"ConnectTimeout={min(limit, 10)}", "root@127.0.0.1", command],
            timeout=limit,
            capture_output=True,
            **{"text": True, "stdin": subprocess.DEVNULL, **more},
        )

    def check(self, end, what):
        if self.process.poll() is not None:
            raise NoAnswer(f"{what}: QEMU ended with {self.process.returncode}: {tail(self.log)}")
        if time.monotonic() > end:
            raise NoAnswer(f"{what}: no answer")

    def banner(self, end, what):
        """Waits for the first bytes of sshd. QEMU takes a connection before the machine has a network, and tries it
        again only seconds later. So a new connection starts four times a second, beside the ones of the last 1.5 s. Both
        times grow with the wait. Else the connections alone can keep the sshd of a slow machine busy for ever."""
        began = time.monotonic()
        with selectors.DefaultSelector() as waiting:
            tried = {}
            try:
                while True:
                    self.check(end, what)
                    client = socket.socket()
                    client.setblocking(False)
                    client.connect_ex(("127.0.0.1", self.port))
                    tried[client] = time.monotonic()
                    waiting.register(client, selectors.EVENT_READ)
                    life = max(1.5, (time.monotonic() - began) / 10)
                    next_try = time.monotonic() + life / 6
                    while (left := next_try - time.monotonic()) > 0:
                        for key, _ in waiting.select(left):
                            try:
                                if key.fileobj.recv(4) == b"SSH-":
                                    return time.monotonic()
                            except OSError:
                                pass
                            waiting.unregister(key.fileobj)
                            tried.pop(key.fileobj)
                            key.fileobj.close()
                    for old in [each for each, since in tried.items() if time.monotonic() - since > life]:
                        waiting.unregister(old)
                        tried.pop(old)
                        old.close()
            finally:
                for client in tried:
                    client.close()

    def answer(self, command, good, end, what, limit=30):
        """Repeats a command until its output is good, and gives the output and the time."""
        while True:
            self.check(end, what)
            try:
                left = max(1, min(limit, end - time.monotonic()))
                text = self.ssh(command, left).stdout.strip()
                if good(text):
                    return text, time.monotonic()
            except subprocess.TimeoutExpired:
                pass
            time.sleep(0.2)

    def boot_id(self, end, what, old=""):
        good = lambda text: re.fullmatch(r"[0-9a-f-]{36}", text) and text != old
        return self.answer(f"cat {BOOT_ID}", good, end, what, 10)

    def kill(self):
        self.process.kill()
        self.process.wait()


def tail(path, count=1000):
    try:
        return path.read_bytes()[-count:].decode(errors="replace")
    except OSError:
        return ""


def record(folder, **values):
    line = json.dumps(values)
    print(line, flush=True)
    with open(folder / "records.jsonl", "a", encoding="utf-8") as out:
        out.write(line + "\n")


def host():
    version = run("qemu-system-x86_64", "--version", capture_output=True, text=True).stdout.splitlines()[0]
    return {"processors": len(os.sched_getaffinity(0)), "accel": ACCEL, "qemu": version}


def clone(folder, name):
    disk = folder / f"{name}.qcow2"
    disk.unlink(missing_ok=True)
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", folder / "ready.qcow2", disk)
    return disk


def prepare(release, folder):
    """The setup boots with the boot loader of the image. Its last act copies the kernel, the initrd and the options of
    the kernel out of the machine."""
    folder.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    url, checksum = pin(release, (HERE.parents[1] / "range/machines.toml").read_text())
    base = folder / "base.qcow2"
    if not base.exists():
        part = folder / "base.part"
        run("curl", "-fsSL", "--proto", "=https", "--retry", "5", "--retry-all-errors", "-o", part, url)
        part.rename(base)
    with open(base, "rb") as image:
        if hashlib.file_digest(image, "sha256").hexdigest() != checksum:
            raise SystemExit(f"machines.py: the image of {release} has another checksum")
    downloaded = time.monotonic()
    (folder / "key").unlink(missing_ok=True)
    run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "experiment", "-f", folder / "key")
    (folder / "user-data").write_text(USER_DATA.format(key=(folder / "key.pub").read_text().strip()))
    (folder / "meta-data").write_text(f"instance-id: experiment-{release}\nlocal-hostname: {release}\n")
    seed = folder / "seed.img"
    seed.unlink(missing_ok=True)
    run("mkfs.vfat", "-n", "CIDATA", "-C", seed, "1024", stdout=subprocess.DEVNULL)
    run("mcopy", "-i", seed, folder / "user-data", folder / "meta-data", "::")
    ready = folder / "ready.qcow2"
    ready.unlink(missing_ok=True)
    run("qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", base, ready, "8G")
    machine = Machine(folder, "prepare", PORT, ready, direct=False, seed=seed)
    try:
        machine.boot_id(time.monotonic() + 3 * WAIT, "the setup")
        # The status is 2 when a part of cloud-init gave a warning.
        done = machine.ssh("cloud-init status --wait", 3 * WAIT)
        print(done.stdout.strip(), flush=True)
        done = machine.ssh(SEAL, 5 * WAIT)
        print(done.stdout + done.stderr, flush=True)
        if done.returncode != 0:
            raise SystemExit(f"machines.py: the setup of {release} failed with {done.returncode}")
        for name, source in (("vmlinuz", "/boot/vmlinuz-$(uname -r)"), ("initrd", "/boot/initrd.img-$(uname -r)")):
            data = machine.ssh(f'cat "{source}"', WAIT, text=False).stdout
            if len(data) < 1_000_000:
                raise SystemExit(f"machines.py: the {name} of {release} has only {len(data)} bytes")
            (folder / name).write_bytes(data)
        (folder / "cmdline").write_text(options(machine.ssh("cat /proc/cmdline").stdout))
        machine.ssh("systemctl poweroff")
        machine.process.wait(timeout=WAIT)
    except (NoAnswer, subprocess.TimeoutExpired) as error:
        print(tail(machine.console, 5000), flush=True)
        raise SystemExit(f"machines.py: the setup of {release}: {error}") from error
    finally:
        machine.kill()
    record(
        folder,
        experiment="prepare",
        release=release,
        download=round(downloaded - started, 1),
        setup=round(time.monotonic() - downloaded, 1),
        mib=ready.stat().st_blocks // 2048,
        cmdline=(folder / "cmdline").read_text(),
        **host(),
    )


def monitor(release, folder):
    """The machine boots with the boot loader of the image, so that this experiment needs no direct kernel boot."""
    machine = Machine(folder, "monitor", PORT, clone(folder, "monitor"), direct=False)
    try:
        machine.boot_id(time.monotonic() + WAIT, "the machine of monitor.py")
        with open(HERE / "monitor.py", encoding="utf-8") as script:
            command = ["ssh", "-F", "/dev/null", "-i", folder / "key", "-p", str(PORT), "-o", "BatchMode=yes"]
            command += ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR"]
            command += ["-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "root@127.0.0.1", "python3 -I -"]
            with subprocess.Popen(command, stdin=script, stdout=subprocess.PIPE, text=True) as process:
                for line in process.stdout:
                    record(folder, **{**json.loads(line), "release": release})
        if process.returncode != 0:
            raise SystemExit(f"machines.py: monitor.py exited with {process.returncode}")
    except NoAnswer as error:
        print(tail(machine.console, 5000), flush=True)
        raise SystemExit(f"machines.py: {error}") from error
    finally:
        machine.kill()


def start(machine, values):
    """From the start of QEMU to sshd, and to the end of the boot."""
    end = machine.started + WAIT
    values["ssh"] = round(machine.banner(end, "start") - machine.started, 2)
    ended = lambda text: text in ("running", "degraded", "maintenance")
    values["state"], now = machine.answer("systemctl is-system-running --wait", ended, end, "running", WAIT)
    values["running"] = round(now - machine.started, 2)
    if values["state"] != "running":
        values["failed"] = " ".join(machine.ssh("systemctl --failed --plain --no-legend | cut -d' ' -f1").stdout.split())


def restart(machine, values):
    """From the order to a login in the next boot."""
    old, _ = machine.boot_id(time.monotonic() + WAIT, "before the restart")
    ordered = time.monotonic()
    try:
        machine.ssh("systemctl reboot")
    except subprocess.TimeoutExpired:
        pass
    _, now = machine.boot_id(ordered + WAIT, "restart", old)
    values["restart"] = round(now - ordered, 2)


def boots(release, folder, rounds=10, minutes=20):
    end = time.monotonic() + minutes * 60
    record(folder, experiment="boots", release=release, rounds=rounds, wait=WAIT, **host())
    # The sizes take turns, so that a cut leaves some rounds of each.
    for number in range(1, rounds + 1):
        for at_once in AT_ONCE:
            if time.monotonic() > end:
                print("machines.py: the time is over, so the other rounds do not run", flush=True)
                return
            names = [f"m{index}" for index in range(at_once)]
            disks = [clone(folder, name) for name in names]
            machines = [
                Machine(folder, name, PORT + 1 + index, disk, direct=True)
                for index, (name, disk) in enumerate(zip(names, disks))
            ]
            values = [{} for _ in machines]
            try:
                with concurrent.futures.ThreadPoolExecutor(at_once) as pool:
                    for step in (start, restart):
                        # A machine that failed in the first step has no second one.
                        going = [n for n in range(at_once) if "error" not in values[n]]
                        list(pool.map(lambda n: attempt(step, machines[n], values[n]), going))
            finally:
                for machine in machines:
                    machine.kill()
            for index, value in enumerate(values):
                if "error" in value:
                    print(f"--- the console of machine {index}:\n{tail(machines[index].console, 3000)}", flush=True)
                record(
                    folder, experiment="boot", release=release, at_once=at_once, round=number, machine=index, **value
                )


def attempt(step, machine, values):
    """What the step measured before an error stays."""
    try:
        step(machine, values)
    except (NoAnswer, subprocess.SubprocessError, OSError) as error:
        values["error"] = f"{step.__name__}: {error}"[:500]


if __name__ == "__main__":
    action = {"prepare": prepare, "monitor": monitor, "boots": boots}[sys.argv[1]]
    action(sys.argv[2], pathlib.Path(sys.argv[3]).resolve(), *map(int, sys.argv[4:]))
