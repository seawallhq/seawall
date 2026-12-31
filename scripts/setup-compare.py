#!/usr/bin/env python3
"""Temporary: compares range machines of two setups. .github/workflows/setup-compare.yml runs it. Do not merge it.

    setup-compare.py phase <label> <distribution> [--tree <folder>] [--variant <name>] [--prepared]
        starts the machines of the distribution with range/up.sh of <folder>, reads their state through the guest
        agent into $SEAWALL_COMPARE_DIR/<label>/<machine>.json, and stops them. With --variant, only the planted
        machine starts, with the plant script of the variant in place of its own.
    setup-compare.py compare <distribution> [--without-old] [<variant>...]
        compares old with new, new with prepared, and old-<variant> with new-<variant>. With --without-old, it compares
        only new with prepared. It writes the report to $SEAWALL_COMPARE_DIR/report.md and to the job summary, and exits
        1 when a difference is left.
    setup-compare.py self-test
"""

import base64
import difflib
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
MACHINES = {"debian-13": "debian", "debian-12": "debian12", "ubuntu-24.04": "ubuntu", "ubuntu-22.04": "ubuntu2204"}
ROLES = ("planted", "clean", "default")

# ----------------------------------------------------------------------------------------------------------------
# What may differ. Each rule changes the lines of a section on both sides before the comparison: (section, pattern,
# replacement, reason). None as the replacement drops the line.

LISTCHANGES = ("the package apt-listchanges 4.8 has a timer that runs at each full hour. Its service makes the database once and "
               "then disables and stops the timer, so its state depends on whether a full hour passed since the install")
RULES = [
    ("units", r"^\S+\.device .*", None, "udev makes these units from the devices, and no package or plant does"),
    ("units", r"^(session-\w+\.scope|user@\d+\.service|user-\d+\.slice|user-runtime-dir@\d+\.service|"
     r"run-(user|credentials)-\S+\.mount) .*", None, "a login or a start of a service makes them for its time"),
    ("unit_files", r"^(session-\w+\.scope|user@\d+\.service|user-\d+\.slice|user-runtime-dir@\d+\.service|"
     r"run-(user|credentials)-\S+\.mount) .*", None, "a login or a start of a service makes them for its time"),
    ("units", r"^((?:systemd-(?:timedated|hostnamed|localed)|packagekit|fwupd)\.service \S+ \S+) "
     r"(?:active|inactive|activating|deactivating) \S+ ", r"\1 <on demand> ",
     "D-Bus starts these few when a program asks, and they stop when idle. A failure counts"),
    ("units", r"^seawall-[a-z-]+@\S+\.service .*", None, "one instance for each call of the helper"),
    ("units", r"^(\S+ timed-oneshot \S+) (?!failed)\S+ \S+ (.*)", r"\1 \2",
     "a timer starts this program at a random moment and it ends by itself, so only a failure counts"),
    ("units", r"^(apt-listchanges\.timer - loaded) (?:active waiting enabled|inactive dead disabled)$",
     r"\1 <until a full hour>", LISTCHANGES),
    ("units", r"^(apt-listchanges\.service) (?:oneshot loaded inactive dead|timed-oneshot loaded) static$",
     r"\1 <until a full hour>", LISTCHANGES),
    ("unit_files", r"^(apt-listchanges\.timer) (?:enabled|disabled)$", r"\1 <until a full hour>", LISTCHANGES),
    ("etc", r"^/etc/systemd/system/timers\.target\.wants/apt-listchanges\.timer root:root 0777 link "
     r"/usr/lib/systemd/system/apt-listchanges\.timer$", None, LISTCHANGES),
    ("units", r"^(seawall-range-restart\.service simple loaded) \S+ \S+ ", r"\1 <restarts> ",
     "the plant of service-restart-loop starts and fails each second"),
    ("facts", r"^(active_units: seawall-range-restart\.service simple) .*", r"\1 <restarts>",
     "the plant of service-restart-loop starts and fails each second, and the last number counts it"),
    ("facts", r"^active_units: (?:(?:systemd-(?:timedated|hostnamed|localed)|packagekit|fwupd)|user@\d+)\.service "
     r"(?!.*\bfailed\b).*", None, "D-Bus or a login starts them for a time. A failure counts, and units has their state"),
    ("etc", r"^(/etc/fwupd/fwupd\.conf \S+) (?:0644|0640) ", r"\1 <0644 or 0640> ",
     "fwupd sets the mode from 0644 to 0640 when it starts (crates/range-test/README.md)"),
    ("sysctl", r"^fs\.(dentry-state|file-nr|inode-nr|inode-state|aio-nr|quota\.\w+) = .*", None, "counters"),
    ("sysctl", r"^(kernel\.(ns_last_pid|pty\.nr|random\.entropy_avail)|net\.netfilter\.nf_conntrack_count) = .*",
     None, "counters"),
    ("sysctl", r"^(kernel\.random\.(boot_id|uuid)|net\.core\.netdev_rss_key|net\.ipv4\.tcp_fastopen_key) = .*",
     None, "random at each boot or read"),
    ("sysctl", r"^kernel\.perf_event_max_sample_rate = .*", None, "the kernel lowers it under load"),
    ("sysctl", r"^net\.ipv4\.(tcp_mem|udp_mem) = .*", None, "the kernel computes them from the free memory at boot"),
    ("sysctl", r"^(fs\.nfs\.nsm_local_state) = [03]$", r"\1 = <0 or 3>",
     "sm-notify and rpc.statd write the number 3 only when the module lockd is there at that moment"),
    ("var_log", r"^-rw-r----- root:adm /var/log/(cron|mail|user)\.log$", None,
     "rsyslog makes the file at the first message of its kind, and a package can start before or after rsyslog"),
    ("var_log", r"^-rw-r--r-- root:root /var/log/landscape/sysinfo\.log$", None,
     "landscape-sysinfo makes the file, and its wrapper runs it only when the load is below the number of processors"),
    ("mounts", r"^/run/(credentials|user)/\S+ .*", None, "a login or a start of a service makes them for its time"),
    ("mounts", r"\b(fd|pgrp|pipe_ino)=\d+", r"\1=<n>", "numbers of the running automount"),
    ("mounts", r"/dev/loop\d+", "/dev/loop<n>", "snapd takes the next free number"),
    ("sockets", r"^(\S+ \S+):(3276[89]|327[7-9]\d|32[89]\d\d|3[3-9]\d{3}|[45]\d{4}|6[0-5]\d{3}) ", r"\1:<random> ",
     "the kernel gives a random port from 32768 up"),
    ("sockets", r"^(\S+ \S+):(5[1-9]\d|[6-9]\d\d|10[01]\d|102[0-3]) (rpc\S*|yp\S*)$", r"\1:<random> \3",
     "the RPC programs take a random port from 512 to 1023, and rpcbind names it"),
    ("facts", r"^(listening_ports: (?:tcp|udp)) (5[1-9]\d|[6-9]\d\d|10[01]\d|102[0-3]) (.* (?:rpc|yp|nfs)\S+ .*)$",
     r"\1 <random> \3", "the RPC programs take a random port from 512 to 1023, and rpcbind names it"),
    ("facts", r"^(listening_ports: (?:tcp|udp)) (3276[89]|327[7-9]\d|32[89]\d\d|3[3-9]\d{3}|[45]\d{4}|6[0-5]\d{3}) ",
     r"\1 <random> ", "the kernel gives a random port from 32768 up"),
    ("facts", r"^(accounts: \S+) [1-9]\d\d (?:10[1-9]|1[1-9]\d|[2-9]\d\d) ", r"\1 <system> <system> ",
     "an account of a package gets the next free number, in the order of the installs"),
    ("facts", r"^(accounts: \S+) [1-9]\d\d ", r"\1 <system> ",
     "an account of a package gets the next free number, in the order of the installs"),
    ("facts", r"^(groups: \S+) (?:10[1-9]|1[1-9]\d|[2-9]\d\d) ", r"\1 <system> ",
     "a group of a package gets the next free number, in the order of the installs"),
    ("var_log", r"\b[0-9a-f]{32}\b", "<machine-id>", "the id of the machine"),
    ("var_log", r"^\S+ \S+ /var/log/journal/<machine-id>/(system|user-\d+)@\S+$", None,
     "journald closes a file at a random moment"),
    ("facts", r"\b[0-9a-f]{32}\b", "<machine-id>", "the id of the machine"),
    ("facts", r"^glob_meta journal_files: \S+/(system|user-\d+)@\S+ .*", None,
     "journald closes a file at a random moment"),
]

# Numbers that follow the free memory at the boot, which differs by some pages from boot to boot. Both machines must have
# the line, and only a distance that 512 KiB of memory explains is the same: (section, start of the line, number,
# largest distance, reason).
PAGES = "the kernel computes it from the free memory at boot, which differs by some pages. The distance is at most %d"
NEAR = [
    ("sysctl", r"^(kernel\.threads-max) = ", r"= (\d{4,})$", 4, PAGES % 4),
    ("sysctl", r"^(user\.max_\w+_namespaces) = ", r"= (\d{4,})$", 2, PAGES % 2),
    ("sysctl", r"^(vm\.user_reserve_kbytes) = ", r"= (\d{4,})$", 16, PAGES % 16),
    ("mounts", r"^(/dev) \S+ devtmpfs ", r"\bsize=(\d+)k\b", 256, PAGES % 256),
    ("mounts", r"^(/dev) \S+ devtmpfs ", r"\bnr_inodes=(\d+)\b", 64, PAGES % 64),
]

# How much memory the kernel counts at boot. On Debian 12, efi_free_boot_services() of Linux 6.1 gives the regions of the
# firmware back late. memblock_free_late() then counts each page as memory, also a page that it does not free, and it
# leaves out a region that something else reserved at that boot. So two boots of one machine can count a region of the
# firmware or not. The first numbers that the kernel computes from the count, before any program runs, are these.
COUNTED = ("Linux 6.1 counts a region of the EFI firmware as memory at one boot and not at another. It computes threads-max, "
           "the limits of the namespaces and the size of /dev from the count, before any program runs. They are the same "
           "only when on both machines all of them follow from one count, vm.user_reserve_kbytes shows the same free "
           "memory, and threads-max differs by at most 104, which is 13 MiB")
COUNTED_LIMIT = 104
TMP_SIZE = ("the kernel shows size= of a tmpfs with size=50% only when the number of memory pages is odd. The size goes out only "
            "when it is that half of MemTotal, rounded up")
SPACES = re.compile(r"^(user\.max_\w+_namespaces) = (\d+)$")
DEV = re.compile(r"^(/dev \S+ devtmpfs \S*\bsize=)(\d+)(k,nr_inodes=)(\d+)\b")

# What only the old setup of a variant may have. A line of the new setup never gets these rules.
RESTARTED = ("the old scripts install ufw after the drop-ins of rsyslog, and dpkg then restarts rsyslog with the settings of "
             "the plants. The new scripts install it before them, as range/README.md wants")
OLD_VARIANT = [
    ("sockets", r"^tcp 127\.0\.0\.1:10514 rsyslogd$", None, RESTARTED),
    ("facts", r"^listening_ports: tcp 10514 local rsyslog\.service no$", None, RESTARTED),
    ("var_log", r"^-rw-r--r-- root:adm /var/log/(cron|mail|user)\.log$", None, RESTARTED),
]

# The old scripts of a variant on Debian 12 stop at this line of their provision.sh, so the comparison takes it out.
LOG_CHECK = "  check_log /dev/log\n"
LOG_CHECK_REASON = (
    "On Debian 12, the old scripts of the variants ran without the check of /dev/log. Their late install of ufw restarts "
    "rsyslog, which then takes /dev/log from journald, so the check fails. The new scripts ran with the check.")

# The differences between a prepared disk and a full setup that range/README.md, "Prepared disks", names. The report
# prints their lines under a heading of their own, for a person to judge, and they do not fail the job.
CRASHKERNEL = "the crashkernel memory of kdump is in effect only after a boot, so the machine has less memory"
KNOWN = [
    ("sysctl", r"^(kernel\.threads-max|user\.max_(?!user_namespaces)\w+|fs\.(?:epoll|inotify)\.max_user_watches|"
     r"vm\.(?:min_free|user_reserve|admin_reserve)_kbytes) = .*", r"\1 = <memory>", CRASHKERNEL),
    ("mounts", r"\b(size|nr_inodes)=\d+k?", r"\1=<memory>", CRASHKERNEL),
    ("units", r"^(kdump-\S+\.service \S+ \S+) (?:active|inactive) \S+ ", r"\1 <crashkernel> ",
     "kdump finds the crashkernel memory only after a boot. A failure counts"),
]
# These are known only when one of the two machines lacks the path. Another owner or mode of it is not known.
JOURNAL = "the journal starts at this boot, with the settings of journald that a full setup has only written"
KNOWN_ONE_SIDED = [
    ("var_log", r"^\S+ \S+ (/var/log/journal/<machine-id>(?:/(?:system|user-\d+)\.journal)?)$", JOURNAL),
    ("facts", r"^glob_meta journal_(?:dirs|files): "
     r"(/(?:run|var)/log/journal(?:/<machine-id>(?:/(?:system|user-\d+)\.journal)?)?) ", JOURNAL),
]
KNOWN_UNSEEN = ("The README also names the uptime, the hash of the random password of slapd, the engine id of snmpd and "
                "the initiator name of iSCSI. This comparison does not read them.")

# The files below /etc whose content no comparison can use. Their owner and mode still count.
RANDOM_FILES = [
    (r"ssh/ssh_host_(rsa|ecdsa|ed25519)_key(\.pub)?", "the host key of the run"),
    (r"seawall-target/(login/.*/authorized_keys|approvers)", "the keys of the run"),
    (r"machine-id", "random"),
    (r"ssl/(certs/ssl-cert-snakeoil\.pem|private/ssl-cert-snakeoil\.key)", "a key made on the machine"),
    (r"bind/rndc\.key", "a key made on the machine"),
    (r"(iscsi/initiatorname\.iscsi|nvme/host(id|nqn))", "a name made on the machine"),
    (r"(passwd|group|shadow|gshadow|subuid|subgid)-", "the copy from before the last change, so it depends on the order"),
    (r"aliases\.(db|lmdb)", "a database with the time of its creation. /etc/aliases, its source, is compared"),
    (r"ld\.so\.cache", "made from the libraries, whose packages are compared"),
    (r"\.updated", "the time of the last boot"),
]
LINE_FILES = [
    (r"sudoers\.d/90-cloud-init-users", r"^# Created by cloud-init", "the time of the first boot"),
    (r"cups/.*", r"^# Written by cupsd", "the time of the write"),
    (r"ldap/slapd\.d/.*", r"^(# CRC32|entryUUID|entryCSN|createTimestamp|modifyTimestamp|contextCSN|olcRootPW)",
     "the times, the random ids and the random password of slapd"),
]
ACCOUNT_FILES = ("passwd", "group", "shadow", "gshadow", "subuid", "subgid")
ACCOUNT_REASON = ("in passwd, group, shadow and gshadow: the order of the entries, the numbers from 100 to 999 of the "
                  "accounts of packages, salted hashes and the day of a password change of today. Owners are compared "
                  "by name")

# ----------------------------------------------------------------------------------------------------------------
# The guest agent, as in crates/range-test/src/agent.rs.


class Agent:
    def __init__(self, path):
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(120)
        self.socket.connect(str(path))
        self.file = self.socket.makefile("rb")
        number = time.time_ns() % 1_000_000_000
        self.send("guest-sync", {"id": number})
        while True:
            try:
                if json.loads(self.line()).get("return") == number:
                    return
            except (ValueError, AttributeError):
                pass  # What an earlier client left.

    def send(self, execute, arguments):
        self.socket.sendall(json.dumps({"execute": execute, "arguments": arguments}).encode() + b"\n")

    def line(self):
        line = self.file.readline()
        if not line:
            raise RuntimeError("the guest agent closed the connection")
        return line

    def call(self, execute, arguments):
        self.send(execute, arguments)
        answer = json.loads(self.line())
        if "return" not in answer:
            raise RuntimeError(f"the guest agent answered {answer}")
        return answer["return"]

    def run(self, script, stdin=b"", limit=600):
        """The standard output of a shell script that root runs on the machine. It must exit 0."""
        script = "export LC_ALL=C PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n" + script
        arguments = {"path": "/bin/sh", "arg": ["-c", script], "capture-output": True}
        if stdin:
            arguments["input-data"] = base64.b64encode(stdin).decode()
        pid = self.call("guest-exec", arguments)["pid"]
        end = time.monotonic() + limit
        while not (status := self.call("guest-exec-status", {"pid": pid}))["exited"]:
            if time.monotonic() > end:
                raise RuntimeError(f"a script did not end in {limit} seconds: {script}")
            time.sleep(0.3)
        if status.get("out-truncated") or status.get("exitcode") != 0:
            error = base64.b64decode(status.get("err-data", "")).decode(errors="replace")
            raise RuntimeError(f"a script failed, exit {status.get('exitcode')}: {script}\n{error}")
        return base64.b64decode(status.get("out-data", ""))


# ----------------------------------------------------------------------------------------------------------------
# The state of a machine. Each section has a script, the least number of lines, and whether the order counts.

SETTLE = """
n=0
while [ "$n" -lt 90 ]; do
  jobs=$(systemctl list-jobs --no-legend --no-pager)
  [ -n "$jobs" ] || break
  n=$((n + 1))
  sleep 2
done
printf '%s\n' "${jobs:-no job}" | awk '{ print $2, $3, $4 }'
"""
SECTIONS = {
    "jobs": (SETTLE, 1, False),
    "packages": ("dpkg-query -W -f '${db:Status-Abbrev} ${Package}:${Architecture} ${Version}\\n'", 100, False),
    "holds": ("apt-mark showhold", 0, False),
    "unit_files": ("systemctl list-unit-files --no-legend --no-pager | awk '{ print $1, $2 }'", 100, False),
    "failed": ("systemctl list-units --failed --plain --no-legend --no-pager | awk '{ print $1, $2, $3, $4 }'", 0, False),
    "sockets": ("ss -Hlntup", 1, False),
    "audit": ("if command -v auditctl >/dev/null; then auditctl -l; else echo 'no auditctl'; fi", 1, True),
    "sysctl": ("sysctl -a 2>/dev/null || true", 300, False),
    "mounts": ("findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS", 10, False),
    "var_log": ("find /var/log -printf '%M %u:%g %p\\n'", 5, False),
}
# Not compared. The first line is needed for the size of /tmp, and the others show what the kernel did with the memory.
MEMORY = """
awk '$1 == "MemTotal:" { print $1, $2 }' /proc/meminfo
journalctl -k -b -o cat --no-pager | grep -E '^(Linux version|Memory:|BIOS-e820|reserve setup_data|Freeing|efi: (mem|EFI|Remove))' || true
"""
UNITS = """
units=$({
  systemctl list-unit-files --no-legend --no-pager
  systemctl list-units --all --plain --no-legend --no-pager
} | awk '{ print $1 }' | grep -v '@\\.' | sort -u)
systemctl show --no-pager -p Id,Type,LoadState,ActiveState,SubState,UnitFileState,TriggeredBy -- $units
"""
ETC = "tar -C / -czf - etc"


def unit_lines(text):
    """A line of each unit: name, kind, load state, active state, sub state and enabled state."""
    lines = set()
    for block in text.split("\n\n"):
        unit = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        # systemd forgets a missing unit that nothing asks for at the moment.
        if not unit.get("Id") or unit.get("LoadState") == "not-found":
            continue
        timed = unit.get("Type") == "oneshot" and ".timer" in unit.get("TriggeredBy", "")
        lines.add(" ".join([unit["Id"], "timed-oneshot" if timed else unit.get("Type") or "-", unit["LoadState"],
                            unit["ActiveState"], unit["SubState"], unit.get("UnitFileState") or "-"]))
    return sorted(lines)


def socket_lines(text):
    """A line of each socket: protocol, address and the names of the programs."""
    lines = set()
    for line in text.splitlines():
        words = line.split()
        lines.add(" ".join([words[0], words[4], ",".join(sorted(set(re.findall(r'\("([^"]+)",pid=', line)))) or "-"]))
    return sorted(lines)


def fact_requests(plants):
    """Each fact of a value of range/plants.toml, with its argument. A machine reads those of every distribution."""
    wanted = set()
    for plant in tomllib.loads(plants)["plant"]:
        for value in plant.get("values", []):
            wanted.add(f"{value['fact']} {value.get('argument', '')}".strip())
    return sorted(wanted)


def batch_lines(requests, output):
    """The lines of the answer of "inspect batch"."""
    lines, at = [], 0
    for number, request in enumerate(requests, 1):
        end = output.index(b"\n", at)
        mark, index, status, length = output[at:end].decode().split()
        if (mark, index) != ("#seawall", str(number)) or status == "skipped":
            raise RuntimeError(f"inspect batch answered {output[at:end]!r} to {request}")
        entry = output[end + 1 : end + 1 + int(length)].decode(errors="replace")
        at = end + 2 + int(length)
        note = "" if status == "0" else f"exit {status} "
        rows = [f"{request}: {note}{row}" for row in entry.split("\n")]
        lines += sorted(rows) if request in ("accounts", "groups") else rows
    return lines


def account_text(name, text, names, today):
    """The entries of an account file without what the order of the installs changes."""
    rows = []
    for row in text.splitlines():
        words = row.split(":")
        if name in ("passwd", "group") and len(words) > 3:
            for at, kind in ((2, "uid"), (3, "gid")) if name == "passwd" else ((2, "gid"),):
                if words[at].isdigit() and (100 if kind == "uid" else 101) <= int(words[at]) <= 999:
                    # A number without a name stays, because it is a plant.
                    words[at] = names[kind].get(int(words[at]), words[at]) if at == 3 else "<system>"
        if name == "shadow" and len(words) > 2:
            words[1] = re.sub(r"^(!*)\$.*", r"\1<hash>", words[1])
            if words[2].isdigit() and today - 2 <= int(words[2]) <= today + 1:
                words[2] = "<today>"
        rows.append(":".join(words))
    return "\n".join(sorted(rows)) + "\n"


def etc_state(archive, today):
    """The listing of /etc, and the lines of the files that every account can read."""
    listing, texts = [], {}
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        members = tar.getmembers()

        def read(name):
            return tar.extractfile(name).read().decode(errors="replace")

        names = {"uid": {}, "gid": {}}
        for kind, name in (("uid", "etc/passwd"), ("gid", "etc/group")):
            for row in read(name).splitlines():
                words = row.split(":")
                if len(words) > 2 and words[2].isdigit():
                    names[kind].setdefault(int(words[2]), words[0])
        for member in members:
            path = member.name.removeprefix("etc").removeprefix("/")
            owner = f"{names['uid'].get(member.uid, member.uid)}:{names['gid'].get(member.gid, member.gid)}"
            head = f"/etc/{path} {owner} {member.mode:04o}"
            if member.issym():
                listing.append(f"{head} link {member.linkname}")
                continue
            if not (member.isreg() or member.islnk()):
                listing.append(f"{head} {'folder' if member.isdir() else 'special'}")
                continue
            if any(re.fullmatch(pattern, path) for pattern, _ in RANDOM_FILES):
                listing.append(f"{head} file <not compared>")
                continue
            data = tar.extractfile(member).read()
            for pattern, line, _ in LINE_FILES:
                if re.fullmatch(pattern, path):
                    data = b"".join(row for row in data.splitlines(True) if not re.match(line.encode(), row))
            if path in ACCOUNT_FILES:
                data = account_text(path, data.decode(errors="replace"), names, today).encode()
            listing.append(f"{head} file {hashlib.sha256(data).hexdigest()}")
            if member.mode & 0o004 and len(data) < 200_000 and b"\0" not in data:
                texts[f"/etc/{path}"] = data.decode(errors="replace").splitlines()
    return sorted(listing), texts


def collect(agent, plants):
    state = {}
    for name, (script, least, ordered) in SECTIONS.items():
        text = agent.run(script).decode(errors="replace")
        lines = socket_lines(text) if name == "sockets" else text.splitlines()
        if len(lines) < least:
            raise RuntimeError(f"the section {name} has only {len(lines)} lines")
        state[name] = lines if ordered else sorted(lines)
    state["units"] = unit_lines(agent.run(UNITS).decode(errors="replace"))
    if len(state["units"]) < 100:
        raise RuntimeError(f"the section units has only {len(state['units'])} lines")
    requests = fact_requests(plants)
    state["facts"] = []
    # The entries of a batch have 120 seconds together.
    for at in range(0, len(requests), 60):
        part = requests[at : at + 60]
        output = agent.run("/usr/local/sbin/seawall-helper inspect batch", "\n".join(part).encode() + b"\n")
        state["facts"] += batch_lines(part, output)
    state["memory"] = agent.run(MEMORY).decode(errors="replace").splitlines()
    if not state["memory"] or not re.fullmatch(r"MemTotal: \d+", state["memory"][0]):
        raise RuntimeError(f"/proc/meminfo has no MemTotal: {state['memory'][:1]}")
    archive = agent.run(ETC)
    state["etc"], state["texts"] = etc_state(archive, int(time.time() // 86400))
    return state


# ----------------------------------------------------------------------------------------------------------------
# The phases.


def folder():
    return Path(os.environ["SEAWALL_COMPARE_DIR"])


def drop_log_check(text):
    if text.count(LOG_CHECK) != 1:
        raise SystemExit("setup-compare.py: the old provision.sh does not have the check of /dev/log once")
    return text.replace(LOG_CHECK, "")


def phase(label, distribution, tree=REPO, variant="", prepared=False):
    tree = Path(tree)
    out = folder() / label
    out.mkdir(parents=True)
    plants = tree / "crates/library-tool/tests/expected"
    options = ["--distribution", distribution]
    wanted = [f"{MACHINES[distribution]}-{role}" for role in ROLES]
    if variant:
        wanted = wanted[:1]
        options.append("--planted")
        plants = out / "plants"
        shutil.copytree(tree / "crates/library-tool/tests/expected", plants)
        shutil.copy(plants / f"{wanted[0]}.{variant}.sh", plants / f"{wanted[0]}.sh")
    environment = os.environ | {
        "SEAWALL_RANGE_PLANTS": str(plants),
        "SEAWALL_RANGE_PREPARED": "require" if prepared else "false",
    }
    run = Path(os.environ["SEAWALL_RANGE_DIR"]) / "run"
    # A step that reached its time limit can leave its machines.
    subprocess.run([tree / "range/down.sh"], check=True)
    provision = tree / "range/provision.sh"
    whole = provision.read_text()
    try:
        if variant and distribution == "debian-12" and tree.resolve() != REPO:
            provision.write_text(drop_log_check(whole))
            print(f"setup-compare.py: {label}: {LOG_CHECK_REASON}", flush=True)
        with open(out / "up.log", "w") as log:
            up = subprocess.Popen([tree / "range/up.sh", *options], env=environment, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True)
            for line in up.stdout:
                print(line, end="", flush=True)
                log.write(line)
            if up.wait() != 0:
                raise SystemExit(f"setup-compare.py: up.sh of {label} failed")
        for machine in wanted:
            state = collect(Agent(run / f"{machine}.qga"), (REPO / "range/plants.toml").read_text())
            (out / f"{machine}.json").write_text(json.dumps(state))
            (out / f"{machine}.memory").write_text("\n".join(state["memory"]) + "\n")
            print(f"setup-compare.py: read {machine} of {label}: "
                  + ", ".join(f"{len(lines)} {name}" for name, lines in state.items()), flush=True)
    finally:
        provision.write_text(whole)
        subprocess.run([tree / "range/down.sh"], check=True)


# ----------------------------------------------------------------------------------------------------------------
# The comparison.


def rule_lines(section, lines, rules=RULES):
    for of, pattern, new, _ in rules:
        if of != section:
            continue
        if new is None:
            lines = [line for line in lines if not re.search(pattern, line)]
        else:
            lines = [re.sub(pattern, new, line) for line in lines]
    if section == "audit":
        return lines
    if section == "facts":
        # This fact is in the order of the ports, and the random ones have no number now.
        ports = [line for line in lines if line.startswith("listening_ports: ")]
        return [line for line in lines if line not in ports] + sorted(set(ports))
    # Two sockets on random ports are one line then.
    return sorted(set(lines))


def diff(before, after, context=0):
    return [line for line in difflib.unified_diff(before, after, lineterm="", n=context)
            if not line.startswith(("---", "+++", "@@"))]


def near(section, before, after):
    """The lines after, with the number of the line before where the two are near enough."""
    for of, key, number, limit, _ in NEAR:
        if of != section:
            continue
        ones, twos = ({}, {})
        for lines, found in ((before, ones), (after, twos)):
            for line in lines:
                if (start := re.search(key, line)) and (value := re.search(number, line)):
                    found.setdefault(start[1], []).append((line, value))
        for name in ones.keys() & twos.keys():
            if len(ones[name]) == len(twos[name]) == 1:
                (_, one), (line, two) = ones[name][0], twos[name][0]
                if abs(int(one[1]) - int(two[1])) <= limit:
                    same = line[:two.start(1)] + one[1] + line[two.end(1):]
                    after = [same if row == line else row for row in after]
    return after


def counted(state):
    """The threads-max, the free memory and the line of /dev, when all numbers of the kernel follow from one count."""
    values = dict(line.split(" = ", 1) for line in state["sysctl"] if " = " in line)
    dev = [match for line in state["mounts"] if (match := DEV.match(line))]
    try:
        threads, free = int(values["kernel.threads-max"]), int(values["vm.user_reserve_kbytes"])
    except (KeyError, ValueError):
        return None
    spaces = [int(match[2]) for line in state["sysctl"] if (match := SPACES.match(line))]
    # A thread needs 128 KiB of memory, and /dev gets half of the memory with an inode for each page of 4 KiB.
    if len(dev) != 1 or threads // 2 not in spaces or not 0 <= int(dev[0][2]) - threads * 64 < 64:
        return None
    return (threads, free, dev[0]) if int(dev[0][4]) == int(dev[0][2]) // 4 else None


def same_count(before, after):
    """The state after, with the numbers of the state before where COUNTED explains the difference."""
    one, two = counted(before), counted(after)
    if not one or not two or abs(one[0] - two[0]) > COUNTED_LIMIT or abs(one[1] - two[1]) > 16:
        return after
    lines = []
    for line in after["sysctl"]:
        if line == f"kernel.threads-max = {two[0]}":
            line = f"kernel.threads-max = {one[0]}"
        elif (match := SPACES.match(line)) and int(match[2]) == two[0] // 2:
            line = f"{match[1]} = {one[0] // 2}"
        lines.append(line)
    mounts = [DEV.sub(lambda match: f"{match[1]}{one[2][2]}{match[3]}{one[2][4]}", line) for line in after["mounts"]]
    return after | {"sysctl": lines, "mounts": mounts}


def tmp_size(state):
    """The lines of the mounts, without the size of /tmp that TMP_SIZE explains."""
    total = int(state["memory"][0].split()[1])

    def without(line):
        size = re.match(r"/tmp tmpfs tmpfs \S*,size=(\d+)k\b", line)
        return line.replace(f",size={size[1]}k", "", 1) if size and 2 * int(size[1]) == total + 4 else line

    return state | {"mounts": [without(line) for line in state["mounts"]]}


def split_known(section, before, after):
    """The differences that range/README.md does not name, and those that it names for a prepared disk."""
    every = diff(rule_lines(section, before), rule_lines(section, after))
    left = diff(rule_lines(section, before, RULES + KNOWN), rule_lines(section, after, RULES + KNOWN))
    for of, pattern, _ in KNOWN_ONE_SIDED:
        if of == section:
            paths = [(line[0], match[1]) for line in left if (match := re.search(pattern, line[1:]))]
            alone = {path for sign, path in paths if ({"-": "+", "+": "-"}[sign], path) not in paths}
            left = [line for line in left if not ((match := re.search(pattern, line[1:])) and match[1] in alone)]
    return left, [line for line in every if line not in left]


def machine_diff(kind, before, after):
    """The differences of two states and the known ones of a prepared disk: each has the section and its lines."""
    before, after = tmp_size(before), tmp_size(after)
    after = same_count(before, after)
    found, known = [], []
    for section in [*SECTIONS, "units", "facts", "etc"]:
        one, two = before[section], near(section, before[section], after[section])
        if kind == "variant":
            one = rule_lines(section, one, OLD_VARIANT)
        if kind == "prepared":
            lines, named = split_known(section, one, two)
        else:
            lines, named = diff(rule_lines(section, one), rule_lines(section, two)), []
        if lines:
            found.append((section, lines))
        if named:
            known.append((section, named))
    for path in sorted(before["texts"].keys() & after["texts"].keys()):
        lines = diff(before["texts"][path], after["texts"][path], 1)
        if lines:
            found.append((path, lines))
    return found, known


def blocks(found):
    return [row for name, lines in found
            for row in ("", f"{name}, {len(lines)} lines:", "", "~~~~diff", *lines, "~~~~")]


def times(label):
    log = folder() / label / "up.log"
    text = log.read_text() if log.exists() else ""
    return dict(re.findall(r"^up\.sh: (\S+) took (\d+) seconds", text, re.M))


def compare(distribution, variants, without_old=False):
    pairs = [("prepared", "new", "prepared", ROLES)]
    if without_old:
        assert not variants, "a variant is compared with the old setup"
    else:
        pairs.insert(0, ("", "old", "new", ROLES))
    pairs += [("variant", f"old-{variant}", f"new-{variant}", ROLES[:1]) for variant in variants]
    table = ["| Machine | Setups | Seconds | Result |", "| --- | --- | --- | --- |"]
    details, judge, failed = [], [], False
    for kind, one, two, roles in pairs:
        for role in roles:
            machine = f"{MACHINES[distribution]}-{role}"
            files = [folder() / label / f"{machine}.json" for label in (one, two)]
            missing = [str(file.relative_to(folder())) for file in files if not file.exists()]
            if missing:
                result = "no state: " + ", ".join(missing)
                failed = True
            else:
                found, known = machine_diff(kind, *(json.loads(file.read_text()) for file in files))
                failed = failed or bool(found)
                result = "different: " + ", ".join(name for name, _ in found) if found else "same"
                if found:
                    details += ["", f"### {machine}: {one} (-) and {two} (+)", *blocks(found)]
                if known:
                    result += "; known, to judge: " + ", ".join(name for name, _ in known)
                    judge += ["", f"### {machine}: {one} (-) and {two} (+), known", *blocks(known)]
            seconds = " and ".join(times(label).get(machine, "?") for label in (one, two))
            table.append(f"| {machine} | {one} and {two} | {seconds} | {result} |")
    judge = ["", "## Known differences of the prepared disks, for a person to judge", "",
             "range/README.md, \"Prepared disks\", names these. They do not fail the job.", "",
             *[f"*   {reason}" for reason in dict.fromkeys(
                 [rule[-1] for rule in KNOWN] + [rule[-1] for rule in KNOWN_ONE_SIDED])],
             "", KNOWN_UNSEEN, *(judge or ["", "No machine has one."])]
    allowed = ["", "<details><summary>What may differ</summary>", ""]
    allowed += [f"*   {of}: <code>{html(pattern)}</code>: {reason}" for of, pattern, _, reason in RULES]
    allowed += [f"*   {of}: <code>{html(key)}</code>, <code>{html(number)}</code>: {reason}"
                for of, key, number, _, reason in NEAR]
    allowed += [f"*   sysctl and mounts: {COUNTED}", f"*   mounts, /tmp: {TMP_SIZE}"]
    allowed += [f"*   {of}, only in the old setup of a variant: <code>{html(pattern)}</code>: {reason}"
                for of, pattern, _, reason in OLD_VARIANT]
    allowed += [f"*   the content of /etc/<code>{html(pattern)}</code>: {reason}" for pattern, reason in RANDOM_FILES]
    allowed += [f"*   the lines <code>{html(line)}</code> of /etc/<code>{html(pattern)}</code>: {reason}"
                for pattern, line, reason in LINE_FILES]
    allowed += [f"*   {ACCOUNT_REASON}", "", "</details>"]
    if distribution == "debian-12" and variants:
        table += ["", LOG_CHECK_REASON]
    if without_old:
        table += ["", "This run started no machine of the old scripts, because an earlier run compared them with the new ones."]
    report = "\n".join([f"## {distribution}", "", *table, *details, *judge, *allowed]) + "\n"
    (folder() / "report.md").write_text(report)
    print(report)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        # GitHub drops a summary over 1 MiB.
        cut = report.encode()[:900_000].decode(errors="ignore")
        with open(summary, "a") as file:
            file.write(cut if cut == report else cut + "\n~~~~\n\nThe rest is in the log and in the artifact.\n")
    return 1 if failed else 0


def html(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "&#124;")


# ----------------------------------------------------------------------------------------------------------------
# The self-test: no machine, only made-up states.


def self_test():
    plants = (REPO / "range/plants.toml").read_text()
    requests = fact_requests(plants)
    assert len(requests) > 300 and all(len(r) < 200 and "\n" not in r for r in requests), len(requests)

    # No rule hides a setting, a unit or a file of a plant.
    for request in requests:
        fact, _, argument = request.partition(" ")
        if fact == "sysctl":
            for rules in (RULES, RULES + KNOWN):
                assert rule_lines("sysctl", [f"{argument} = 1"], rules) == [f"{argument} = 1"], argument
        if fact == "unit":
            line = f"{argument} simple loaded active running enabled"
            assert rule_lines("units", [line]) == [line], argument
    for plant in tomllib.loads(plants)["plant"]:
        for action in plant.get("planted", []) + plant.get("clean", []):
            # The other actions on a path change its owner or mode, which count for every file.
            if action["action"] in ("write_file", "append_line"):
                path = action["path"].removeprefix("/etc/")
                assert not any(re.fullmatch(pattern, path) for pattern, _ in RANDOM_FILES), path

    # The time limits of the steps fit into the one of the job, so the report always comes.
    workflow = (REPO / ".github/workflows/setup-compare.yml").read_text()
    job, *steps = (int(minutes) for minutes in re.findall(r"^ +timeout-minutes: (\d+)$", workflow, re.M))
    assert len(steps) == len(re.findall(r"^      - ", workflow, re.M)) and sum(steps) + 5 <= job, (job, steps)

    def archive(uid, change=()):
        files = {
            "passwd": (f"root:x:0:0::/root:/bin/sh\nbind:x:{uid}:{uid}::/:/bin/false\nodd:x:0:0::/:/bin/sh\n", 0o644, 0),
            "group": (f"root:x:0:\nbind:x:{uid}:\n", 0o644, 0),
            "shadow": (f"root:$6${uid}:20000:0:99999:7:::\nbind:!:{19999 + uid % 2}::::::\n", 0o640, 0),
            "inetd.conf": ("tftp dgram\n", 0o644, 0),
            "bind/rndc.key": (f"key {uid}\n", 0o640, uid),
            "bind/named.conf": ("options\n", 0o644, uid),
        } | dict(change)
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            for name, (text, mode, owner) in files.items():
                member = tarfile.TarInfo(f"etc/{name}")
                member.size, member.mode, member.uid, member.gid = len(text), mode, owner, owner
                tar.addfile(member, io.BytesIO(text.encode()))
        return buffer.getvalue()

    def state(uid, port, change=()):
        listing, texts = etc_state(archive(uid, change), 20000)
        ss = (f'udp UNCONN 0 0 0.0.0.0:{port} 0.0.0.0:* users:(("ypbind",pid={uid},fd=4))\n'
              f'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid={uid},fd=3),("sshd",pid=1,fd=3))\n')
        show = ("Id=ssh.service\nType=notify\nLoadState=loaded\nActiveState=active\nSubState=running\n"
                "UnitFileState=enabled\nTriggeredBy=\n\nId=apt-daily.service\nType=oneshot\nLoadState=loaded\n"
                f"ActiveState={'activating' if uid % 2 else 'inactive'}\nSubState=dead\nUnitFileState=static\n"
                "TriggeredBy=apt-daily.timer\n\nId=systemd-timedated.service\nType=notify\nLoadState=loaded\n"
                f"ActiveState={'active' if uid % 2 else 'inactive'}\nSubState={'running' if uid % 2 else 'dead'}\n"
                "UnitFileState=static\nTriggeredBy=\n\nId=gone.service\nLoadState=not-found\nActiveState=inactive\n")
        ports = [f"udp {port} non-local ypbind.service no", "udp 800 non-local a.service no"]
        ports.sort(key=lambda row: int(row.split()[1]))
        host = f"{uid:032x}"
        journal = [f"/var/log/journal/{host} directory 2755 root systemd-journal",
                   f"/var/log/journal/{host}/system.journal file 0640 root systemd-journal"]
        if uid % 2:
            journal.append(f"/var/log/journal/{host}/system@{host}-0001-0006.journal file 0640 root systemd-journal")
        batch = [f"root 0 0 x\nbind {uid} {uid} x".encode(), b"seawall-helper: no", "\n".join(ports).encode(),
                 journal[0].encode(), "\n".join(journal[1:]).encode()]
        output = b"".join(b"#seawall %d %d %d\n%s\n" % (i + 1, i == 1, len(b), b) for i, b in enumerate(batch))
        return {name: ["same"] for name in SECTIONS} | {
            "memory": ["MemTotal: 985132"],
            "packages": ["ii  bind9:amd64 1"],
            "unit_files": ["ssh.service enabled", f"session-{uid}.scope transient"],
            "sockets": socket_lines(ss),
            "sysctl": [f"fs.file-nr = {uid}", "net.ipv4.ip_forward = 0"],
            "units": unit_lines(show),
            "facts": batch_lines(["accounts", "unit a.service", "listening_ports", "glob_meta journal_dirs",
                                  "glob_meta journal_files"], output),
            "etc": listing,
            "texts": texts,
        }

    old = state(110, 745)
    assert any("/system.journal" in line for line in old["facts"])
    for kind in ("", "prepared"):
        assert machine_diff(kind, old, state(123, 981)) == ([], []), machine_diff(kind, old, state(123, 981))
    changes = {
        "packages": ["ii  bind9:amd64 2"],
        "holds": ["same", "bind9"],
        "unit_files": ["ssh.service disabled"],
        "sockets": old["sockets"][1:],
        "sysctl": ["net.ipv4.ip_forward = 1"],
        "units": [line.replace("active running", "inactive dead") for line in old["units"]],
        "failed": ["same", "ypbind.service loaded failed failed"],
        "facts": [line.replace("bind", "bond") for line in old["facts"]],
    }
    for section, lines in changes.items():
        assert [name for name, _ in machine_diff("", old, old | {section: lines})[0]] == [section], section
    for name in ("apt-daily", "systemd-timedated"):
        failed = [re.sub(r"(in)?active \w+", "failed failed", line) if line.startswith(name) else line
                  for line in old["units"]]
        assert failed != old["units"] and machine_diff("prepared", old, old | {"units": failed})[0], name
    masked = [line.replace("timed-oneshot loaded", "timed-oneshot masked") for line in old["units"]]
    assert masked != old["units"] and machine_diff("", old, old | {"units": masked})[0], "the load state of a timed unit"
    for name in ("systemd-timedated", "systemd-hostnamed", "systemd-localed", "packagekit", "fwupd", "user@1000"):
        row = f"active_units: {name}.service dbus active running 0"
        assert machine_diff("", old, old | {"facts": [*old["facts"], row]}) == ([], []), name
        row = f"active_units: {name}.service dbus failed failed 1"
        assert machine_diff("", old, old | {"facts": [*old["facts"], row]})[0], name
    assert machine_diff("", old, old | {"facts": [*old["facts"], "active_units: cups.service notify active running 0"]})[0]
    conf = ("fwupd/fwupd.conf", ("[fwupd]\n", 0o644, 0))
    for path, file, same in (
        (conf[0], ("[fwupd]\n", 0o640, 0), True),
        (conf[0], ("[fwupd]\n", 0o600, 0), False),
        (conf[0], ("[fwupd]\n", 0o640, 110), False),
        (conf[0], ("[other]\n", 0o640, 0), False),
        ("fwupd/other.conf", ("[fwupd]\n", 0o640, 0), False),
    ):
        one, two = state(110, 745, {path: conf[1]}), state(110, 745, {path: file})
        assert (machine_diff("", one, two) == ([], [])) == same, (path, file)
    mode = [line.replace("system.journal file 0640", "system.journal file 0644") for line in old["facts"]]
    for kind in ("", "prepared"):
        assert machine_diff(kind, old, old | {"facts": mode})[0], "another mode of a journal file"
    gone = [line for line in old["facts"] if "/system.journal" not in line]
    assert machine_diff("", old, old | {"facts": gone})[0]
    found, known = machine_diff("prepared", old, old | {"facts": gone})
    assert not found and [name for name, _ in known] == ["facts"], (found, known)
    for name, file in {
        "inetd.conf": ("#tftp dgram\n", 0o644, 0),
        "bind/rndc.key": ("key\n", 0o644, 110),
        "bind/named.conf": ("options\n", 0o644, 0),
        "defaultdomain": ("range\n", 0o644, 0),
        "shadow": ("root:$6$1:20000:0:99999:7:::\nbind::20000::::::\n", 0o640, 0),
        "passwd": ("root:x:0:0::/root:/bin/sh\nbind:x:110:110::/:/bin/sh\nodd:x:0:0::/:/bin/sh\n", 0o644, 0),
    }.items():
        found, _ = machine_diff("", old, state(110, 745, {name: file}))
        assert found and found[0][0] == "etc" and f"/etc/{name} " in found[0][1][0], (name, found)
    mounts = "/dev/shm tmpfs tmpfs rw,size=%dk,noexec"
    one, two = old | {"mounts": [mounts % 1]}, old | {"mounts": [mounts % 2]}
    assert machine_diff("", one, two)[0]
    found, known = machine_diff("prepared", one, two)
    assert not found and known == [("mounts", ["-" + mounts % 1, "+" + mounts % 2])], (found, known)
    assert machine_diff("prepared", one, old | {"mounts": [(mounts % 2).replace(",noexec", "")]})[0]

    # A number near the other one is the same, on both sides of the limit. One line more or less is not.
    dev = "/dev udev devtmpfs rw,nosuid,size=%dk,nr_inodes=%d,mode=%d"
    for section, one, two, same in (
        ("sysctl", "kernel.threads-max = 7131", "kernel.threads-max = 7135", True),
        ("sysctl", "kernel.threads-max = 7131", "kernel.threads-max = 7126", False),
        ("sysctl", "user.max_user_namespaces = 3565", "user.max_user_namespaces = 3563", True),
        ("sysctl", "user.max_user_namespaces = 3565", "user.max_user_namespaces = 3568", False),
        ("sysctl", "user.max_user_namespaces = 0", "user.max_user_namespaces = 1", False),
        ("sysctl", "vm.user_reserve_kbytes = 28918", "vm.user_reserve_kbytes = 28934", True),
        ("sysctl", "vm.user_reserve_kbytes = 28918", "vm.user_reserve_kbytes = 28935", False),
        ("sysctl", "vm.admin_reserve_kbytes = 8192", "vm.admin_reserve_kbytes = 8193", False),
        ("mounts", dev % (442908, 110727, 755), dev % (443164, 110791, 755), True),
        ("mounts", dev % (442908, 110727, 755), dev % (443165, 110727, 755), False),
        ("mounts", dev % (442908, 110727, 755), dev % (442908, 110792, 755), False),
        ("mounts", dev % (442908, 110727, 755), dev % (442904, 110726, 777), False),
        ("mounts", "/a tmpfs tmpfs rw,size=1000k", "/a tmpfs tmpfs rw,size=1001k", False),
        ("sysctl", "fs.nfs.nsm_local_state = 0", "fs.nfs.nsm_local_state = 3", True),
        ("sysctl", "fs.nfs.nsm_local_state = 0", "fs.nfs.nsm_local_state = 5", False),
    ):
        for left, right in ((one, two), (two, one)):
            assert (machine_diff("", old | {section: [left]}, old | {section: [right]}) == ([], [])) == same, (left, right)
        assert machine_diff("", old | {section: [one]}, old | {section: []})[0], one

    # The memory that the kernel counts, with the numbers of a run on Debian 12.
    def boot(threads, spaces, size, inodes, free=28918, total=985132, tmp=""):
        return old | {
            "memory": [f"MemTotal: {total}"],
            "sysctl": [f"kernel.threads-max = {threads}", f"user.max_net_namespaces = {spaces}", "user.max_user_namespaces = 0",
                       f"vm.user_reserve_kbytes = {free}"],
            "mounts": [f"/dev udev devtmpfs rw,nosuid,relatime,size={size}k,nr_inodes={inodes},mode=755,inode64",
                       f"/tmp tmpfs tmpfs rw,nosuid,nodev{tmp},nr_inodes=1048576,inode64"],
        }

    one = boot(7298, 3649, 467092, 116773)
    for two, same in (
        (boot(7197, 3598, 460628, 115157), True),
        (boot(7197, 3598, 460628, 115157, free=28934), True),
        (boot(7197, 3598, 460628, 115157, free=28935), False),  # other free memory
        (boot(7197, 3598, 460628, 115158), False),  # /dev has another number of inodes
        (boot(7197, 3598, 460672, 115168), False),  # /dev does not follow from the count
        (boot(7197, 3500, 460628, 115157), False),  # a limit that something set
        (boot(7298, 3649, 460628, 115157), False),
        (boot(7197, 3598, 467092, 116773), False),
        (boot(7194, 3597, 460416 + 20, 115109), True),
        (boot(7193, 3596, 460352 + 20, 115093), False),  # too far
        (boot(7197, 3598, 460628, 115157) | {"sysctl": []}, False),
    ):
        for kind in ("", "variant"):
            for left, right in ((one, two), (two, one)):
                found, _ = machine_diff(kind, left, right)
                # One number that does not follow keeps the difference of every one.
                assert not found if same else any("threads-max" in row or "/dev " in row for _, rows in found for row in rows), (
                    left, right)
    for two in (boot(7197, 3598, 460628, 115157, free=28935), boot(7197, 3500, 460628, 115157)):
        assert any("threads-max" in row for _, rows in machine_diff("", one, two)[0] for row in rows), two
    # user.max_user_namespaces is a plant, so a limit that is not half of threads-max on both sides counts.
    changed = boot(7197, 3598, 460628, 115157)
    changed["sysctl"][2] = "user.max_user_namespaces = 3598"
    assert machine_diff("", one, changed)[0] and machine_diff("prepared", one, changed)[0]

    # The size of /tmp goes out only when it is half of the memory, rounded up to a page.
    for size, total, same in ((492568, 985132, True), (492564, 985132, False), (492568, 985136, False), (100, 985132, False)):
        left, right = one | {"memory": ["MemTotal: 985136"]}, boot(7298, 3649, 467092, 116773, total=total, tmp=f",size={size}k")
        for before, after in ((left, right), (right, left)):
            assert (machine_diff("", before, after) == ([], [])) == same, (size, total)

    # The timer of apt-listchanges before and after its first full hour. A failure or another link counts.
    link = "/etc/systemd/system/timers.target.wants/apt-listchanges.timer root:root 0777 link /usr/lib/systemd/system/"
    early = old | {
        "unit_files": [*old["unit_files"], "apt-listchanges.timer enabled"],
        "units": [*old["units"], "apt-listchanges.service timed-oneshot loaded inactive dead static",
                  "apt-listchanges.timer - loaded active waiting enabled"],
        "etc": [*old["etc"], link + "apt-listchanges.timer"],
    }
    after = {
        "unit_files": [*old["unit_files"], "apt-listchanges.timer disabled"],
        "units": [*old["units"], "apt-listchanges.service oneshot loaded inactive dead static",
                  "apt-listchanges.timer - loaded inactive dead disabled"],
        "etc": old["etc"],
    }
    assert machine_diff("", early, old | after) == ([], []) == machine_diff("prepared", old | after, early)
    for section, line in (
        ("unit_files", "apt-listchanges.timer masked"),
        ("units", "apt-listchanges.service oneshot loaded failed failed static"),
        ("units", "apt-listchanges.timer - loaded active waiting disabled"),
        ("etc", link + "other.timer"),
    ):
        name = line.split()[0]
        lines = [row for row in early[section] if row.split()[0] != name] + [line]
        assert [of for of, _ in machine_diff("", early, early | {section: lines})[0]] == [section], line

    # The files that a first message or a login makes, and what only an old variant may have.
    for kind, section, line, in_old, in_new in (
        ("", "var_log", "-rw-r----- root:adm /var/log/cron.log", True, True),
        ("", "var_log", "-rw-r--r-- root:root /var/log/landscape/sysinfo.log", True, True),
        ("", "var_log", "-rw-r----- root:adm /var/log/auth.log", False, False),
        ("", "var_log", "-rw-r----- root:root /var/log/mail.log", False, False),
        ("", "var_log", "-rw-r--r-- root:adm /var/log/user.log", False, False),
        ("variant", "var_log", "-rw-r--r-- root:adm /var/log/user.log", True, False),
        ("variant", "var_log", "-rw-rw-rw- root:adm /var/log/user.log", False, False),
        ("variant", "sockets", "tcp 127.0.0.1:10514 rsyslogd", True, False),
        ("variant", "sockets", "tcp 0.0.0.0:10514 rsyslogd", False, False),
        ("", "sockets", "tcp 127.0.0.1:10514 rsyslogd", False, False),
        ("variant", "facts", "listening_ports: tcp 10514 local rsyslog.service no", True, False),
        ("prepared", "facts", "listening_ports: tcp 10514 local rsyslog.service no", False, False),
    ):
        more = old | {section: [*old[section], line]}
        assert (machine_diff(kind, more, old) == ([], [])) == in_old, (kind, line)
        assert (machine_diff(kind, old, more) == ([], [])) == in_new, (kind, line)

    # The check of /dev/log goes out of the old provision.sh only when it is there once.
    assert drop_log_check("a\n" + LOG_CHECK + "b\n") == "a\nb\n"
    for text in ("a\n", LOG_CHECK * 2):
        try:
            drop_log_check(text)
        except SystemExit:
            continue
        raise AssertionError("another provision.sh must stop the phase")

    # The guest agent, with a stand-in that runs the script here.
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP", "/tmp")) as scratch:
        path = Path(scratch) / "a.qga"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen()

        def serve():
            connection = server.accept()[0]
            done = None
            connection.sendall(b'{"return": 5}\n')
            for line in connection.makefile("rb"):
                call = json.loads(line)
                arguments = call["arguments"]
                if call["execute"] == "guest-sync":
                    answer = arguments["id"]
                elif call["execute"] == "guest-exec":
                    done = subprocess.run([arguments["path"], *arguments["arg"]], capture_output=True,
                                          input=base64.b64decode(arguments.get("input-data", "")))
                    answer = {"pid": 7}
                else:
                    answer = {"exited": True, "exitcode": done.returncode,
                              "out-data": base64.b64encode(done.stdout).decode()}
                connection.sendall(json.dumps({"return": answer}).encode() + b"\n")

        threading.Thread(target=serve, daemon=True).start()
        agent = Agent(path)
        assert agent.run("cat; echo b", b"a\n") == b"a\nb\n"
        try:
            agent.run("exit 3")
            raise AssertionError("a script that fails must stop the reading")
        except RuntimeError as error:
            assert "exit 3" in str(error)

    # The report: a machine without a state and a difference both fail it.
    with tempfile.TemporaryDirectory() as scratch:
        os.environ["SEAWALL_COMPARE_DIR"] = scratch
        summary = os.environ.pop("GITHUB_STEP_SUMMARY", None)
        labels = ("old", "new", "prepared")
        for label in labels:
            (Path(scratch) / label).mkdir()
            (Path(scratch) / label / "up.log").write_text("up.sh: debian-planted took 70 seconds: boot 1\n")
            for role in ROLES:
                (Path(scratch) / label / f"debian-{role}.json").write_text(json.dumps(old))
        assert compare("debian-13", []) == 0
        assert "| debian-planted | old and new | 70 and 70 | same |" in (Path(scratch) / "report.md").read_text()
        file = Path(scratch) / "prepared/debian-planted.json"
        file.write_text(json.dumps(old | {"facts": gone}))
        assert compare("debian-13", []) == 0
        report = (Path(scratch) / "report.md").read_text()
        assert "| same; known, to judge: facts |" in report and "/system.journal" in report.split("## Known")[1]
        file.write_text(json.dumps(old))
        assert compare("debian-13", ["two-managers"]) == 1
        # Without the old setup, a missing prepared state still fails.
        shutil.move(Path(scratch) / "old", Path(scratch) / "away")
        assert compare("debian-13", []) == 1 and compare("debian-13", [], without_old=True) == 0
        shutil.move(Path(scratch) / "prepared", Path(scratch) / "gone")
        assert compare("debian-13", [], without_old=True) == 1
        shutil.move(Path(scratch) / "gone", Path(scratch) / "prepared")
        shutil.move(Path(scratch) / "away", Path(scratch) / "old")
        file = Path(scratch) / "new/debian-clean.json"
        file.write_text(json.dumps(old | {"holds": []}))
        assert compare("debian-13", []) == 1
        file.unlink()
        assert compare("debian-13", []) == 1
        if summary:
            os.environ["GITHUB_STEP_SUMMARY"] = summary
    print("setup-compare.py: self-test passed")


def main(words):
    match words:
        case ["self-test"]:
            self_test()
        case ["compare", distribution, "--without-old"]:
            return compare(distribution, [], without_old=True)
        case ["compare", distribution, *variants]:
            return compare(distribution, variants)
        case ["phase", label, distribution, *rest]:
            options = {}
            while rest:
                option = rest.pop(0)
                if option == "--prepared":
                    options["prepared"] = True
                elif option in ("--tree", "--variant") and rest:
                    options[option[2:]] = rest.pop(0)
                else:
                    raise SystemExit(__doc__)
            phase(label, distribution, **options)
        case _:
            raise SystemExit(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
