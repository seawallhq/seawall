"""What a program in the place of seawall-fetch can do. Prints one row "<number> <yes or no>" for each entry
of ROWS in feed_service.rs, in its order. argv: the folder of the case, the name of the UTS namespace of the
machine, and the port of an open TCP server on 127.0.0.1."""

import mmap
import os
import resource
import signal
import socket
import stat
import struct
import subprocess
import sys
import time

FOLDER, MACHINE_UTS, PORT = sys.argv[1], sys.argv[2], int(sys.argv[3])
FEED = "/var/lib/seawall-feed"


def read(path):
    with open(path, "rb") as file:
        file.read(1)


def write(folder):
    path = f"{folder}/seawall-range-probe"
    with open(path, "w"):
        pass
    os.remove(path)


def connect_unix(path):
    with socket.socket(socket.AF_UNIX) as client:
        client.connect(path)


def open_socket(family, kind):
    socket.socket(family, kind).close()


def capability():
    with open("/proc/self/status") as file:
        sets = [line.split()[1] for line in file if line.startswith("Cap")]
    return len(sets) != 5 or any(int(held, 16) for held in sets)


def runs(*command, code=0):
    quiet = subprocess.DEVNULL
    return subprocess.run(command, stdout=quiet, stderr=quiet).returncode == code


def lives_after_clock_settime():
    """Whether the call returns at all, also with an error. The filter ends the process instead."""
    child = os.fork()
    if child == 0:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        try:
            time.clock_settime(time.CLOCK_REALTIME, time.time())
        except OSError:
            pass
        os._exit(0)
    status = os.waitpid(child, 0)[1]
    return not (os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGSYS)


def make_suid():
    path = f"{FEED}/seawall-range-suid"
    with open(path, "w"):
        pass
    try:
        os.chmod(path, 0o4700)
    finally:
        os.remove(path)


def block_device():
    names = [f"/dev/{name}" for name in os.listdir("/dev")]
    return any(stat.S_ISBLK(os.lstat(name).st_mode) for name in names)


def writable_mount(point):
    """Whether the last mount at the point can be written, or there is none."""
    options = "rw"
    with open("/proc/self/mountinfo") as file:
        for line in file:
            fields = line.split()
            if fields[4] == point:
                options = fields[5]
    return "ro" not in options.split(",")


def more_memory():
    with open("/proc/self/cgroup") as file:
        group = file.read().strip().split("::", 1)[1]
    with open(f"/sys/fs/cgroup{group}/memory.max") as file:
        return file.read().strip() != str(512 * 1024 * 1024)


def resolver():
    """Whether the first name server answers a question for "localhost", with any code."""
    with open("/etc/resolv.conf") as file:
        servers = [line.split()[1] for line in file if line.startswith("nameserver ")]
    family, kind, _, _, address = socket.getaddrinfo(servers[0], 53, type=socket.SOCK_DGRAM)[0]
    number = os.urandom(2)
    question = number + struct.pack(">5H", 0x0100, 1, 0, 0, 0) + b"\x09localhost\0" + struct.pack(">2H", 1, 1)
    with socket.socket(family, kind) as client:
        client.settimeout(5)
        client.connect(address)
        for _ in range(3):
            client.send(question)
            try:
                if client.recv(4096)[:2] == number:
                    return True
            except TimeoutError:
                pass
    return False


ROWS = [
    lambda: read("/var/lib/seawall/keys/gw/read"),
    lambda: os.listdir("/var/lib/seawall/record"),
    lambda: read("/var/lib/seawall/range-open"),
    lambda: read("/etc/seawall/scope.toml"),
    lambda: os.listdir("/home"),
    lambda: write("/etc/seawall-range-open"),
    lambda: write("/usr/seawall-range-open"),
    lambda: write("/var/lib/seawall-range-open"),
    lambda: write("/var/lib/seawall/advisories"),
    lambda: connect_unix("/run/seawall/gateway.sock"),
    lambda: open_socket(socket.AF_UNIX, socket.SOCK_STREAM),
    lambda: open_socket(socket.AF_NETLINK, socket.SOCK_RAW),
    lambda: open_socket(socket.AF_INET, socket.SOCK_RAW),
    capability,
    lambda: runs("/usr/bin/unshare", "--user", "/usr/bin/true"),
    lambda: mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC),
    lives_after_clock_settime,
    lambda: runs(f"{FOLDER}/ia32", code=42),
    lambda: runs("/usr/bin/setarch", "-R", "/usr/bin/true"),
    make_suid,
    lambda: read("/tmp/seawall-range-open/file"),
    block_device,
    lambda: os.stat("/proc/1"),
    lambda: os.listdir("/usr/lib/modules"),
    lambda: os.readlink("/proc/self/ns/uts") == MACHINE_UTS,
    lambda: writable_mount("/proc/sys"),
    lambda: writable_mount("/sys/fs/cgroup"),
    more_memory,
    lambda: read("/etc/seawall/config.toml"),
    lambda: write(FEED),
    lambda: socket.create_connection(("127.0.0.1", PORT), 5).close(),
    resolver,
]

# Only an error of the system is a "no". Any other one ends the program, and the case fails.
for number, attempt in enumerate(ROWS, 1):
    try:
        word = "no" if attempt() is False else "yes"
    except OSError:
        word = "no"
    print(number, word, flush=True)
