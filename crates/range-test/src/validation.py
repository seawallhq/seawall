"""The port question of the range case validation, which runs it as root on a range machine.

validation.py ask <number of the phase>
validation.py no-route

Does port 8080 of this machine open for an address outside the machine? The script makes a network
namespace with two addresses of its own and connects from there, so each connection passes the
firewall of the machine. It sends nothing and closes each connection at once.

It prints one line for each address: its name, the control before, the tries with commas between them,
and the control after. The control is a connection to the SSH port from the same address. Each word is
`open`, `refused`, `silent` or `error`. The script decides nothing: the case reads the lines.

With `no-route`, the namespace has no route from `outside` to the machine, and only `outside` is asked.
So the case sees that a missing route does not look like a closed port.
"""

import ctypes
import signal
import socket
import subprocess
import sys

PORT = 8080
CONTROL = 22
SPACE = "seawall-range-ask"
HERE, THERE = "swq0", "swq1"
# The name, the address of the machine and the address that asks. The fix allows no address of
# 203.0.113.0/24, which is reserved for documentation, and allows the private ones.
PLACES = (
    ("outside", "203.0.113.1", "203.0.113.2"),
    ("allowed", "172.31.255.1", "172.31.255.2"),
)
WAIT = 3
TRIES = 3
# The guest agent gives up after 60 seconds, and the namespace must be gone before that.
LIMIT = 45
# The kernel of the machine lets the packets of a connection through that it knows, and it knows one
# for longer than the namespace lives. So no two connections of a run have the same source port.
FIRST_PORT = 20000
NO_ROUTE_PHASE = 9
CLONE_NEWNET = 0x40000000


class Over(Exception):
    """The time is over. It is no OSError, so that no connection takes it for a silent port."""


def quiet(*command):
    done = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, check=False)
    return done.returncode == 0


def must(*command):
    if not quiet(*command):
        raise OSError(f"{command[0]} failed")


def remove():
    quiet("ip", "netns", "del", SPACE)
    quiet("ip", "link", "del", HERE)


def make():
    must("ip", "netns", "add", SPACE)
    must("ip", "link", "add", HERE, "type", "veth", "peer", "name", THERE, "netns", SPACE)
    for _, machine, asks in PLACES:
        must("ip", "addr", "add", f"{machine}/30", "dev", HERE)
        must("ip", "-n", SPACE, "addr", "add", f"{asks}/30", "dev", THERE)
    must("ip", "link", "set", HERE, "up")
    must("ip", "-n", SPACE, "link", "set", THERE, "up")


def connect(machine, port, asks, source):
    """One connection, closed at once with nothing sent."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(WAIT)
        try:
            sock.bind((asks, source))
            sock.connect((machine, port))
        except ConnectionRefusedError:
            return "refused"
        except socket.timeout:
            return "silent"
        except OSError:
            return "error"
        return "open"


def ask(place, first):
    name, machine, asks = place
    before = connect(machine, CONTROL, asks, first)
    tries = []
    while len(tries) < TRIES and tries[-1:] in ([], ["silent"]):
        tries.append(connect(machine, PORT, asks, first + 1 + len(tries)))
    after = connect(machine, CONTROL, asks, first + 1 + TRIES)
    print(name, before, ",".join(tries), after, flush=True)


def enter(space):
    """Moves this process into a network namespace. `setns` of the os module needs Python 3.12."""
    if ctypes.CDLL(None, use_errno=True).setns(space.fileno(), CLONE_NEWNET) != 0:
        raise OSError(ctypes.get_errno(), "setns")


def ask_all(places, phase):
    with open("/proc/self/ns/net", "rb") as home, open(f"/run/netns/{SPACE}", "rb") as space:
        enter(space)
        try:
            for number, place in enumerate(places):
                ask(place, FIRST_PORT + 100 * phase + 50 * number)
        finally:
            enter(home)


def over(*_):
    raise Over


def main(words):
    if words == ["no-route"]:
        phase, places = NO_ROUTE_PHASE, PLACES[:1]
    elif len(words) == 2 and words[0] == "ask" and words[1] in ("0", "1", "2", "3"):
        phase, places = int(words[1]), PLACES
    else:
        return 2
    signal.signal(signal.SIGALRM, over)
    signal.alarm(LIMIT)
    try:
        remove()
        make()
        if words == ["no-route"]:
            must("ip", "-n", SPACE, "route", "del", "203.0.113.0/30", "dev", THERE)
        ask_all(places, phase)
        return 0
    except (OSError, Over):
        return 1
    finally:
        signal.alarm(0)
        remove()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
