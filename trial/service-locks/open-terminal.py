#!/usr/bin/python3 -I
# One question for each kind of process of a locked service: can it open /dev/ptmx? It joins the group and the view of
# that process, takes its account, opens the device once and closes it at once. It asks the open device for nothing.
# The kernel calls and the rights stay those of this program, so a "no" does not come from them.
# usage: open-terminal.py <unit>
# exit 0: each kind gave an answer, "opened" or the name of the error. 1: one gave none.
import ctypes
import errno
import os
import pwd
import re
import subprocess
import sys

DEVICE = '/dev/ptmx'
unit = sys.argv[1]
libc = ctypes.CDLL(None, use_errno=True)


def show(key):
    command = ['systemctl', 'show', '-p', key, '--value', unit]
    return subprocess.run(command, check=False, capture_output=True, text=True).stdout.strip()


def answer():
    try:
        os.close(os.open(DEVICE, os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC))
    except OSError as error:
        return errno.errorcode.get(error.errno, str(error.errno))
    return 'opened'


def ask(pid, uid, gid, groups):
    """The answer from a child that is in the place of the process."""
    read, write = os.pipe()
    child = os.fork()
    if child == 0:
        try:
            root = os.open(f'/proc/{pid}/root', os.O_PATH)
            view = os.open(f'/proc/{pid}/ns/mnt', os.O_RDONLY)
            # The group decides which devices a process may use.
            with open(f'/sys/fs/cgroup{group}/cgroup.procs', 'w') as file:
                file.write(str(os.getpid()))
            if libc.setns(view, 0):
                raise OSError(ctypes.get_errno(), 'setns')
            os.fchdir(root)
            os.chroot('.')
            os.chdir('/')
            os.setgroups(groups)
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            text = answer()
        except BaseException as error:  # the parent must hear of every fault
            text = 'no-answer ' + type(error).__name__
        os.write(write, text.encode())
        os._exit(0)
    os.close(write)
    text = os.read(read, 200).decode()
    os.close(read)
    os.waitpid(child, 0)
    return text or 'no-answer'


group = show('ControlGroup')
main = int(show('MainPID') or 0)
if not group or not main:
    sys.exit('no process')
print(f'terminal {unit}: the machine itself, outside the lock: {answer()}')
kinds = {}
with open(f'/sys/fs/cgroup{group}/cgroup.procs') as file:
    pids = sorted({int(line) for line in file}, key=lambda pid: (pid != main, pid))
for pid in pids:
    try:
        with open(f'/proc/{pid}/status') as file:
            status = file.read()
        root = os.readlink(f'/proc/{pid}/root')
    except OSError:
        continue  # it has ended
    uid, gid = (int(re.search(rf'^{key}:\s*(\d+)', status, re.M)[1]) for key in ('Uid', 'Gid'))
    groups = [int(word) for word in re.search(r'^Groups:(.*)$', status, re.M)[1].split()]
    kinds.setdefault((uid, root), ('main' if pid == main else 'worker', pid, uid, gid, groups))
if not any(uid == 0 for uid, _ in kinds):
    # The short start commands run as root in the same view.
    kinds[(0, 'start')] = ('start', main, 0, 0, [0])
failed = False
for role, pid, uid, gid, groups in kinds.values():
    text = ask(pid, uid, gid, groups)
    failed = failed or text.startswith('no-answer')
    print(f'terminal {unit}: {role} ({pwd.getpwuid(uid).pw_name}): {text}')
sys.exit(1 if failed else 0)
