"""Prints the state of this machine that an install of Seawall can change, one line for each thing.

The agent runs it as root. Two states with the same lines are the same install. The backups and the lock
of the account files are left out, because useradd and userdel leave them. The lines of the account files
stand for the files, without the day of the last password change, which can change during the case.
"""

import grp
import hashlib
import os
import pwd
import stat
import subprocess

ACCOUNTS = ["passwd", "group", "shadow", "gshadow", "subuid", "subgid"]
LEFT_OUT = {"/etc/.pwd.lock"} | {f"/etc/{name}{end}" for name in ACCOUNTS for end in ("", "-")}
SOCKETS = ["check", "files", "read-ssh", "read-firewall", "check-root"]


def name(find, number):
    try:
        return find(number)[0]
    except KeyError:
        return str(number)


def line(path):
    meta = os.lstat(path)
    what = ""
    if stat.S_ISLNK(meta.st_mode):
        what = os.readlink(path)
    elif stat.S_ISREG(meta.st_mode):
        with open(path, "rb") as file:
            what = hashlib.sha256(file.read()).hexdigest()
    owner, group = name(pwd.getpwuid, meta.st_uid), name(grp.getgrgid, meta.st_gid)
    print(path, stat.filemode(meta.st_mode), owner, group, what)


for root in ["/etc", "/usr/local", "/run/seawall-target"]:
    if os.path.lexists(root):
        line(root)
    for folder, folders, files in os.walk(root):
        folders.sort()
        for entry in sorted(folders + files):
            path = os.path.join(folder, entry)
            if path not in LEFT_OUT:
                line(path)

for file in ACCOUNTS:
    if not os.path.exists(f"/etc/{file}"):
        continue
    with open(f"/etc/{file}", encoding="utf-8") as lines:
        for text in lines:
            fields = text.rstrip("\n").split(":")
            if file == "shadow" and fields[0].startswith("seawall-"):
                fields[2] = "day"
            print(file, ":".join(fields))

for socket in SOCKETS:
    for question in ["is-enabled", "is-active"]:
        # It exits with another code than 0 for a socket that is not there.
        run = subprocess.run(
            ["systemctl", question, f"seawall-{socket}.socket"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        print(socket, question, run.stdout.decode().strip())
