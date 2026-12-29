"""Answers seawall-setup at a pseudo-terminal, as a person does.

usage: drive.py <program|hand> <folder> <setup file> <parts, such as 0,2, or none>

With "program", it answers yes for each part of the list, no for the others, and then install. With
"hand", it takes the commands that the program prints, runs those of the parts of the list in /bin/sh and
answers no. In both ways, it asks for the commands of each part and leaves their UNDO in undo-<part>.sh in
the folder. The agent runs it as root.
"""

import os
import pty
import select
import subprocess
import sys
import time

way, folder, setup_file, wanted = sys.argv[1:]
parts = [] if wanted == "none" else [int(part) for part in wanted.split(",")]
QUESTION = "[no]: "
INSTALL = "changes nothing: "
DEADLINE = time.monotonic() + 50

os.chdir(folder)
child, terminal = pty.fork()
if child == 0:
    os.execv("./seawall-setup", ["./seawall-setup", setup_file])

seen = ""


def fail(why):
    sys.exit(f"{why}. The program printed:\n{seen}")


def read_to(ends):
    """The text up to the next question, or to the end of the program."""
    global seen
    text = ""
    while not text.endswith(ends):
        ready, _, _ = select.select([terminal], [], [], max(0, DEADLINE - time.monotonic()))
        if not ready:
            fail("no question and no end in time")
        try:
            data = os.read(terminal, 65536)
        except OSError:  # The end of the program closes the terminal.
            data = b""
        if not data:
            break
        new = data.decode().replace("\r\n", "\n")
        text += new
        seen += new
    return text


def answer(word):
    os.write(terminal, word.encode() + b"\n")


def between(text, start, end):
    return text.split(f"\n# {start}\n", 1)[1].split(f"\n# {end}\n", 1)[0] + "\n"


def shell(commands):
    run = subprocess.run(
        ["/bin/sh", "-e", "-c", commands],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    if run.returncode != 0:
        fail(f"the commands exited {run.returncode}: {run.stdout.decode()}")


text = read_to((QUESTION, INSTALL))
part = 0
while text.endswith(QUESTION):
    answer("commands")
    text = read_to((QUESTION,))
    with open(f"undo-{part}.sh", "w", encoding="utf-8") as undo:
        undo.write(between(text, "UNDO", "END"))
    if way == "hand" and part in parts:
        shell(between(text, "INSTALL", "CHECK"))
        shell(between(text, "CHECK", "UNDO"))
    answer("yes" if way == "program" and part in parts else "no")
    text = read_to((QUESTION, INSTALL))
    part += 1
if text.endswith(INSTALL):
    answer("install")
    read_to(("\0",))
_, status = os.waitpid(child, 0)
if status != 0:
    fail(f"the program ended with the status {status}")
if part != (4 if parts else 1):
    fail(f"the program asked {part} questions")
