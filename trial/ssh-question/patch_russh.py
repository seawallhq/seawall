"""Unpacks russh 0.66.2 and changes one word of it, for the trial of the SSH question.

Usage: patch_russh.py <russh-0.66.2.crate> <new folder>

In the copy, the request of the method `none` has the name `seawall-question@invalid` on the wire, so
the copy cannot send `none` at all. The script stops when the archive or the place is not the expected one.
"""

import hashlib
import pathlib
import sys
import tarfile

SHA256 = "25af06e8bdcf60aef54e1aae1f26aa586eabdd7692c5167e15f7d5906c9963ec"
FILE = "src/client/encrypted.rs"
OLD = '''                auth::Method::None => {
                    user.encode(&mut self.write)?;
                    "ssh-connection".encode(&mut self.write)?;
                    "none".encode(&mut self.write)?;
'''
NEW = OLD.replace('"none"', '"seawall-question@invalid"')


def main():
    archive, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    if hashlib.sha256(archive.read_bytes()).hexdigest() != SHA256:
        sys.exit("patch_russh.py: the archive is not russh 0.66.2")
    if out.exists():
        sys.exit("patch_russh.py: the folder exists")
    parent = out.parent / (out.name + ".new")
    with tarfile.open(archive) as tar:
        tar.extractall(parent, filter="data")
    copy = parent / "russh-0.66.2"
    text = (copy / FILE).read_text()
    if text.count(OLD) != 1 or text.count('"none".encode(') != 1:
        sys.exit("patch_russh.py: the place of the change is not there exactly once")
    (copy / FILE).write_text(text.replace(OLD, NEW))
    copy.rename(out)
    parent.rmdir()
    print("patch_russh.py: one word changed")


main()
