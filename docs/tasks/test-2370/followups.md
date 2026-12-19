# Follow-ups: TEST-2370

*   [P2] From diff review round 1: no real `sk-ssh-ed25519@openssh.com` vector checks the layout of `crates/protocol/src/sshsig.rs`. Fix: in CL1 task 6, which owns the range test, build OpenSSH's `regress/misc/sk-dummy` provider, make a `ssh-keygen -t ed25519-sk` key and an `ssh-keygen -Y sign -n seawall-plan` signature with it, and commit the public key and signature as a vector that `sshsig::verify` accepts.
