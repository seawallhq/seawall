# Follow-ups: TEST-2338

*   [P3] From spec review round 1, finding 4: the owner decision says "a fixed version per distribution id", and the checklist reads the distribution key as `<id> <version>` (for example `debian 13`), because a fixed version belongs to one release: a Debian 12 target compared with a `+deb13u1` version gives a false finding. Fix: the coordinator records this reading under "Coordinator decisions" or in the Macro report, so the owner sees it.
