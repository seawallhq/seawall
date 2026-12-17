# Code review of TEST-2316

Note: the output below is the `code-review` skill output at level medium (`code-review medium 3`), copied verbatim. It held no local absolute paths, so no path was replaced and no backticks were added.

Reviewed head: bc6c5bc6be79c6b616c5ee013084e2c39931c559

```json
[
  {
    "file": "crates/evidence/src/writer.rs",
    "line": 127,
    "summary": "After a failed append that had rotated to a new file, the writer keeps appending to the older, non-last file. A crash during one of those appends then leaves a record that `Writer::open` cannot repair or reopen. The rotation path creates file N+1 with `OpenOptions::create`, the write fails, and the rollback truncates N+1 to 0 but leaves it on disk. `self.file_no` stays N, so the next smaller line goes into N while the empty N+1 is the last file. `open` only runs `remove_torn_tail` on the last file (N+1), so a torn tail in N is never removed. Fix: when a write into a new file fails, remove the empty file (and sync the directory), or set `self.file_no = file_no` once the file exists. Either way, never append to a file that has a higher-numbered file after it. Also make `open` remove a torn tail in the last non-empty file.",
    "failure_scenario": "max_bytes=1000, file 1 holds 950 bytes. Append a 200-byte line: it rotates, creates evidence-000002.jsonl, and the write fails (ENOSPC or EIO). The rollback leaves file 2 empty. The next 40-byte append goes into file 1, and the process crashes mid-write, so file 1 ends without a line feed. On restart, `Writer::open` sees file 2 empty and skips it. For file 1 it slices `bytes[..len-1]` on the partial line, and `parse_line` returns Malformed. `open` fails every time, so no action can be recorded until someone fixes the file by hand, and `verify_chain` also reports a malformed line.",
    "severity": "important"
  }
]
```

## Triage

### Finding 1: crates/evidence/src/writer.rs:127, a failed rotation leaves an empty last file (important): fix

Decision: fix. The finding is important, so it is blocking.

Evidence: the finding holds against the code at this head.

* `append` (writer.rs:123-127) moves to `file_no + 1` and opens it with `OpenOptions::new().append(true).create(true)`, so the new file exists before the write.
* When `write_line` fails, the rollback (writer.rs:131) only calls `set_len(start_len)`, which is `set_len(0)` for the new file. The empty file stays on disk, and `self.file_no` (writer.rs:137) is not updated.
* The next append that fits goes into the old file N, which is now not the last file.
* `Writer::open` calls `remove_torn_tail` only on `files.last()` (writer.rs:65). After a crash during that append, file N ends in a partial line. The loop at writer.rs:67-91 skips the empty file N+1, slices `bytes[..len-1]` of file N and passes the partial line to `parse_line`, which returns `Error::Malformed`. `open` then fails on every restart.

Fix to make: when a write into a newly created file fails, remove that file and sync the directory, so the writer never appends to a file that has a higher-numbered file after it. Add a test that forces a failed write after a rotation and checks that no empty file is left and that a following append and `open` work.

Fix: done in `crates/evidence/src/writer.rs`, with two unit tests. See "Code-review fixes" in the checklist.

Blocking issues: none
