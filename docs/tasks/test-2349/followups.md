# Follow-ups: TEST-2349

*   [P3] From spec review round 1: `retest` reads the whole record with `read_chain` while it holds the writer lock, so every other request waits for that read once a day, and the wait grows with the record. Acceptable at current sizes. Fix later: read without the lock up to a known line, or note the cost in the design's "Re-test".
*   [P3] From spec review round 2: `retest` records `skipped` only in the `no_target` line and `skipped_checks` nowhere, so a run with lines does not show in the record which targets or check ids it skipped, though the response does. Fix later: add both to the `outputs` of the first line of a run, or of the `no_target` line, and document it in docs/evidence-schema.md.
