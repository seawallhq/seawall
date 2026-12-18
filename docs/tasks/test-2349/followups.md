# Follow-ups: TEST-2349

*   [P3] From spec review round 1: `retest` reads the whole record with `read_chain` while it holds the writer lock, so every other request waits for that read once a day, and the wait grows with the record. Acceptable at current sizes. Fix later: read without the lock up to a known line, or note the cost in the design's "Re-test".
