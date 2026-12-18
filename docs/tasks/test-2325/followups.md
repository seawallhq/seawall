# Follow-ups: TEST-2325

*   [P2] From the range run of the build: the `evidence` writer creates the record files with mode 0644 (`evidence-000001.jsonl` in the run), while `gateway.lock` is 0600. Who can read the record then depends on the mode of the record folder. The packaging task sets that folder's mode, or the writer creates the files with mode 0600. `docs/threat-model.md` names the limit.
