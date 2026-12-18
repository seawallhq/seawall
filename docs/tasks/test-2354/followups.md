# Follow-ups: TEST-2354

*   [P3] From diff review round 1: the paragraph on secrets in range/README.md (after the list of run files) names `read_key`, `write_key`, `<name>.host_key` and the guest password as the secrets in `<dir>/run/`. range/up.sh also writes the guest password to `guest_password` and to `<name>.provision.env`, and `<name>.user-data` carries the provision files with the key material. Fix: name `guest_password`, `<name>.provision.env` and `<name>.user-data` in that paragraph, so that the list is complete.
