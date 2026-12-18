# helper

This folder holds `seawall-helper`, the one program that the Seawall accounts run as root on a target, and its install files. It implements "The helper" and "2. `helper/`" of [docs/designs/seawall.md](../docs/designs/seawall.md).

## Files

*   [seawall-helper](seawall-helper): the helper, a POSIX shell script with the modes `inspect`, `apply`, `confirm` and `reverse`. Its header lists the arguments and the exit codes.
*   [sudoers.d/seawall](sudoers.d/seawall): the permission rule. `seawall-read` runs only `inspect`. `seawall-write` runs `apply`, `confirm` and `reverse`, and also `inspect helper_checksum` for the executor's gate.
*   [install.md](install.md): the install steps on a target, the facts and the step types.
*   [tests/refused_input.sh](tests/refused_input.sh): the cases that the helper must refuse with exit 64.

## Test

Run the refused-input test from the repository root, as a normal user:

```sh
bash helper/tests/refused_input.sh
```

The last line is `refused_input: PASS <n> cases` (exit 0) or `refused_input: FAIL <n> of <m>` (exit 1). The test refuses to run as root unless `--on-target` is given. `scripts/check.sh` runs it as its last step.

With `--list`, the test runs nothing. It prints each refused case on one line, as the `printf %q` form of its words, and leaves out the valid inputs. The case with no words prints as an empty line, and the case of one empty word prints as `''`. The M2 range test, [range/test-m2.sh](../range/test-m2.sh), sends these cases to the range machines over SSH.

`scripts/tests/test_helper_os_release.sh` checks how the helper reads the fact `os_release`. It runs a copy of the helper on test copies of `/etc/os-release` in a temporary folder. Run it from the repository root with `bash scripts/tests/test_helper_os_release.sh`. `scripts/check.sh` runs it with the other shell tests.
