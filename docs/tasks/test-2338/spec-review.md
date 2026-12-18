# Spec review: TEST-2338

## Round 1

[✅ LGTM]

[P2] "The `package_version` format", `State::CheckFailed` and the enum `CheckFailed`: the text of `UnknownDistribution` "names the distribution and the package", so that variant must carry two strings, for example `UnknownDistribution { distribution: String, package: String }`. Then `CheckFailed` and `State` can no longer derive `Copy`, and `State::as_str(self)` and every `state(..) == State::...` comparison in `format_tests.rs` change shape. Fix: write the variant shapes in the checklist (data-carrying `UnknownDistribution`, or a unit variant whose `Display` takes the names from elsewhere), and say that `State` drops `Copy` and `as_str` takes `&self`, so the exec step and the diff reviewer work from the same API.

[P2] scripts/tests/test_helper_os_release.sh, fixture cases: the planned fixtures do not include the other keys of a real file. Both real files have `ID_LIKE=debian` (Ubuntu) or `VERSION_CODENAME`, `PRETTY_NAME` and `HOME_URL` lines, and os-release(5) allows comment lines and blank lines. A parser that matches `/^ID/` reads `ID_LIKE` as a second `ID` and exits 1 on Ubuntu, and the fixtures as planned would not catch it. The container run finds it only during exec. Fix: make the Debian 13 and Ubuntu 24.04 fixtures verbatim copies of the real `/etc/os-release` of `debian:trixie` and `ubuntu:24.04` (with `ID_LIKE`, comments and a blank line), and add one case where `ID_LIKE` comes before `ID`.

[P2] "The new fact `os_release`": the helper uses `awk`, which is `mawk` on the Debian and Ubuntu images and BSD `awk` on a macOS build machine that runs the shell test. Fix: say that the awk program uses POSIX awk only (no `gensub`, no regex intervals `{n}` and no `gawk` extensions), so that the fixture test and the targets run the same parser.

[P3] "The `package_version` format", the distribution key: the owner decision says "a fixed version per distribution id", and the checklist reads it as `<id> <version>`. The reason it gives (a Debian 12 target compared with a `+deb13u1` version) is sound. Fix: record the reading under "Coordinator decisions", or note it in the Macro report, so the owner sees it.

[P3] "The new fact `os_release`": os-release(5) says to fall back to `/usr/lib/os-release` when `/etc/os-release` is missing. On Debian and Ubuntu, `/etc/os-release` is a link to that file, so the fallback does not matter for the range. Fix: say in the design and in `helper/install.md` that the helper reads only `/etc/os-release`, so an operator who reads os-release(5) is not surprised.

[P3] helper/README.md: its "Test" section names only `helper/tests/refused_input.sh`. The new parser test of a helper fact is in `scripts/tests/`. Fix: add one line to helper/README.md that names `scripts/tests/test_helper_os_release.sh`, and add helper/README.md to the writing audit.

### Triage

*   [1] [P2] PROPOSE FIX. Evidence: `State` in crates/checks/src/lib.rs derives `Copy` and has a unit variant `CheckFailed`, and format_tests.rs compares states with `State::` 35 times. A reason that names the distribution and the package needs owned strings. Fixed in the checklist, "The `package_version` format": `CheckFailed::UnknownDistribution { distribution: String, package: String }`, the other reasons unit variants, `CheckFailed` and `State` derive `Clone` but not `Copy`, and `as_str` takes `&self`.
*   [2] [P2] PROPOSE FIX. A parser that matches a key prefix reads `ID_LIKE` as `ID`, and synthetic fixtures would not show it. Fixed in the checklist, the target scripts/tests/test_helper_os_release.sh: the Debian 13 and Ubuntu 24.04 fixtures are verbatim copies of `/etc/os-release` of `debian:trixie` and `ubuntu:24.04`, with a comment line and a blank line added, and one case puts `ID_LIKE` before `ID`. "The new fact `os_release`" says the key is matched whole.
*   [3] [P2] PROPOSE FIX. Evidence: helper/seawall-helper already runs `awk` for five facts, and the shell test runs on the build machine. Fixed in the checklist, "The new fact `os_release`": the awk program uses POSIX awk only, with no `gensub`, no regex intervals and no `gawk` extension.
*   [4] [P3] PROPOSE FIX, as a follow-up. The reading is already written in the checklist, "The `package_version` format", first bullet. "Coordinator decisions" belongs to the coordinator, so the item goes to followups.md for the coordinator to report to the owner.
*   [5] [P3] PROPOSE FIX. Trivial and clearly right. Fixed in the checklist: "The new fact `os_release`" and the targets of docs/designs/seawall.md and helper/install.md say that the helper reads only `/etc/os-release`, with no fallback to `/usr/lib/os-release`.
*   [6] [P3] PROPOSE FIX. Evidence: the "Test" section of helper/README.md names only helper/tests/refused_input.sh. Fixed in the checklist: a change target for helper/README.md that names scripts/tests/test_helper_os_release.sh, and helper/README.md in the writing audit list.

Final verdict: LGTM
