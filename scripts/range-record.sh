#!/usr/bin/env bash
# The record of one leg of the workflow integration: a digest of everything that the leg used, and how it ended.
# AGENTS.md, "The record of a leg", describes it. scripts/range_records.py reads the records of many runs.
#
#   range-record.sh <folder>
#
# The last steps of a leg run it, also after a failure, but not when GitHub cancelled the leg. It writes
# <folder>/record.json, one line for the summary of the job, and the name of the artifact to the output "name":
# range-record-<leg>-<attempt>-<digest>. It reads LEG, PART, DISTRIBUTIONS, CASES, FULL (whether the cases
# run in full size), RAN (how the step of the cases ended) and RESULT, and the variables that GitHub sets.
#
# It decides nothing. The leg has ended when it starts, no job reads what it writes, and it always exits 0. A record that
# cannot be made is a warning. It gets no token, because it runs the xtask of the commit.
set -uo pipefail
unset GH_TOKEN GITHUB_TOKEN

no_record() {
  echo "::warning::no record of the leg ${LEG:-}: $1"
  exit 0
}

root="$(cd "$(dirname "$0")/.." && pwd)" || no_record "the repository cannot be read"
cd "$root" || no_record "the repository cannot be read"
folder="${1:-}"
{ [ -n "$folder" ] && mkdir -p "$folder"; } || no_record "no folder"
[[ "${LEG:-}" =~ ^[a-z0-9-]+$ ]] || no_record "the name of the leg has another form"
[[ "${RESULT:-}" =~ ^(success|failure)$ ]] || no_record "the result is '${RESULT:-}'"
# A leg that failed before its cases, such as while it installed its packages, can lack packages that every other leg
# has. No other leg would have its digest, and the report would not name the failure.
[[ "${RAN:-}" =~ ^(success|failure)$ ]] || no_record "its cases did not start"
[[ "${GITHUB_RUN_ID:-} ${GITHUB_RUN_ATTEMPT:-}" =~ ^[0-9]+\ [0-9]+$ ]] || no_record "no number of the run"
# An input that is not known must not look like one that stayed the same.
[ -n "${ImageOS:-}" ] && [ -n "${ImageVersion:-}" ] || no_record "the version of the runner image is not known"
part="${PART:-}"

work="$(mktemp -d "${TMPDIR:-/tmp}/range-record.XXXXXX")" || no_record "no temporary folder"
trap 'rm -rf "$work"' EXIT

# What the leg uses beside the files of the commit. The image is that of the leg. The image on which the job programs
# built its programs can be another version, and the record does not name it. The list of all packages has QEMU, the
# firmware and qemu-user.
packages="$(dpkg-query -W | LC_ALL=C sort | sha256sum)" || no_record "the packages of the runner cannot be listed"
printf '%s\n' "image $ImageOS $ImageVersion" "machine $(uname -m)" "packages ${packages%% *}" \
  "distributions ${DISTRIBUTIONS:-}" "full ${FULL:-}" >"$work/facts"

# shellcheck source=/dev/null
. "$root/scripts/lib/crates.sh" || no_record "scripts/lib/crates.sh cannot be read"
crate_graph >"$work/crates" || no_record "the crates cannot be listed"
git ls-tree -r HEAD >"$work/all" && [ -s "$work/all" ] || no_record "the files of the commit cannot be listed"
if [ "$part" = domain ]; then
  # The rule of scripts/check-integration.sh for the files that the domain range cannot read, from the script itself.
  # The scripts have a rule of their own in xtask, so that a new one counts. A manifest counts, and so does a file that
  # the build context of the containers names: the range test takes in docs/install.md.
  context="$(cat range/domain/images/builder/Dockerfile.dockerignore)" || no_record "the build context of the domain range is not found"
  rule="$(sed -n '/^is_prose() {$/,/^}$/p; /^spares_domain() {$/,/^}$/p' scripts/check-integration.sh)"
  [ "$(grep -cE '^(is_prose|spares_domain)\(\) \{$' <<<"$rule")" = 2 ] || no_record "the rule of the domain range is not found"
  eval "$rule"
  while IFS=$'\t' read -r object file; do
    if spares_domain "$file" && [[ $file != scripts/* || $file == *.md ]] && [[ $file != */Cargo.toml ]] &&
      [[ $'\n'"$context"$'\n' != *$'\n'"!$file"$'\n'* ]]; then
      continue
    fi
    printf '%s\t%s\n' "$object" "$file"
  done <"$work/all" >"$work/tree"
else
  mv "$work/all" "$work/tree"
fi

# A leg that failed early has no helper yet.
if [ "$part" = machines ] && { [ ! -f helper/SHA256SUMS ] || [ ! -f target/helper/seawall-helper-aarch64 ]; }; then
  cargo run --locked -q -p xtask -- helper-build >&2 || no_record "the helper cannot be built"
fi
cargo run --locked -q -p xtask -- range-digest "$part" "${CASES:-}" "$work/crates" "$work/tree" "$work/facts" \
  >"$work/inputs" || no_record "xtask range-digest failed"
digest="$(sed -n '$s/^digest //p' "$work/inputs")"
[[ $digest =~ ^[0-9a-f]{64}$ ]] || no_record "xtask range-digest gave no digest"

commit="$(git rev-parse HEAD)" || no_record "the commit cannot be read"
tree="$(git rev-parse 'HEAD^{tree}')" || no_record "the tree cannot be read"
# Two processors can give two results. Nobody can choose the one of a runner, so it is no part of the digest.
cpu="$(sed -n 's/^model name[^:]*: //p' /proc/cpuinfo 2>/dev/null | head -n 1)"
jq -n --arg leg "$LEG" --arg part "$part" --arg cases "${CASES:-}" --arg digest "$digest" --arg result "$RESULT" \
  --arg event "${GITHUB_EVENT_NAME:-}" --arg commit "$commit" --arg tree "$tree" --arg run "$GITHUB_RUN_ID" \
  --arg attempt "$GITHUB_RUN_ATTEMPT" --arg cpu "$cpu" --rawfile inputs "$work/inputs" \
  '{form: 1, leg: $leg, part: $part, cases: $cases, digest: $digest, result: $result, event: $event, commit: $commit,
    tree: $tree, run: $run, attempt: $attempt, cpu: $cpu, inputs: ($inputs | rtrimstr("\n") | split("\n"))}' \
  >"$folder/record.json" || no_record "the record cannot be written"
echo "Record of the leg \`$LEG\`: $RESULT, digest \`$digest\`, commit \`$commit\`, tree \`$tree\`, event \`${GITHUB_EVENT_NAME:-}\`. It decides nothing." |
  tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
echo "name=range-record-$LEG-$GITHUB_RUN_ATTEMPT-$digest" >>"${GITHUB_OUTPUT:-/dev/null}"
exit 0
