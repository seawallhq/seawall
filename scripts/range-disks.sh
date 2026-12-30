#!/usr/bin/env bash
# The prepared disks of the range in the cache of GitHub Actions, for the workflows range-disks.yml and integration.yml.
# range/README.md, "Prepared disks", describes them.
#
#   range-disks.sh trusted               prints "<digest>:<checksum>" for each cache entry that a run on main vouches for,
#                                        separated by commas. Needs GH_REPO, GH_TOKEN and the history of origin/main
#   range-disks.sh sums <digest> <list>  prints the checksums that the list, the output of trusted, has for the digest
#   range-disks.sh keep <folder>         puts a program tar in the folder, for actions/cache/restore: it unpacks nothing
#                                        and moves the archive to the path in SEAWALL_KEPT_ARCHIVE
#   range-disks.sh unpack <archive> <folder> <checksum>...
#                                        unpacks an archive with one of the checksums. The folder is that of the disks,
#                                        and its old content goes. Needs GITHUB_WORKSPACE
#   range-disks.sh sizes <folder>        checks each disk against its manifest, and prints the compressed sizes
#
# GitHub looks for a cache entry in the ref of a run before main, and a pull request can store any entry in its own ref,
# at any time. So nothing that comes out of the cache counts by itself. A successful run of range-disks.yml on main has an
# artifact whose name holds the digest of the inputs and the SHA-256 of the archive. Only that run can give itself an
# artifact, so no pull request can write one. The action of GitHub unpacks an archive to any path that the archive names.
# So the legs keep the archive whole, and unpack it only when its SHA-256 is one that main vouches for.
set -euo pipefail

die() {
  echo "range-disks.sh: $1" >&2
  exit 1
}

hex='[0-9a-f]{64}'

sum_of() {
  local sum
  sum="$(sha256sum <"$1")" || return 1
  sum="${sum%% *}"
  [[ $sum =~ ^$hex$ ]] || return 1
  printf '%s\n' "$sum"
}

# A branch of a fork can have the name main too, so the event and the repository of the head count as well. The commit is
# in main, so the workflow file of the run is one that main had.
trusted() {
  local event runs id sha names name list=""
  : "${GH_REPO:?}"
  for event in push schedule workflow_dispatch; do
    runs="$(gh api "repos/$GH_REPO/actions/workflows/range-disks.yml/runs?branch=main&status=success&event=$event&per_page=5" \
      --jq '.workflow_runs[] | [.id, .head_sha, .path, .event, .head_branch, .conclusion, .repository.full_name, .head_repository.full_name] | join(" ")')" ||
      die "GitHub does not list the runs of range-disks.yml"
    while read -r id sha rest; do
      [ -n "$id" ] || continue
      [ "$rest" = ".github/workflows/range-disks.yml $event main success $GH_REPO $GH_REPO" ] || continue
      git merge-base --is-ancestor "$sha" origin/main || continue
      names="$(gh api "repos/$GH_REPO/actions/runs/$id/artifacts?per_page=100" --jq '.artifacts[].name')" ||
        die "GitHub does not list the artifacts of run $id"
      while read -r name; do
        if [[ $name =~ ^range-disks-($hex)-($hex)$ ]]; then
          name="${BASH_REMATCH[1]}:${BASH_REMATCH[2]}"
          case ",$list," in *",$name,"*) ;; *) list="${list:+$list,}$name" ;; esac
        fi
      done <<<"$names"
    done <<<"$runs"
  done
  [ -n "$list" ] || die "no run of range-disks.yml on main vouches for a cache entry"
  printf '%s\n' "$list"
}

sums() {
  local sums
  [[ $1 =~ ^$hex$ ]] || die "no digest: $1"
  sums="$(tr ',' '\n' <<<"$2" | sed -n "s/^$1://p" | grep -Ex "$hex" | tr '\n' ' ')" ||
    die "main has no prepared disks with the digest $1"
  printf '%s\n' "${sums% }"
}

keep() {
  mkdir -p "$1"
  cat >"$1/tar" <<'EOF'
#!/bin/sh
[ "$1" = -xf ] && [ -f "$2" ] || { echo "tar of range-disks.sh keep: another call than expected: $*" >&2; exit 1; }
exec mv "$2" "${SEAWALL_KEPT_ARCHIVE:?}"
EOF
  chmod +x "$1/tar"
}

unpack() {
  local archive="$1" folder="$2" got want
  shift 2
  rm -rf "$folder"
  [ -f "$archive" ] || die "the cache gave no archive"
  got="$(sum_of "$archive")" || die "the archive cannot be read"
  for want in "$@"; do
    [ "$got" = "$want" ] || continue
    # The arguments of the action, which made the archive.
    tar -xf "$archive" -P -C "$GITHUB_WORKSPACE" --use-compress-program 'zstd -d --long=30' ||
      { rm -rf "$folder"; die "the archive cannot be unpacked"; }
    [ -d "$folder" ] || die "the archive has no folder $folder"
    rm "$archive"
    return 0
  done
  rm "$archive"
  die "the archive has the SHA-256 $got, which no run on main vouches for"
}

sizes() {
  local manifest name part want file total=0 kib sum
  for manifest in "$1"/*.manifest; do
    [ -f "$manifest" ] || die "$1 has no disk"
    name="$(basename "$manifest" .manifest)"
    sum=0
    for part in disk disk2; do
      want="$(sed -n "s/^$part //p" "$manifest")"
      [ "$part $want" != "disk2 none" ] || continue
      file="$1/$name.qcow2"
      [ "$part" = disk ] || file="$1/$name.disk2.qcow2"
      [ "$(sum_of "$file")" = "$want" ] || die "$file does not fit its manifest"
      kib="$(du -k "$file" | cut -f1)"
      sum=$((sum + kib))
    done
    echo "$name: $((sum / 1024)) MiB"
    total=$((total + sum))
  done
  echo "all disks: $((total / 1024)) MiB"
}

case "${1:-}:$#" in
  trusted:1) trusted ;;
  sums:3) sums "$2" "$3" ;;
  keep:2) keep "$2" ;;
  unpack:[4-9] | unpack:[1-9][0-9]) shift && unpack "$@" ;;
  sizes:2) sizes "$2" ;;
  *)
    echo "usage: range-disks.sh trusted | sums <digest> <list> | keep <folder> | unpack <archive> <folder> <checksum>... | sizes <folder>" >&2
    exit 2
    ;;
esac
