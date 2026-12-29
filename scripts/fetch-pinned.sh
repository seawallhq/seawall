#!/usr/bin/env bash
# scripts/fetch-pinned.sh: gets one file with a pinned checksum from the first source that delivers it.
#
# Usage: fetch-pinned.sh <sha256> <file> <url>...
#   <sha256>  the checksum of the file, 64 lower-case hex digits
#   <file>    where the file goes. Its folder exists. An old file is removed first.
#   <url>     the sources, all https, tried in this order
#
# Each source has 90 seconds and the last one has 300, so a slow source cannot use up the time of the job. A
# source that fails, or that serves other bytes, gives a warning, and the next one is tried. <file> exists only
# after its checksum matched, so the caller never opens another file.
#
# Exit 0 with the file. Exit 1 when no source delivered it, or when sha256sum is missing. Exit 2 on a wrong
# argument.
set -euo pipefail

if [ "$#" -lt 3 ] || ! [[ $1 =~ ^[0-9a-f]{64}$ ]]; then
  echo "usage: fetch-pinned.sh <sha256> <file> <url>..." >&2
  exit 2
fi
want=$1
file=$2
shift 2

part="$file.part"
rm -f "$file" "$part"
if ! command -v sha256sum >/dev/null; then
  echo "::error::fetch-pinned.sh: sha256sum is not installed, so no download can be checked"
  exit 1
fi
while [ "$#" -gt 0 ]; do
  url=$1
  shift
  host="${url#*://}"
  host="${host%%/*}"
  limit=90
  [ "$#" -gt 0 ] || limit=300
  code=0
  curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time "$limit" -o "$part" "$url" || code=$?
  if [ "$code" -ne 0 ]; then
    reason="curl exit $code"
  elif got="$(sha256sum <"$part" | cut -d' ' -f1)" && [ "$got" = "$want" ]; then
    mv "$part" "$file"
    echo "fetch-pinned.sh: ${file##*/} from $host"
    exit 0
  else
    reason="wrong checksum"
  fi
  rm -f "$part"
  echo "::warning::fetch-pinned.sh: no ${file##*/} from $host: $reason"
done
echo "::error::fetch-pinned.sh: no source delivered ${file##*/}"
exit 1
