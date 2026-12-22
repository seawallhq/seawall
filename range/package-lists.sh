#!/bin/sh
# range/package-lists.sh: gets the apt package lists of one distribution release at a dated snapshot, once
# for all range machines of that release. range/up.sh runs it and puts the folder on the seed of each machine,
# where range/provision.sh gives it to apt as the first source of the lists.
#
# Usage: package-lists.sh <debian|ubuntu> <codename> <snapshot> <folder> <deadline>
#   <codename>  the release, such as trixie or noble
#   <snapshot>  the time of the snapshot, such as 20261216T000000Z
#   <folder>    where the lists go. A later run keeps the lists that are there.
#   <deadline>  in seconds since 1970. No download starts after it or lasts beyond it.
#
# The folder has the layout of an apt archive:
#   main/dists/<suite>/InRelease
#   main/dists/<suite>/<component>/binary-amd64/by-hash/SHA256/<hash>
# The security suite of Debian is an archive of its own, under security/ instead of main/.
#
# The snapshot archives can be slow and the normal archives are not. So each list comes from the normal
# archive first and from the snapshot second. InRelease comes from the snapshot alone. It names each list
# by its SHA-256, which is also the name of the file, and this script checks it on each run. So the normal
# archive can give only the list that the snapshot has. This script does not check the signature of
# InRelease: apt in the machine does, and checks each list again.
#
# A dated snapshot does not change. So a suite whose kept InRelease is whole and whose kept lists have the
# checksums that it gives needs no download, and a slow archive cannot delay a start with a full folder.
#
# A missing list is no failure, because the machine then reads it from the snapshot. Exit 0 on every run
# with valid arguments. Exit 2 on a wrong argument, with the usage.
set -u

usage() {
  echo "usage: package-lists.sh <debian|ubuntu> <codename> <snapshot> <folder> <deadline>" >&2
  exit 2
}

# fits <value> <pattern>: the whole value matches the extended regular expression.
fits() {
  printf '%s\n' "$1" | grep -Eqx "$2"
}

[ "$#" -eq 5 ] || usage
id=$1
codename=$2
snapshot=$3
folder=$4
deadline=$5
fits "$codename" '[a-z]+' || usage
fits "$snapshot" '[0-9]{8}T[0-9]{6}Z' || usage
fits "$deadline" '[0-9]+' || usage
[ -n "$folder" ] || usage

# A suite is <folder of the archive>:<suite>.
case "$id" in
  debian)
    suites="main:$codename security:$codename-security"
    components=main
    ;;
  ubuntu)
    suites="main:$codename main:$codename-updates main:$codename-security"
    components="main universe"
    ;;
  *) usage ;;
esac

# archive_urls <main|security>: sets live and dated, the normal archive and the snapshot archive.
archive_urls() {
  case "$id:$1" in
    debian:main)
      live=http://deb.debian.org/debian
      dated=http://snapshot.debian.org/archive/debian/$snapshot
      ;;
    debian:security)
      live=http://security.debian.org/debian-security
      dated=http://snapshot.debian.org/archive/debian-security/$snapshot
      ;;
    ubuntu:*)
      live=http://archive.ubuntu.com/ubuntu
      dated=http://snapshot.ubuntu.com/ubuntu/$snapshot
      ;;
  esac
}

# download <url> <file> <seconds>: fails when the download fails, lasts longer than the seconds or has no
# time left. The snapshot archives answer with a redirect.
download() {
  left=$((deadline - $(date +%s)))
  [ "$left" -gt 0 ] || return 1
  [ "$left" -le "$3" ] || left=$3
  curl -fsSL --connect-timeout 10 --max-time "$left" -o "$2" "$1" 2>/dev/null
}

# has_sum <file> <SHA-256>: the file is there and has the checksum.
has_sum() {
  [ -f "$1" ] && [ "$(sha256sum "$1" 2>/dev/null | cut -d' ' -f1)" = "$2" ]
}

# whole_release <file>: an InRelease from its first to its last line, and no other page.
whole_release() {
  [ -f "$1" ] && [ "$(head -n 1 "$1")" = '-----BEGIN PGP SIGNED MESSAGE-----' ] &&
    [ "$(tail -n 1 "$1")" = '-----END PGP SIGNATURE-----' ] &&
    grep -qx 'SHA256:' "$1"
}

# list_sum <InRelease> <path>: the SHA-256 that the file gives for the path, or nothing.
list_sum() {
  awk -v path="$2" '
    /^[^ ]/ { sums = ($0 == "SHA256:") }
    sums && $3 == path && length($1) == 64 && $1 !~ /[^0-9a-f]/ { print $1; exit }' "$1" 2>/dev/null
}

# suite_kept <folder of the suite>: its InRelease is whole, and each list that it names is there.
suite_kept() {
  whole_release "$1/InRelease" || return 1
  for component in $components; do
    sum=$(list_sum "$1/InRelease" "$component/binary-amd64/Packages.xz")
    [ -n "$sum" ] && has_sum "$1/$component/binary-amd64/by-hash/SHA256/$sum" "$sum" || return 1
  done
}

begin=$(date +%s)
wanted=0
arrived=0
kept=0
for entry in $suites; do
  suite=${entry#*:}
  archive_urls "${entry%%:*}"
  dir=$folder/${entry%%:*}/dists/$suite
  release=$dir/InRelease
  mkdir -p "$dir" 2>/dev/null
  if suite_kept "$dir"; then
    rm -f "$release.part" 2>/dev/null
  elif download "$dated/dists/$suite/InRelease" "$release.part" 30 && whole_release "$release.part"; then
    mv -f "$release.part" "$release"
  else
    rm -f "$release.part" 2>/dev/null
    echo "package-lists.sh: $id $suite: no new InRelease"
  fi
  for component in $components; do
    wanted=$((wanted + 1))
    sum=$(list_sum "$release" "$component/binary-amd64/Packages.xz")
    [ -n "$sum" ] || continue
    path=dists/$suite/$component/binary-amd64/by-hash/SHA256
    list=$dir/$component/binary-amd64/by-hash/SHA256/$sum
    if has_sum "$list" "$sum"; then
      arrived=$((arrived + 1))
      kept=$((kept + 1))
      continue
    fi
    rm -f "$list" 2>/dev/null
    mkdir -p "${list%/*}" 2>/dev/null
    for archive in "$live" "$dated"; do
      if download "$archive/$path/$sum" "$list.part" 120 && has_sum "$list.part" "$sum" &&
        mv -f "$list.part" "$list"; then
        arrived=$((arrived + 1))
        break
      fi
      rm -f "$list.part" 2>/dev/null
    done
  done
done
echo "package-lists.sh: $id $codename: $arrived of $wanted lists, $kept kept, $(($(date +%s) - begin)) seconds"
exit 0
