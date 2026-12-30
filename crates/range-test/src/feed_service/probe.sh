#!/bin/sh
# Puts probe.py in the place of seawall-fetch, with every limit of the unit, and prints its rows. The first
# line says whether the kernel runs a 32-bit program outside the unit. When the kernel is built to run one and
# the program of the case does not run, the program is broken and the case fails. The open folders and files show a
# limit that the file modes would hide. The unknown key shows that systemd names a line that it ignores.
set -eu
code=0
"$1/ia32" 2>/dev/null || code=$?
config=/boot/config-$(uname -r)
if [ "$code" = 42 ]; then
  echo "ia32 yes"
elif [ ! -r "$config" ]; then
  echo "the 32-bit program ends with $code, and there is no $config to say why" >&2
  exit 1
elif grep -qx CONFIG_IA32_EMULATION=y "$config" &&
  ! grep -qx CONFIG_IA32_EMULATION_DEFAULT_DISABLED=y "$config"; then
  echo "the 32-bit program ends with $code, and this kernel runs 32-bit programs" >&2
  exit 1
else
  echo "ia32 no"
fi
# Rows that are "no" also when these do not work outside the unit would show nothing.
ls /home /usr/lib/modules >/dev/null
/usr/bin/setarch -R /usr/bin/true
/usr/bin/unshare --user /usr/bin/true
echo open >/var/lib/seawall/range-open
chmod 0644 /var/lib/seawall/range-open
for folder in /etc /usr /var/lib /tmp; do install -d -m 0777 "$folder/seawall-range-open"; done
echo open >/tmp/seawall-range-open/file
dropin=/run/systemd/system/seawall-fetch.service.d
mkdir -p "$dropin"
cat >"$dropin/probe.conf" <<END
[Service]
SeawallRangeUnknown=yes
ExecStart=
ExecStart=/usr/bin/python3 -I $1/probe.py $1 $(readlink /proc/self/ns/uts) $(cat "$1/port")
StandardOutput=file:$1/rows
END
rm -f "$1/rows"
systemctl daemon-reload
systemctl start seawall-fetch.service || {
  cat "$1/rows" >&2
  journalctl -u seawall-fetch.service -n 10 -o cat >&2
  exit 1
}
cat "$1/rows"
rm -rf "$dropin" /var/lib/seawall/range-open
for folder in /etc /usr /var/lib /tmp; do rm -rf "$folder/seawall-range-open"; done
systemctl daemon-reload
