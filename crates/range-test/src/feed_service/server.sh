#!/bin/sh
# Starts the server of the case, puts its authority into the certificate store of the machine and names the
# server in the configuration. Then it runs the download. It prints the data as the gateway's user reads it.
set -eu
install -d -m 0700 "$1/tls"
cd "$1/tls"
cat >ca.cnf <<END
[req]
distinguished_name = name
x509_extensions = ca
prompt = no
[name]
CN = Seawall range
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
END
printf 'basicConstraints = CA:FALSE\nsubjectAltName = IP:127.0.0.1\n' >server.ext
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -config ca.cnf -days 2 -out ca.crt
openssl ecparam -name prime256v1 -genkey -noout -out server.key
openssl req -new -key server.key -config ca.cnf -subj /CN=range-feed -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -set_serial 2 -days 2 -extfile server.ext \
  -out server.crt 2>/dev/null
install -m 0644 ca.crt /usr/local/share/ca-certificates/seawall-range-feed.crt
update-ca-certificates >/dev/null 2>&1
systemd-run --quiet --collect --unit seawall-range-feed.service --property=RuntimeMaxSec=600 \
  /usr/bin/python3 -I "$1/server.py" "$1"
tries=0
until [ -s "$1/port" ]; do
  tries=$((tries + 1))
  [ "$tries" -le 100 ] || { echo "the server of the case does not start" >&2; exit 1; }
  sleep 0.1
done
url="https://127.0.0.1:$(cat "$1/port")/json"
{
  sed '/^sources = \[$/,$d' "$1/config.toml"
  echo "sources = ["
  for release in debian-12 debian-13; do
    echo "  { release = \"$release\", format = \"debian-tracker\", url = \"$url\" },"
  done
  echo "]"
} >/etc/seawall/config.toml
systemctl start seawall-fetch.service || {
  journalctl -u seawall-fetch.service -n 20 -o cat >&2
  exit 1
}
stat -c '%n %U %G %a' /var/lib/seawall-feed
if runuser -u nobody -- cat /var/lib/seawall-feed/current/meta.json 2>/dev/null; then
  echo "nobody reads the data" >&2
  exit 1
fi
runuser -u seawall-gw -- cat /var/lib/seawall-feed/current/meta.json
