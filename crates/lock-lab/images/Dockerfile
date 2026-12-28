# A plain server with the five services of the lab, one image for each release. The lab builds it
# with the name of the release, runs systemd in it and removes the container afterwards. It is for a
# test machine only. The digests are those of the newest images on 2026-12-28.
ARG RELEASE

FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c AS debian-13
FROM debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6 AS debian-12
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS ubuntu-24.04
FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f AS ubuntu-22.04

FROM ${RELEASE}
ENV DEBIAN_FRONTEND=noninteractive LC_ALL=C.UTF-8
RUN <<EOF
set -eu
. /etc/os-release
apt-get update
case "$ID" in
debian)
    plain=$(apt-cache dumpavail | awk '
        /^Package:/ { name = $2 }
        /^Priority: (required|important|standard)$/ { print name }')
    ;;
ubuntu) plain="ubuntu-server ubuntu-standard ubuntu-minimal" ;;
esac
# shellcheck disable=SC2086
apt-get install -y $plain systemd systemd-sysv dbus curl \
    nginx haproxy php-fpm postgresql mariadb-server
# The lab unpacks the package of haproxy again, to see a reload after an update.
mkdir -p /var/cache/seawall-lock-lab
cd /var/cache/seawall-lock-lab
apt-get download haproxy
mv haproxy_*.deb haproxy.deb
apt-get clean
rm -rf /var/lib/apt/lists/*
# A container has no network that this service could wait for.
systemctl mask systemd-networkd-wait-online.service
EOF

COPY <<'EOF' /etc/nginx/sites-available/default
server {
    listen 80 default_server;
    root /var/www/html;
    client_max_body_size 100m;
    location ~ \.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php-fpm.sock;
        fastcgi_read_timeout 600s;
    }
}
EOF

COPY <<'EOF' /tmp/haproxy.cfg

frontend lab
    bind 127.0.0.1:8080
    default_backend lab
backend lab
    server nginx 127.0.0.1:80
EOF

COPY <<'EOF' /var/www/html/answer.php
<?php echo str_repeat("answer\n", 1000);
EOF

COPY <<'EOF' /var/www/html/session.php
<?php session_start(); $_SESSION['a'] = 1; echo "open\n"; sleep(240);
EOF

COPY <<'EOF' /var/www/html/lookup.php
<?php for ($i = 0; $i < 24; $i++) { gethostbyname("name$i.range.test"); }
EOF

RUN <<EOF
set -eu
cat /tmp/haproxy.cfg >>/etc/haproxy/haproxy.cfg
rm /tmp/haproxy.cfg
cd /var/www/html
yes page | head -c 200000 >page.html
truncate -s 50M large.bin
truncate -s 10M upload.bin
EOF

STOPSIGNAL SIGRTMIN+3
CMD ["/lib/systemd/systemd"]
