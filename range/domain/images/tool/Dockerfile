# The gateway, the lookup service and the command line, with the users of the packaged units and the
# operator user range-operator.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
ARG DEBIAN_SNAPSHOT
COPY images/apt-install.sh /usr/local/sbin/
RUN apt-install.sh ca-certificates curl iproute2 systemd-standalone-sysusers util-linux
COPY --from=packaging sysusers.conf /etc/sysusers.d/seawall.conf
COPY --from=packaging config.toml approvers approvers-revoked /etc/seawall/
RUN systemd-sysusers && useradd -G seawall-operators range-operator
COPY --from=builder /out/seawall /out/seawall-gatewayd /out/seawall-lookupd /out/seawall-range-test /usr/local/bin/
COPY tool-start.sh /usr/local/sbin/
