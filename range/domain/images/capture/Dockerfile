# Writes every packet of the container whose network it shares.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
ARG DEBIAN_SNAPSHOT
COPY images/apt-install.sh /usr/local/sbin/
RUN apt-install.sh tcpdump
