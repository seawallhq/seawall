# The default route of the watched containers. It logs each packet that it gets.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
ARG DEBIAN_SNAPSHOT
COPY images/apt-install.sh /usr/local/sbin/
RUN apt-install.sh tcpdump
