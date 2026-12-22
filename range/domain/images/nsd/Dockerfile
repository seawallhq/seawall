# The DNS servers root, ns-a and ns-b. The zones come from the run folder.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
ARG DEBIAN_SNAPSHOT
COPY images/apt-install.sh /usr/local/sbin/
RUN apt-install.sh nsd
COPY images/nsd/*.conf /etc/nsd/
