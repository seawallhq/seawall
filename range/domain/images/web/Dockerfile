# The web servers of the range. The command in compose.yaml names the configuration file. curl is for the
# readiness check and for the requests of the range test, which both run inside the container.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
ARG DEBIAN_SNAPSHOT
COPY images/apt-install.sh /usr/local/sbin/
RUN apt-install.sh curl nginx
COPY images/web/*.conf /etc/nginx/
