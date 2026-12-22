# The stub servers of crates/range-stubs. They need no package.
ARG DEBIAN_IMAGE
FROM ${DEBIAN_IMAGE}
COPY --from=builder /out/seawall-stub-ct /usr/local/bin/
