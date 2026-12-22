# Compiles the programs of the domain range with the test hooks of each crate that has them. The build
# context is the repository, cut down by Dockerfile.dockerignore next to this file.
ARG RUST_IMAGE
FROM ${RUST_IMAGE}
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p lookup -p gateway -p cli -p range-stubs -p range-test \
      --features lookup/test-ranges,gateway/test-ranges,cli/test-ranges,range-stubs/test-ranges \
  && mkdir /out \
  && cp target/release/seawall target/release/seawall-gatewayd target/release/seawall-lookupd \
      target/release/seawall-range-test target/release/seawall-stub-ct /out/ \
  && rm -rf target
