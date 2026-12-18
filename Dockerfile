FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
RUN cargo build --locked --release -p azcrate --bin azcrate \
    && install -d -m 0700 /data

FROM scratch AS linux-binary
COPY --from=build /build/target/release/azcrate /azcrate

FROM mcr.microsoft.com/azurelinux/distroless/base:3.0@sha256:84b96d08965f8a5ecd638076e9dc2e3e11ba306b980a6ab8882dd8110b08170a
LABEL org.opencontainers.image.source="https://github.com/monk-eee/azcrate"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"
LABEL io.fstop.language="rust"
LABEL io.fstop.os="distroless"
COPY --from=linux-binary /azcrate /usr/local/bin/azcrate
COPY --from=build --chown=65532:65532 /data /data
COPY LICENSE-MIT LICENSE-APACHE /licenses/
WORKDIR /data
USER 65532:65532
EXPOSE 10060 10061
ENTRYPOINT ["/usr/local/bin/azcrate"]
CMD ["serve", "--registry", "http://distribution:5000", "--bind", "0.0.0.0", "--port", "10060", "--admin-port", "10061", "--location", "/data"]
