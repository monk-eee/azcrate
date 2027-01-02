FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
RUN cargo build --locked --release -p azcrate --bin azcrate \
    && install -d -m 0700 /data

FROM scratch AS linux-binary
COPY --from=build /build/target/release/azcrate /azcrate

FROM mcr.microsoft.com/azurelinux/distroless/base:3.0@sha256:84b96d08965f8a5ecd638076e9dc2e3e11ba306b980a6ab8882dd8110b08170a AS runtime
LABEL org.opencontainers.image.source="https://github.com/monk-eee/azcrate"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"
LABEL io.fstop.language="rust"
LABEL io.fstop.os="distroless"
COPY LICENSE-MIT LICENSE-APACHE /licenses/
USER 65532:65532
EXPOSE 10060 10061
HEALTHCHECK --interval=2s --timeout=2s --retries=20 CMD ["/usr/local/bin/azcrate", "status", "--ready"]
ENTRYPOINT ["/usr/local/bin/azcrate"]
CMD ["serve", "--registry", "http://distribution:5000", "--bind", "0.0.0.0", "--admin-bind", "same", "--port", "10060", "--admin-port", "10061", "--location", "/data"]

FROM runtime AS prebuilt
ARG TARGETARCH
COPY --chmod=0755 prebuilt/linux/${TARGETARCH}/azcrate /usr/local/bin/azcrate
COPY --chown=65532:65532 prebuilt/data /data
WORKDIR /data

FROM runtime AS source
COPY --from=linux-binary /azcrate /usr/local/bin/azcrate
COPY --from=build --chown=65532:65532 /data /data
WORKDIR /data
