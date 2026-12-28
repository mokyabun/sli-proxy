# syntax=docker/dockerfile:1
# Cross-compile static musl binaries on the build host instead of emulating each target with QEMU.
FROM --platform=$BUILDPLATFORM rust:1.100.1-alpine AS build
ARG BUILDARCH
ARG TARGETARCH
WORKDIR /src
# zig provides a cross C compiler/archiver for ring's C and assembly sources on cross musl targets.
# Strip cc-rs's --target=<4-part-triple> flag because zig expects a 3-part target triple.
RUN <<'EOF'
set -eu
apk add --no-cache musl-dev zig
cat <<'SCRIPT' > /usr/local/bin/zig-cc-musl
#!/bin/sh
target=$1
shift
n=$#
while [ "$n" -gt 0 ]; do
    a=$1
    shift
    n=$((n - 1))
    case "$a" in
        --target=*) ;;
        *) set -- "$@" "$a" ;;
    esac
done
exec zig cc -target "$target" "$@"
SCRIPT
printf '#!/bin/sh\nexec /usr/local/bin/zig-cc-musl x86_64-linux-musl "$@"\n' > /usr/local/bin/cc-x86_64-musl
printf '#!/bin/sh\nexec /usr/local/bin/zig-cc-musl aarch64-linux-musl "$@"\n' > /usr/local/bin/cc-aarch64-musl
printf '#!/bin/sh\nexec zig ar "$@"\n' > /usr/local/bin/ar-zig
chmod +x /usr/local/bin/zig-cc-musl /usr/local/bin/cc-x86_64-musl /usr/local/bin/cc-aarch64-musl /usr/local/bin/ar-zig
EOF
COPY rust-toolchain.toml ./
RUN rustup toolchain install
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/src/target \
    case "$TARGETARCH" in \
        arm64) target=aarch64-unknown-linux-musl ;; \
        amd64) target=x86_64-unknown-linux-musl ;; \
        *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
        case "$TARGETARCH" in \
            arm64) \
                export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
                       CC_aarch64_unknown_linux_musl=cc-aarch64-musl \
                       AR_aarch64_unknown_linux_musl=ar-zig ;; \
            amd64) \
                export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
                       CC_x86_64_unknown_linux_musl=cc-x86_64-musl \
                       AR_x86_64_unknown_linux_musl=ar-zig ;; \
        esac; \
    fi \
    && cargo build --release --locked --target "$target" \
    && cp "target/$target/release/sli-proxy" /sli-proxy

# docker build --target export --output dist . writes the binary to the host.
FROM scratch AS export
COPY --from=build /sli-proxy /

FROM scratch
COPY --from=build /sli-proxy /sli-proxy
ENV SLI_LISTEN=0.0.0.0:8118
EXPOSE 8118
USER 65532:65532
ENTRYPOINT ["/sli-proxy"]
