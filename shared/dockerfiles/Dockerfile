FROM rust:alpine3.23 AS builder
WORKDIR /usr/local/app/bin/
RUN rustup target add \
    aarch64-unknown-linux-musl x86_64-unknown-linux-musl && \
    apk --no-cache add clang lld musl-dev && rm -rf /var/cache/apk/* && \
    arch="$(apk --print-arch)" && \
    if [ "$arch" = "x86_64" ]; then \
        ln -sf /usr/bin/cc /usr/local/bin/linker-x86_64 && \
        wget https://github.com/troglobit/misc/releases/download/11-20211120/aarch64-linux-musl-cross.tgz && \
        tar -C /usr/local -xzf aarch64-linux-musl-cross.tgz && \
        rm aarch64-linux-musl-cross.tgz && \
        ln -sf /usr/local/aarch64-linux-musl-cross/bin/aarch64-linux-musl-gcc /usr/local/bin/linker-aarch64; \
    elif [ "$arch" = "aarch64" ]; then \
        wget https://github.com/troglobit/misc/releases/download/11-20211120/x86_64-linux-musl-cross.tgz && \
        tar -C /usr/local -xzf x86_64-linux-musl-cross.tgz && \
        rm x86_64-linux-musl-cross.tgz && \
        ln -sf /usr/local/x86_64-linux-musl-cross/bin/x86_64-linux-musl-gcc /usr/local/bin/linker-x86_64 && \
        ln -sf /usr/bin/cc /usr/local/bin/linker-aarch64; \
    fi && \
    mkdir .cargo && \
    cat > /usr/local/app/bin/.cargo/config.toml << 'EOF'
[target.x86_64-unknown-linux-musl]
linker = "/usr/local/bin/linker-x86_64"

[target.aarch64-unknown-linux-musl]
linker = "/usr/local/bin/linker-aarch64"
EOF
COPY lib/ /usr/local/app/lib/
COPY bin/ ./
ARG CLI_VERSION
RUN cargo build --release \
        --target=aarch64-unknown-linux-musl \
        --target=x86_64-unknown-linux-musl && \
    mkdir targets && \
    mv target/x86_64-unknown-linux-musl/release/seccompiler ./targets/linux-x86_64 && \
    mv target/aarch64-unknown-linux-musl/release/seccompiler ./targets/linux-arm64

FROM scratch AS targets
COPY --from=builder /usr/local/app/bin/targets /targets

FROM --platform=linux/amd64 scratch AS linux-x86_64-scratch
COPY --from=targets /targets/linux-x86_64 /seccompiler
CMD ["/seccompiler"]

FROM --platform=linux/arm64 scratch AS linux-arm64-scratch
COPY --from=targets /targets/linux-arm64 /seccompiler
CMD ["/seccompiler"]
