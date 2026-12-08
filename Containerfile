# syntax=docker/dockerfile:1

FROM --platform=linux/amd64 stagex/pallet-rust@sha256:abe9b95c93a5afa271f69fcd5eb18c8cd405fe5df6491a63c9418e3a170573dc AS pallet-rust
FROM --platform=linux/amd64 stagex/core-gcc@sha256:7bccb77b1b97b3b84ac6db30b6dd90107682817b67e55df10abda6bbbf0a0d80 AS gcc
FROM --platform=linux/amd64 stagex/core-musl@sha256:42fd2ed18ac4d6336f08f1b6345e0bb7bc5570450a40e7255b6da79868bd2d6b AS musl
FROM --platform=linux/amd64 stagex/core-libunwind@sha256:08cd9e229ef1b4f547c25436d06a2f893f252fc1c1d8b86affbaa91b0be05cef AS libunwind
FROM --platform=linux/amd64 stagex/core-ca-certificates@sha256:8390dff73a4502614411e2b2ecb4e4e33b6cc10dc26cf2c6a46e5df71f4c4b03 AS ca-certificates
FROM --platform=linux/amd64 stagex/core-openssl@sha256:04a0d15071ca64b6f4855bb7790a306caa33b6259b522c44898a41975a67562e AS openssl
FROM --platform=linux/amd64 stagex/user-eudev@sha256:ee3ff9ab6054ece93e4981bcf6c5fb50aa9be48dc74f54237b1656c51aae1d8f AS eudev
FROM --platform=linux/amd64 stagex/user-pcsc-lite@sha256:58e5846a6c0aa394d55f00a8bf743aab41e024449c31d199af868f012accc326 AS pcsc-lite
FROM --platform=linux/amd64 stagex/user-nettle@sha256:110504b49f494b06121d1816eaa18aae2b772761e6748229d5bff1260a0f9860 AS nettle
FROM --platform=linux/amd64 stagex/core-gmp@sha256:f90653ed07062074363542a77e26a2d16a142f9be5ebf6900b53f4ab8a82d39d AS gmp
FROM --platform=linux/amd64 stagex/core-user-runtime@sha256:1694accf42714684f8ebefed165dd202efb474d53cafbd47b63f93b47c999cad AS user-runtime

FROM pallet-rust AS builder

COPY --from=openssl . /
COPY --from=eudev . /
COPY --from=pcsc-lite . /
COPY --from=nettle . /
COPY --from=gmp . /

ENV SOURCE_DATE_EPOCH=1
ENV CARGO_INCREMENTAL=0
ENV CARGO_HOME=/usr/local/cargo
ENV PKG_CONFIG_PATH=/usr/lib/pkgconfig

WORKDIR /build

COPY Cargo.toml Cargo.lock build.rs ./
COPY .cargo ./.cargo
COPY src ./src
COPY crates ./crates
COPY tests ./tests

ENV RUST_BACKTRACE=1
ENV RUSTFLAGS="-C codegen-units=1"
ENV RUSTFLAGS="${RUSTFLAGS} -C target-feature=+crt-static"
ENV RUSTFLAGS="${RUSTFLAGS} -C link-arg=-Wl,--build-id=none -C strip=symbols --remap-path-prefix=/build=."
ENV TARGET_ARCH="x86_64-unknown-linux-musl"
ENV NETTLE_STATIC=1
ENV LIBPCSCLITE_STATIC=1

# Keep fetched Git dependencies in the layer: the offline build must not rely
# on a mutable BuildKit cache retaining their checkouts between RUN steps.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo fetch --locked --target "$TARGET_ARCH"

# Keys the CLI's one-time environment acknowledgement (.git is not in the context)
ARG CAUTION_CLI_GIT_SHA
ENV CAUTION_CLI_GIT_SHA=${CAUTION_CLI_GIT_SHA}

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,id=cli-target,target=/build/target \
    --network=none \
    test -n "$CAUTION_CLI_GIT_SHA" && \
    cargo build --release --frozen \
      -p cli \
      --target ${TARGET_ARCH} \
      && install -D -m 0755 /build/target/${TARGET_ARCH}/release/caution /usr/local/bin/caution \
      && touch -t 197001010000.01 /usr/local/bin/caution

FROM scratch AS export

COPY --from=builder /usr/local/bin/caution /caution

CMD ["/caution"]

FROM user-runtime AS runtime

COPY --from=gcc /usr/lib/libgcc_s.so.1 /usr/lib/
COPY --from=gcc /usr/lib/libstdc++.so.6 /usr/lib/
COPY --from=musl /lib/ld-musl-x86_64.so.1 /lib/
COPY --from=libunwind . /
COPY --from=ca-certificates /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=openssl /usr/lib/libssl.so.3 /usr/lib/
COPY --from=openssl /usr/lib/libcrypto.so.3 /usr/lib/
COPY --from=eudev /lib/libudev.so.1 /lib/
COPY --from=builder /usr/local/bin/caution /usr/local/bin/caution

WORKDIR /app

ENTRYPOINT ["caution"]
