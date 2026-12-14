# rustbunny as a static binary, and an image that holds only that binary.
#
#   docker build --target binary --output dist .   writes the binary to dist/rustbunny
#   docker build --tag rustbunny .                  builds the image
#   docker build --target test .                    runs the tests
#
# Alpine's Rust targets musl, which links statically, so the binary runs on any Linux.

FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
RUN cargo build --release --locked

FROM build AS test
RUN cargo test --release --locked

FROM scratch AS binary
COPY --from=build /src/target/release/rustbunny /rustbunny

# Run with the host's network, so rustbunny sees the host's interfaces and routes:
#   docker run --rm --network host rustbunny 192.0.2.0/24 -p -
FROM scratch
COPY --from=build /src/target/release/rustbunny /rustbunny
ENTRYPOINT ["/rustbunny"]
