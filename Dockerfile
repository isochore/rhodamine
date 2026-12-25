# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
# The compilers run on the build platform, so no stage needs emulation.
FROM --platform=$BUILDPLATFORM golang:1.26.12-bookworm@sha256:d82c8c8dab5c865232fec0667bc1d1e7796800739ec1cac0c9ba88dd744adeb0 AS go
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY api api
COPY cmd cmd
COPY pkg pkg
ARG TARGETOS TARGETARCH VERSION=devel
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -ldflags="-s -w -X main.version=$VERSION" -o /out/ ./cmd/...

FROM --platform=$BUILDPLATFORM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS rust
WORKDIR /src
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
# It puts the list of the crates into the program, for the SBOM and for scanners.
RUN cargo install --locked cargo-auditable@0.7.8
ARG BUILDARCH TARGETARCH
RUN <<EOF
set -eu
case $TARGETARCH in
  amd64) triple=x86_64-unknown-linux-gnu gcc=gcc-x86-64-linux-gnu ;;
  arm64) triple=aarch64-unknown-linux-gnu gcc=gcc-aarch64-linux-gnu ;;
  *) echo "the architecture $TARGETARCH is not supported" >&2; exit 1 ;;
esac
echo "$triple" > /triple
rustup target add "$triple"
[ "$BUILDARCH" = "$TARGETARCH" ] && exit 0
apt-get update
apt-get install -y --no-install-recommends "$gcc=4:12.2.0-3" "libc6-dev-$TARGETARCH-cross=2.36-8cross1"
rm -rf /var/lib/apt/lists/*
EOF
COPY Cargo.toml Cargo.lock ./
COPY api/proto api/proto
COPY crates crates
COPY sdk/rust sdk/rust
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target,id=target-$TARGETARCH <<EOF
set -eu
cargo auditable build --locked --release --target "$(cat /triple)" --package wire
install -D "target/$(cat /triple)/release/wire" /out/wire
EOF

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS controller
COPY LICENSE bpf/LICENSES/ /licenses/
COPY --from=go /out/controller /out/rhodaminectl /
ENTRYPOINT ["/controller"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS enforcer
COPY LICENSE bpf/LICENSES/ /licenses/
COPY --from=go /out/enforcer /
ENTRYPOINT ["/enforcer"]

# The agent and the wire proxy need capabilities, which only UID 0 gets from Kubernetes.
FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2 AS agent
COPY LICENSE bpf/LICENSES/ /licenses/
COPY --from=go /out/agent /
ENTRYPOINT ["/agent"]

FROM gcr.io/distroless/cc-debian12@sha256:e5d81ddde149641e2a9ba55be4545bc125c67de07508b03ba4c22e6eb0ded5aa AS wire
COPY LICENSE bpf/LICENSES/ /licenses/
COPY --from=rust /out/wire /
ENTRYPOINT ["/wire"]

FROM go AS go-e2e
COPY test/e2e/pod test/e2e/pod
ARG TARGETOS TARGETARCH
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -buildvcs=false -o /out/e2e ./test/e2e/pod

# The clients and servers of the end-to-end tests open raw sockets.
FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2 AS e2e
COPY --from=go-e2e /out/e2e /
ENTRYPOINT ["/e2e"]
