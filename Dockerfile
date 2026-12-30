# syntax=docker/dockerfile:1
# free-proxy-collector: the `serve` mode. Two targets:
#
#   default (the last stage, "static"): distroless, no browser, the lists
#            only. `docker build .`, `make image TAG=...`
#   full:    Debian slim with Chromium and its fonts, for the captcha
#            collectors (FPC_RUCAPTCHA_KEY). `docker build --target full .`,
#            `make image-full TAG=...`
#
# Either runs as user 65532 and works with a read-only root filesystem; only
# /data (the state file, owned by 65532 so that a fresh volume mounted there is
# writable) and /tmp need to be writable. Chrome's profile, cache
# and crash dumps go under /tmp (HOME, XDG_* and TMPDIR below), so the full
# image needs nothing else writable either: an emptyDir on /tmp, with room for
# a profile (some tens of MB), and a memory limit with Chrome in it (~600 MB
# while a run is on).
#
# The images carry the licence (/LICENSE); the Go modules compiled in are
# under MIT, BSD-3-Clause, ISC and Apache-2.0 licences (go.mod).

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS=linux
ARG TARGETARCH=amd64
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY config ./config
COPY internal ./internal
COPY pkg ./pkg
COPY LICENSE /out/LICENSE
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /out/free-proxy-collector ./cmd \
 && mkdir -p /out/data

# Chromium of Debian, which gets its security updates; fonts so that pages
# and the reCAPTCHA widget render as in a desktop browser. No sudo, no shell
# tools beyond the base.
FROM debian:trixie-slim AS full
RUN apt-get update \
 && apt-get install -y --no-install-recommends chromium fonts-liberation fonts-noto-core ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man \
 && groupadd --gid 65532 nonroot \
 && useradd --uid 65532 --gid 65532 --no-create-home --home-dir /tmp --shell /usr/sbin/nologin nonroot
COPY --from=build /out/free-proxy-collector /free-proxy-collector
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build /out/LICENSE /LICENSE
USER 65532:65532
ENV FPC_LISTEN=[::]:8080 \
    FPC_CHROME_PATH=/usr/bin/chromium \
    # A pod of the "restricted" profile has no user namespaces and no setuid
    # helper, which Chrome's own sandbox needs; the pod is the sandbox (no
    # capabilities, non-root, read-only root, its network policy), and the
    # service's guard proxy decides every address the browser may reach.
    FPC_CHROME_NO_SANDBOX=true \
    HOME=/tmp \
    TMPDIR=/tmp \
    XDG_CONFIG_HOME=/tmp/.config \
    XDG_CACHE_HOME=/tmp/.cache
EXPOSE 8080 3128
ENTRYPOINT ["/free-proxy-collector"]
CMD ["serve"]

# distroless/static: CA certificates, /etc/passwd with nonroot = 65532, no shell.
# Last, so that a plain `docker build .` is this one.
FROM gcr.io/distroless/static-debian12:nonroot AS static
COPY --from=build /out/free-proxy-collector /free-proxy-collector
COPY --from=build --chown=65532:65532 /out/data /data
COPY --from=build /out/LICENSE /LICENSE
USER 65532:65532
EXPOSE 8080 3128
ENV FPC_LISTEN=[::]:8080
ENTRYPOINT ["/free-proxy-collector"]
CMD ["serve"]
