# Base images are pinned by digest so a re-tagged or compromised
# upstream image cannot silently change the build/runtime contents.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
# go.mod requires Go 1.27.5 (the CVE-2026-97047/48/50 fixes). With
# GOTOOLCHAIN=local an older image fails the build outright instead
# of silently downloading a different toolchain at build time,
# which would defeat the digest pin above.
ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /llm-router .

FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
# The runtime image ships without CA certificates; without them every
# https:// upstream fails TLS verification.
RUN apk add --no-cache ca-certificates && adduser -D -H router
COPY --from=build /llm-router /usr/local/bin/llm-router
WORKDIR /app
USER router
EXPOSE 8080
# Assumes the mounted config listens on 127.0.0.1:8080 inside the
# container (as config.example.json does); adjust if yours differs.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD if [ -n "$ROUTER_HEALTH_LISTEN" ]; then HH="${ROUTER_HEALTH_LISTEN%:*}"; HP="${ROUTER_HEALTH_LISTEN##*:}"; case "$HH" in ""|0.0.0.0) HH="127.0.0.1";; "[::]") HH="[::1]";; esac; wget -q -O /dev/null "http://$HH:$HP/healthz"; elif [ -n "$ROUTER_TLS_CERT" ]; then wget --no-check-certificate -q -O /dev/null https://127.0.0.1:8080/healthz; else wget -q -O /dev/null http://127.0.0.1:8080/healthz; fi
# No config is baked into the image: mount your own config.json at
# /app/config.json (it must bind a non-loopback address only together
# with ROUTER_API_KEY, otherwise the router refuses to start).
CMD ["llm-router", "-config", "/app/config.json"]
