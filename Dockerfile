# Base images are pinned by digest so a re-tagged or compromised
# upstream image cannot silently change the build/runtime contents.
FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /llm-router .

FROM alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
RUN adduser -D -H router
COPY --from=build /llm-router /usr/local/bin/llm-router
WORKDIR /app
USER router
EXPOSE 8080
# No config is baked into the image: mount your own config.json at
# /app/config.json (it must bind a non-loopback address only together
# with ROUTER_API_KEY, otherwise the router refuses to start).
CMD ["llm-router", "-config", "/app/config.json"]
