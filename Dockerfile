FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go build -trimpath -o /llm-router .

FROM alpine:3.20
RUN adduser -D -H router
COPY --from=build /llm-router /usr/local/bin/llm-router
COPY config.example.json /app/config.json
WORKDIR /app
USER router
EXPOSE 8080
# Set ROUTER_API_KEY in the Space/repository secrets before exposing
# this beyond a demo. Upstream keys go in env vars named by the config.
CMD ["llm-router", "-config", "/app/config.json"]
