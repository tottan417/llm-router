# llm-router

A minimal, dependency-free OpenAI-compatible LLM router written in Go
(standard library only).

Applications call fixed alias names — `main`, `fast`, … — and the router
relays each request to the upstream model bound to that alias in a JSON
config file. Swapping a model is a config change, never an application
change.

## Endpoints

| Path                   | Description                                            |
| ---------------------- | ------------------------------------------------------ |
| `POST /v1/chat/completions` | Relayed to the alias's upstream; SSE streaming passes through chunk-by-chunk |
| `GET /v1/models`       | Lists the configured aliases                           |
| `GET /healthz`         | Liveness probe (no auth)                               |

## Design rules

- **Standard library only.** The attack surface is this one binary plus
  the config file. No third-party dependencies.
- **Aliases are the allowlist.** Upstreams are reachable only through
  configured aliases. Remote upstreams must be HTTPS; plain HTTP is
  accepted for loopback only (local llama-server etc.).
- **Keys stay out of files and logs.** The router's own key comes from
  `ROUTER_API_KEY`; each alias's upstream key comes from the env var
  named by `api_key_env`, which must start with `LLM_UPSTREAM_` so a
  config can never point at an unrelated secret (e.g.
  `AWS_SECRET_ACCESS_KEY`) and ship it upstream. Neither key is ever
  logged, and the client's router key is never forwarded upstream.
- **Fail closed.** The default listen address is `127.0.0.1:8080`.
  Binding a non-loopback address without `ROUTER_API_KEY` set is a
  startup error (`ROUTER_ALLOW_OPEN=1` is the explicit escape hatch
  for a fully trusted network).
- **Constant-time auth.** The `Bearer ` scheme is mandatory; keys are
  compared via SHA-256 digests with `subtle.ConstantTimeCompare`.
- **Strict request parsing.** Requests must be `application/json`;
  duplicated top-level keys and case-variants of `model` are rejected
  so the router and the upstream can never disagree about which model
  was requested.
- **No redirect chasing, guarded dialing.** Upstream 30x responses are
  returned to the caller, never followed. After DNS resolution, dials
  to link-local addresses (including cloud metadata endpoints) are
  refused. Only an allowlist of upstream response headers
  (`Content-Type`, `X-Request-Id`, `Retry-After`) is passed back.
- **Request size cap** (`max_body_bytes`) and per-alias **fallback**:
  on a transport error or upstream 5xx, the request is retried once
  against the fallback alias.
- **Smoke before promotion.** `llm-router smoke -alias <name>` runs
  five checks against a candidate alias (Japanese answer, JSON-only
  output, arithmetic, instruction following, tool calling). Promote a
  model only when all five pass.

## Quick start

```sh
go build -o llm-router .
cp config.example.json config.json   # edit upstreams / models
export ROUTER_API_KEY='a-long-random-string'
export LLM_UPSTREAM_FAST_API_KEY='...'   # if referenced by api_key_env
./llm-router -config config.json

# before switching traffic to a new model:
./llm-router smoke -config config.json -alias main
```

## Config

```json
{
  "listen": "127.0.0.1:8080",
  "max_body_bytes": 4194304,
  "aliases": {
    "main": {
      "upstream": "http://127.0.0.1:8081",
      "model": "your-local-model",
      "api_key_env": "",
      "fallback": "fast"
    },
    "fast": {
      "upstream": "https://api.example.com",
      "model": "some-hosted-model",
      "api_key_env": "LLM_UPSTREAM_FAST_API_KEY",
      "fallback": ""
    }
  }
}
```

## Notes for operators

- Go statically links the standard library into the binary: OS updates
  do **not** patch it. Track Go security releases, rebuild with the
  fixed toolchain, and run `govulncheck ./...` (and
  `govulncheck -mode binary ./llm-router`) before deploying. CI runs
  these checks on every push.
- Unknown fields in the config file are rejected, so a typo such as
  `fallbak` fails at startup instead of silently disabling a fallback.
