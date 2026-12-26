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
  `ROUTER_API_KEY`, or from the file `ROUTER_API_KEY_FILE` names (a
  secret mount keeps it out of the process environment); each alias's
  upstream key comes from the env var named by `api_key_env`, which
  must start with `LLM_UPSTREAM_` so a config can never point at an
  unrelated secret (e.g. `AWS_SECRET_ACCESS_KEY`) and ship it
  upstream, or from the file named by `api_key_file`. The two sources
  are mutually exclusive per key. Neither key is ever logged, and the
  client's router key is never forwarded upstream.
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
  returned to the caller, never followed, and environment proxy
  variables are ignored (a proxy would hide the real destination from
  the dial guard). Every dial is checked after DNS resolution against
  the alias's dial mode:
  - loopback hosts (`localhost`, 127.0.0.0/8, `::1`, IPv4-mapped
    forms): the dialed IP must be loopback, whatever the name resolves
    to;
  - default: public addresses only — private, loopback, CGNAT and
    link-local resolutions are refused;
  - `"allow_private": true` on an alias: private/CGNAT addresses are
    allowed (e.g. a GPU box on the LAN); link-local stays refused for
    every alias.

  Some destinations are refused in **every** mode: the well-known
  NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48` — an embedded
  address is still the embedded address) and specific metadata
  endpoints that hide inside otherwise-allowed ranges, such as AWS's
  IPv6 IMDS `fd00:ec2::254` (ULA, not link-local). Strict mode also
  refuses 0.0.0.0/8, 198.18.0.0/15 and 240.0.0.0/4. Each dial mode has
  its own connection pool, so a connection opened under
  `allow_private` can never be reused by a strict request.
- **Bounded everything.** Request bodies have a size cap (configurable
  up to a hard ceiling) and a 30s read deadline, and a global budget
  caps the total body bytes held by all in-flight requests combined
  (per-request caps alone would allow gigabytes at high concurrency);
  total in-flight requests are capped separately from the relay
  semaphore, which is taken only after the body is read and validated
  (slowloris cannot starve the relay itself, though a slow sender
  can hold one body-budget reservation for at most the 30s
  body-read window); the listener itself caps simultaneous
  connections — globally and per source address, so one
  unauthenticated address cannot take every slot — including ones
  still in their header phase, which itself times out after 5s;
  one source may also hold at most half of the relay semaphore, so
  a single runaway client cannot starve the others; an upstream
  that answers 101 (a protocol switch this router does not speak)
  is treated as an upstream failure, never relayed; `OPTIONS *` is
  answered by the router's own mux (auth included), not by
  net/http's built-in handler above it; upstream
  streams have a 60s idle timeout wired to the request context, a
  15-minute overall cap per attempt (a steady drip cannot hold a slot
  forever), and a 64MiB size cap; writes to a stalled client time out
  per chunk and the deadline is cleared before the connection returns
  to the keep-alive pool. Only an allowlist of upstream response
  headers (`Content-Type`, `X-Request-Id`, `Retry-After`) is passed
  back, success responses are restricted to `application/json` /
  `text/event-stream`, and chat responses carry
  `X-Content-Type-Options: nosniff`. The `smoke` subcommand uses the
  same hardened client as the router and sanitizes model output before
  printing it.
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

- **TLS on the client side.** The router terminates TLS itself when
  `ROUTER_TLS_CERT` and `ROUTER_TLS_KEY` are both set. If they are
  not set it serves plain HTTP: on a non-loopback listen address,
  put a TLS-terminating proxy in front — otherwise `ROUTER_API_KEY`
  and prompts cross the network in clear text.
- **Health checks.** Set `ROUTER_HEALTH_LISTEN` (e.g.
  `127.0.0.1:8081`) to serve `/healthz` on a separate listener, so
  unauthenticated client connections can never crowd health checks
  out of the main listener's connection cap. With it set, the main
  listener stops serving `/healthz` altogether. Keep that listener
  on an internal address: it serves nothing but the health check
  and takes no key.
- **Fallbacks cross boundaries silently.** If `main` is a local model
  and its fallback is a hosted API, a local outage sends prompts to
  the hosted API with no signal to the client. The router logs a
  NOTICE at startup for every fallback that crosses the
  local/remote boundary; for sensitive workloads, do not configure
  such a fallback.
- **The config file is a trust boundary.** Anyone who can rewrite
  `config.json` can point an alias at a different upstream and a
  different `LLM_UPSTREAM_*` variable. Restrict its write
  permissions in production, and review config changes like code
  changes (pull request + CI).
- **Sizing memory limits.** The body budget reserves 1×
  `max_body_bytes` per in-flight request, but a request being
  parsed and re-marshalled holds the body plus its parsed copies:
  budget for roughly **2× the reservation** (plus map/GC overhead)
  per in-flight request when setting a container memory limit —
  i.e. up to ~1 GiB of headroom at the default 512 MiB budget.
- Go statically links the standard library into the binary: OS updates
  do **not** patch it. Track Go security releases, rebuild with the
  fixed toolchain, and run `govulncheck ./...` (and
  `govulncheck -mode binary ./llm-router`) before deploying. CI runs
  these checks on every push.
- Unknown fields in the config file are rejected, so a typo such as
  `fallbak` fails at startup instead of silently disabling a fallback.
  Trailing data after the config JSON is rejected too.
- `ROUTER_API_KEY` must be at least 16 characters and unpadded;
  anything weaker is a startup error. Requests carrying more than one
  `Authorization` header are refused.
- **Per-source caps see the TCP peer.** Connection and relay caps
  are counted per peer address, and request logs carry it as
  `remote=`. Behind a front proxy the peer is the proxy itself:
  read per-client attribution from the proxy's logs there, and let
  the proxy enforce per-client connection limits.
