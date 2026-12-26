// proxy.go is the relay core of llm-router. It exists for one reason:
// the caller's "model" is an alias, never a real model name. The router
// looks the alias up in its allowlist config, rewrites the body's model
// field to the alias's real upstream model, attaches that upstream's own
// key, and streams the response back. Nothing else about the request is
// interpreted.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
)

type Router struct {
	cfg        *Config
	clients    map[dialMode]*http.Client // one transport per dial mode (see newUpstreamClient)
	sem        chan struct{}             // bounds concurrent upstream relays
	inflight   chan struct{}             // bounds concurrent requests, body read included
	bodyBudget *byteBudget               // bounds the SUM of body bytes held by all in-flight requests
	perSource  *sourceLimiter            // bounds the sem slots ONE source may hold at once
}

// totalBodyBudgetBytes caps the aggregate request-body memory of
// all in-flight chat requests combined. Per-request caps alone do
// not bound memory: maxInflightRequests × max_body_bytes reaches
// ~4 GiB even at the 4 MiB default, and rewriteModel's
// unmarshal/marshal copies multiply it further. Each request
// reserves its worst case (max_body_bytes, clamped to the whole
// budget so one request always fits) before reading, and holds the
// reservation until the handler returns — which also covers the
// rewrite copies made during the relay. A var so tests can shrink
// it.
var totalBodyBudgetBytes int64 = 512 << 20

// byteBudget is a counting semaphore with variable weights.
type byteBudget struct {
	mu    sync.Mutex
	limit int64
	used  int64
}

func newByteBudget(limit int64) *byteBudget { return &byteBudget{limit: limit} }

func (b *byteBudget) tryAcquire(n int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.limit {
		return false
	}
	b.used += n
	return true
}

func (b *byteBudget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
}

func (rt *Router) clientFor(mode dialMode) *http.Client {
	return rt.clients[mode]
}

const (
	// maxConcurrentChats bounds relays in flight. It is acquired only
	// after the request body has been read and validated: a semaphore
	// taken before the read could be exhausted by slowloris-style
	// clients that never finish sending their body.
	maxConcurrentChats = 128
	// maxInflightRequests bounds requests being handled at all,
	// including ones still uploading their body, so mass slow uploads
	// cannot grow memory without limit either.
	maxInflightRequests = 1024
	// bodyReadDeadline bounds how long a client may take to deliver
	// its request body.
	bodyReadDeadline = 30 * time.Second
	// clientWriteTimeout bounds each write to the downstream client,
	// refreshed per chunk, so a stalled reader cannot hold a relay
	// open forever.
	clientWriteTimeout = 60 * time.Second
	// maxResponseBytes caps a single upstream response relay.
	maxResponseBytes = 64 << 20
)

// upstreamIdleTimeout bounds silence on an upstream response body:
// headers arriving is not enough, the body must keep moving. It is a
// var so tests can shrink it.
var upstreamIdleTimeout = 60 * time.Second

// maxUpstreamDuration bounds one whole upstream attempt, however
// steadily it drips: the idle timeout alone cannot stop an upstream
// that sends a byte every 59 seconds from holding a relay slot
// forever. A var so tests can shrink it.
var maxUpstreamDuration = 15 * time.Minute

// --- upstream dial policy -------------------------------------------------

// dialMode classifies how much of the address space an alias's
// upstream may resolve to. It travels with the request context and is
// enforced after DNS resolution, on the exact IP being dialed, so DNS
// answers (or /etc/hosts entries) cannot smuggle a configured name to
// a destination class it was never approved for.
type dialMode int

const (
	// dialStrict: public addresses only. A hostname that resolves to
	// a private, loopback or otherwise special address is refused —
	// that is either a misconfiguration or a rebinding attempt.
	dialStrict dialMode = iota
	// dialAllowPrivate: the operator opted this alias in via
	// allow_private (e.g. a GPU box on the LAN). Private and CGNAT
	// ranges are allowed; link-local (cloud metadata) never is.
	dialAllowPrivate
	// dialLoopbackOnly: the configured host denotes this machine
	// ("localhost", 127.0.0.0/8, ::1, IPv4-mapped forms). Whatever the
	// name resolves to, the dialed IP must be loopback.
	dialLoopbackOnly
)

func (m dialMode) String() string {
	switch m {
	case dialAllowPrivate:
		return "allow_private"
	case dialLoopbackOnly:
		return "loopback_only"
	default:
		return "strict"
	}
}

func modeForAlias(a Alias) dialMode {
	u, err := parseUpstream(a.Upstream)
	if err == nil && isLoopbackHost(u.Hostname()) {
		return dialLoopbackOnly
	}
	if a.AllowPrivate {
		return dialAllowPrivate
	}
	return dialStrict
}

func mustCIDR(s string) *net.IPNet {
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return n
}

// blockedAlways applies to every dial mode: well-known NAT64
// prefixes (an address such as 64:ff9b::169.254.169.254 is just the
// metadata IP wearing a translation costume, so no mode may dial
// them) and specific metadata addresses that hide inside otherwise
// allowed ranges — fd00:ec2::254 is AWS's IPv6 IMDS endpoint and sits
// in ULA space, which dialAllowPrivate would otherwise permit.
var blockedAlways = []*net.IPNet{
	mustCIDR("64:ff9b::/96"),    // NAT64 well-known prefix
	mustCIDR("64:ff9b:1::/48"),  // NAT64 local-use prefix
	mustCIDR("2002::/16"),       // 6to4 (embeds an IPv4 address)
	mustCIDR("2001::/32"),       // Teredo (embeds an IPv4 address)
	mustCIDR("::/96"),           // deprecated IPv4-compatible IPv6 (embeds an IPv4 address; ::1 and :: are classified before this list is consulted)
	mustCIDR("::ffff:0:0:0/96"), // RFC 2765 IPv4-translated (embeds an IPv4 address; distinct from the IPv4-mapped range Go's To4 handles)
	mustCIDR("fec0::/10"),       // deprecated site-local (not covered by Go's IsPrivate)
	mustCIDR("fd00:ec2::/112"),  // AWS IPv6 internal services: metadata (:254), DNS (:253), NTP (:123)
}

var blockedHosts = []net.IP{
	net.ParseIP("fd00:ec2::254"),   // AWS IMDS over IPv6 (also inside fd00:ec2::/112 above)
	net.ParseIP("168.63.129.16"),   // Azure WireServer (sits in public space, so modes alone would pass it)
	net.ParseIP("100.100.100.200"), // Alibaba Cloud IMDS (inside CGNAT, so dialAllowPrivate would pass it)
	net.ParseIP("192.0.0.192"),     // Oracle Cloud legacy IMDS (sits in the 192.0.0.0/24 special-purpose range)
}

// allowPrivateExtra lists ranges dialAllowPrivate refuses on top of
// blockedAlways: "this host" and reserved space are never a LAN
// service, even on a network an operator opted into trusting.
var allowPrivateExtra = []*net.IPNet{
	mustCIDR("0.0.0.0/8"),
	mustCIDR("240.0.0.0/4"),
}

// strictExtra lists ranges dialStrict refuses on top of the generic
// not-loopback / not-private / not-link-local checks: the rest of
// 0.0.0.0/8, CGNAT, benchmarking and reserved space.
var strictExtra = []*net.IPNet{
	mustCIDR("0.0.0.0/8"),
	mustCIDR("100.64.0.0/10"),
	mustCIDR("198.18.0.0/15"),
	mustCIDR("240.0.0.0/4"),
}

func inAny(ip net.IP, nets []*net.IPNet) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ipAllowed is the pure policy behind the dial guard.
func ipAllowed(ip net.IP, mode dialMode) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	// Loopback and unspecified are classified HERE, before the
	// blocked list: ::1 and :: both fall inside the deprecated ::/96
	// range in blockedAlways, and must not be swallowed by it.
	// Loopback belongs to dialLoopbackOnly ONLY: an allow_private
	// alias whose name resolves to 127.0.0.1 must not reach services
	// co-located with the router (a loopback upstream gets
	// dialLoopbackOnly from its configured host, never this way).
	if ip.IsLoopback() {
		return mode == dialLoopbackOnly
	}
	if ip.IsUnspecified() {
		return false
	}
	for _, h := range blockedHosts {
		if ip.Equal(h) {
			return false
		}
	}
	if inAny(ip, blockedAlways) {
		return false
	}
	switch mode {
	case dialLoopbackOnly:
		return ip.IsLoopback()
	case dialAllowPrivate:
		return !inAny(ip, allowPrivateExtra) &&
			!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
			!ip.IsUnspecified() && !ip.IsMulticast()
	default: // dialStrict
		return !ip.IsLoopback() && !ip.IsPrivate() &&
			!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
			!ip.IsUnspecified() && !ip.IsMulticast() &&
			!inAny(ip, strictExtra)
	}
}

func checkDialIP(address string, mode dialMode) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if !ipAllowed(net.ParseIP(host), mode) {
		return fmt.Errorf("dial: destination %s not allowed for this upstream", host)
	}
	return nil
}

// dialContextFor returns a DialContext that enforces one fixed dial
// mode after resolution.
func dialContextFor(mode dialMode) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{
			Timeout: 30 * time.Second,
			Control: func(network, address string, c syscall.RawConn) error {
				return checkDialIP(address, mode)
			},
		}
		return d.DialContext(ctx, network, addr)
	}
}

// newUpstreamClient builds the HTTP client for one dial mode (the
// router keeps one per mode; smoke builds the one for its alias):
//
//   - Proxy is nil. Environment proxy variables would route the
//     connection through an intermediary whose address is all the dial
//     guard could see, defeating the destination checks.
//   - Redirects are never followed. A 30x from an upstream would carry
//     the request (and, for 307/308, the body and the upstream key) to
//     a destination outside the configured allowlist.
//   - The transport is per-mode because http.Transport pools idle
//     connections by (scheme, host, port) only: a connection dialed
//     under dialAllowPrivate could otherwise be silently reused by a
//     dialStrict request to the same host, skipping the dial guard
//     entirely.
func newUpstreamClient(mode dialMode) *http.Client {
	tr := &http.Transport{
		Proxy:       nil,
		DialContext: dialContextFor(mode),
		// MaxIdleConnsPerHost matters as much as the global cap:
		// left at the default (2), a router relaying to essentially
		// ONE upstream host would open a fresh connection — and pay
		// a fresh TLS handshake — for almost every request beyond
		// two concurrent, defeating the pooling this transport
		// exists for.
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
		// A zero TLSHandshakeTimeout is UNLIMITED (the defaults of
		// http.DefaultTransport do not carry over to a hand-built
		// Transport): a peer that completes TCP and then stalls the
		// handshake would otherwise hold the attempt for the full
		// 15-minute overall cap.
		TLSHandshakeTimeout: 10 * time.Second,
		// Cap response headers well below the 10MiB a Transport
		// otherwise tolerates.
		MaxResponseHeaderBytes: 1 << 20,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func NewRouter(cfg *Config) *Router {
	return &Router{
		cfg: cfg,
		clients: map[dialMode]*http.Client{
			dialStrict:       newUpstreamClient(dialStrict),
			dialAllowPrivate: newUpstreamClient(dialAllowPrivate),
			dialLoopbackOnly: newUpstreamClient(dialLoopbackOnly),
		},
		sem:        make(chan struct{}, maxConcurrentChats),
		inflight:   make(chan struct{}, maxInflightRequests),
		bodyBudget: newByteBudget(totalBodyBudgetBytes),
		perSource:  newSourceLimiter(maxInflightPerSource),
	}
}

// maxInflightPerSource bounds how many relay slots one source
// address may hold at once. The router has a single client key by
// design, so this cannot separate key holders from each other —
// what it separates is one runaway (or hostile) source from the
// operator's other clients: it can fill at most half the relay
// semaphore, never all of it. It keys on the TCP peer, so behind
// a front proxy every request carries the proxy's address and
// per-client fairness is the proxy's job in that topology.
const maxInflightPerSource = maxConcurrentChats / 2

// sourceLimiter counts in-flight relays per source address.
type sourceLimiter struct {
	mu  sync.Mutex
	max int
	n   map[string]int
}

func newSourceLimiter(max int) *sourceLimiter {
	return &sourceLimiter{max: max, n: map[string]int{}}
}

func (s *sourceLimiter) acquire(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n[key] >= s.max {
		return false
	}
	s.n[key]++
	return true
}

func (s *sourceLimiter) release(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n[key] <= 1 {
		delete(s.n, key)
	} else {
		s.n[key]--
	}
}

// sourceHost extracts the host part of a peer address for logging
// and per-source accounting. The value comes from the TCP peer,
// never from request headers, so a client cannot spoof it. (Behind
// a front proxy the peer IS the proxy; per-client attribution is
// then read from the proxy's own logs.)
func sourceHost(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		return host
	}
	return addr
}

// --- request handling -----------------------------------------------------

// writeJSONError answers with a JSON body AND an application/json
// content type (http.Error would label the same body text/plain,
// which strict clients reject).
// markClose asks for the connection to be closed once the current
// response is out: the Connection header tells the client not to
// reuse it, and an already-expired read deadline makes the
// server's post-response drain of any unread body fail immediately
// instead of holding the connection (and its listener slot) until
// ReadTimeout. The header alone does NOT skip the drain (verified
// against a live server: the connection stayed open); the deadline
// alone would work, and the pair is belt and braces. Writes are
// unaffected: they use the write deadline, not the read one.
// HTTP/2 is skipped entirely: there a "body" is one stream among
// many on a shared connection, closing buys nothing, and
// connection-scoped signals do not belong in a stream response.
func markClose(w http.ResponseWriter, r *http.Request) {
	if r != nil && r.ProtoMajor >= 2 {
		return
	}
	w.Header().Set("Connection", "close")
	_ = http.NewResponseController(w).SetReadDeadline(time.Now())
}

// writeJSONErrorClose is writeJSONError for responses sent BEFORE
// the request body has been read (auth rejections, method and
// media-type refusals, overload, a failed body read): the
// connection is closed promptly (see markClose) instead of being
// held by a drain of body bytes that may never arrive.
func writeJSONErrorClose(w http.ResponseWriter, r *http.Request, status int, msg string) {
	markClose(w, r)
	writeJSONError(w, status, msg)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (rt *Router) handleChat(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	src := sourceHost(r.RemoteAddr)
	if r.Method != http.MethodPost {
		writeJSONErrorClose(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// Bound total in-flight requests (including slow body uploads)
	// separately from the relay semaphore below.
	select {
	case rt.inflight <- struct{}{}:
		defer func() { <-rt.inflight }()
	default:
		writeJSONErrorClose(w, r, http.StatusServiceUnavailable, "too many concurrent requests")
		return
	}
	// Reserve this request's worst-case body bytes from the global
	// budget BEFORE reading (see totalBodyBudgetBytes). Like the
	// semaphores, an exhausted budget is a 503, not a queue.
	reserve := rt.cfg.MaxBodyBytes
	if reserve > totalBodyBudgetBytes {
		reserve = totalBodyBudgetBytes
	}
	if !rt.bodyBudget.tryAcquire(reserve) {
		writeJSONErrorClose(w, r, http.StatusServiceUnavailable, "too many concurrent requests")
		return
	}
	// The reservation is released EARLY — as soon as the final
	// attempt has sent its body and committed to relaying (tryAlias
	// calls release at that point) — not held for the whole, possibly
	// 15-minute, stream: during relay the live memory is the relay
	// buffers, not the body. The deferred call is the backstop for
	// every other exit; sync.Once makes the pair idempotent.
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { rt.bodyBudget.release(reserve) }) }
	defer release()
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		writeJSONErrorClose(w, r, http.StatusUnsupportedMediaType, "content type must be application/json")
		return
	}
	// Bound the body read itself so a client that never finishes
	// sending cannot hold this handler (or, later, a semaphore slot)
	// open indefinitely.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadDeadline))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rt.cfg.MaxBodyBytes))
	if err == nil {
		// Clear the deadline only on success. On a timeout the
		// (already expired) deadline must STAY on the connection:
		// after this handler returns an error, the server tries to
		// drain whatever body bytes remain before reusing the
		// connection, and a cleared deadline would let that drain —
		// of a body that may never arrive — hold the connection
		// slot indefinitely.
		_ = rc.SetReadDeadline(time.Time{})
	}
	if err != nil {
		// A slow sender (read deadline) is a timeout, not a size
		// violation; the two need different statuses or operators
		// cannot tell a broken client from an oversized one.
		if errors.Is(err, os.ErrDeadlineExceeded) {
			writeJSONErrorClose(w, r, http.StatusRequestTimeout, "request body read timed out")
		} else {
			writeJSONErrorClose(w, r, http.StatusRequestEntityTooLarge, "request body too large or unreadable")
		}
		return
	}
	aliasName, fields, err := parseModelField(body)
	body = nil // the parsed fields are the only copy the attempts need
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		log.Printf("chat alias=invalid status=400 ms=%d remote=%s", time.Since(start).Milliseconds(), src)
		return
	}
	// Only allowlisted fields are forwarded. Everything else in the
	// body reaches the upstream verbatim, and some upstreams read
	// routing directives from fields other than "model" (OpenRouter
	// honours a "models" list, for instance): an unlisted field
	// could silently override the model the alias chose, which is
	// the one decision this router exists to own. Unknown fields
	// are refused, not stripped, so the client learns its request
	// was not relayed as written.
	for name := range fields {
		if !allowedChatFields[name] {
			writeJSONError(w, http.StatusBadRequest, "unsupported field in request body")
			log.Printf("chat alias=invalid status=400 ms=%d field=%s remote=%s", time.Since(start).Milliseconds(), sanitizeForLog(name, 32), src)
			return
		}
	}
	alias, ok := rt.cfg.Aliases[aliasName]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "unknown model alias")
		log.Printf("chat alias=%s status=400 ms=%d remote=%s", safeAliasForLog(aliasName), time.Since(start).Milliseconds(), src)
		return
	}
	// The semaphore guards the upstream relay only, and is taken now
	// that the request is fully read and validated.
	select {
	case rt.sem <- struct{}{}:
		defer func() { <-rt.sem }()
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "too many concurrent requests")
		return
	}
	// And one source may hold at most half of those slots (see
	// maxInflightPerSource): a single client looping long streams
	// must not be able to starve every other client of the relay.
	if !rt.perSource.acquire(src) {
		writeJSONError(w, http.StatusServiceUnavailable, "too many concurrent requests from this source")
		return
	}
	defer rt.perSource.release(src)
	// Attempt order: the alias itself, then its fallback (one level).
	attempts := []struct {
		name  string
		alias Alias
	}{{aliasName, alias}}
	if alias.Fallback != "" {
		attempts = append(attempts, struct {
			name  string
			alias Alias
		}{alias.Fallback, rt.cfg.Aliases[alias.Fallback]})
	}
	used := ""
	lastStatus := 0
	sent := false
	for i, at := range attempts {
		status, s, retryable, err := rt.tryAlias(w, r, at.alias, fields, release)
		lastStatus = status
		if s {
			sent = true
		}
		if err == nil {
			used = at.name
			break
		}
		log.Printf("upstream alias=%s attempt=%d failed: %s", at.name, i+1, sanitizeForLog(err.Error(), 256))
		if !retryable {
			break
		}
	}
	if used == "" && sent {
		// The response already started streaming and then failed.
		// Appending an error JSON here would corrupt the body the
		// client is parsing (a second WriteHeader is ignored by
		// net/http, but the body write is NOT), so the stream simply
		// ends. The summary line records the status the client
		// actually saw; the attempt line above carries the reason.
		log.Printf("chat alias=%s used=- status=%d ms=%d remote=%s incomplete=true", safeAliasForLog(aliasName), lastStatus, time.Since(start).Milliseconds(), src)
		return
	}
	if used == "" {
		writeJSONError(w, http.StatusBadGateway, "upstream unavailable")
		lastStatus = http.StatusBadGateway
	}
	// Bodies and headers (which may carry keys) are never logged.
	// The peer address is: without it, an incident (a source
	// flooding relays, a misconfigured client) cannot be attributed
	// to anyone after the fact.
	log.Printf("chat alias=%s used=%s status=%d ms=%d remote=%s", safeAliasForLog(aliasName), used, lastStatus, time.Since(start).Milliseconds(), src)
}

func (rt *Router) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONErrorClose(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// A GET that nevertheless declares a body is answered normally
	// but on a closing connection: this handler never reads a body,
	// and bytes declared but never sent would otherwise hold the
	// connection in the server's drain until ReadTimeout.
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		markClose(w, r)
	}
	type modelEntry struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}
	resp := struct {
		Object string       `json:"object"`
		Data   []modelEntry `json:"data"`
	}{Object: "list"}
	for _, name := range rt.cfg.AliasNames() {
		resp.Data = append(resp.Data, modelEntry{ID: name, Object: "model", OwnedBy: "llm-router"})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// tryAlias sends the request to one alias's upstream and, on a 2xx-4xx
// response, streams it back. It returns the upstream status, whether
// the response had already been committed to the client (headers
// sent — after that point an error body must NOT be appended), and
// whether a failure is worth retrying against the fallback (transport
// errors, response timeouts and upstream 5xx are; a response already
// streaming to the client is not, because bytes may already have
// reached the caller).
func (rt *Router) tryAlias(w http.ResponseWriter, r *http.Request, alias Alias, fields map[string]json.RawMessage, releaseBudget func()) (int, bool, bool, error) {
	newBody, err := marshalWithModel(fields, alias.Model)
	if err != nil {
		// A marshal failure is this router's own error, identical for
		// every alias: final, and the body budget is done with.
		releaseBudget()
		return 0, false, false, fmt.Errorf("rewrite body: %w", err)
	}
	url, err := chatCompletionsURL(alias.Upstream)
	if err != nil {
		releaseBudget()
		return 0, false, false, fmt.Errorf("build upstream url: %w", err)
	}
	// The cancellable context is created BEFORE the request, and the
	// request is built with it: the idle timer in relayBody cancels
	// this exact context, which is what aborts a body Read blocked on
	// a silent upstream. (Deriving a new context from the response
	// afterwards would cancel nothing — cancellation flows from
	// parent to child, never back up.)
	ctx, cancel := context.WithTimeout(r.Context(), maxUpstreamDuration)
	defer cancel()
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(newBody))
	if err != nil {
		return 0, false, false, err
	}
	upReq.Header.Set("Content-Type", "application/json")
	if accept := r.Header.Get("Accept"); accept != "" {
		upReq.Header.Set("Accept", accept)
	}
	// The upstream gets its own key from its configured source
	// (environment variable or key file) — never the client's
	// router key, and never anything from the incoming headers.
	if key := alias.UpstreamKey(); key != "" {
		upReq.Header.Set("Authorization", "Bearer "+key)
	}
	// dropRequest releases this attempt's copy of the request body
	// once the response is committed to the client. Until it runs,
	// the retention chain resp -> upReq -> GetBody/Body keeps
	// newBody (and, through handleChat, fields) alive for the whole
	// relay — up to the 15-minute stream cap — even though the
	// budget reservation was already returned, which would let many
	// concurrent long streams hold far more body memory than the
	// budget ever accounted for. The request has been fully sent by
	// the time Do returns, and redirects (the only GetBody consumer)
	// are refused, so nothing needs these references any more.
	dropRequest := func() {
		upReq.GetBody = nil
		upReq.Body = nil
		newBody = nil
		clear(fields)
	}
	resp, err := rt.clientFor(modeForAlias(alias)).Do(upReq)
	if err != nil {
		return 0, false, true, err
	}
	defer resp.Body.Close()
	// A 101 is not a chat response: it is the upstream asking to
	// switch this connection to another protocol (websockets and
	// the like), which this router does not speak. Left to the
	// relay paths below it would be written to the client as a
	// 101 of our own, flipping OUR side into upgrade mode and
	// handing the client a raw protocol stream. Treat it as an
	// upstream failure like any other unusable answer.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, false, true, fmt.Errorf("upstream attempted a protocol switch (101)")
	}
	// The idle timer starts NOW, before any body handling: the
	// bounded drains below (5xx, unexpected content type) read the
	// body too, and an upstream that sends headers and then stalls
	// must not hold this attempt until the overall deadline.
	// relayBody keeps resetting the same timer per chunk.
	timer := time.AfterFunc(upstreamIdleTimeout, cancel)
	defer timer.Stop()
	// A declared length already over the cap fails here instead of
	// after streaming megabytes nobody will keep. (Chunked responses
	// have no declared length; relayBody's counter covers those.)
	if resp.ContentLength > maxResponseBytes {
		return resp.StatusCode, false, true, fmt.Errorf("upstream declared content length %d over cap %d", resp.ContentLength, maxResponseBytes)
	}
	if resp.StatusCode >= 500 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, false, true, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	// Content-Type discipline, for EVERY status. The check must see
	// all the values, not Header.Get's first one: a response carrying
	// two Content-Type headers would otherwise relay the second,
	// unexamined, under the allowlist copy below.
	cts := resp.Header.Values("Content-Type")
	if len(cts) > 1 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, false, true, fmt.Errorf("upstream returned %d content-type headers", len(cts))
	}
	ctOK := false
	mt := ""
	ctValue := ""
	if len(cts) == 1 {
		// A parse error disqualifies the header: ParseMediaType
		// returns a usable media type even for a malformed
		// parameter section, so "application/json; junk;
		// text/html" would otherwise pass on the strength of its
		// first token. On success the value forwarded below is a
		// RE-SERIALIZATION of the parsed parts, never the raw
		// header, so what reaches the client is exactly what was
		// validated here.
		if parsed, params, perr := mime.ParseMediaType(cts[0]); perr == nil &&
			(parsed == "application/json" || parsed == "text/event-stream") {
			if formatted := mime.FormatMediaType(parsed, params); formatted != "" {
				mt, ctValue, ctOK = parsed, formatted, true
			}
		}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		// On a success response, only the two media types a chat API
		// legitimately returns are relayed. Anything else (an HTML
		// error page from a middlebox, an SVG, ...) is an upstream
		// failure, not content for the client.
		if !ctOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			return resp.StatusCode, false, true, fmt.Errorf("upstream returned unexpected content type %q", sanitizeForLog(mt, 64))
		}
	} else if !ctOK {
		// Error and redirect statuses keep their status, but a body
		// whose media type is not a chat-API type is replaced by a
		// fixed JSON error instead of being relayed: an HTML page
		// from a middlebox is not the upstream's answer, and relaying
		// it — even under nosniff — hands the client content this
		// router never vetted. A MISSING Content-Type is replaced
		// too: net/http would otherwise sniff the body's first bytes
		// and happily label an HTML error page text/html on the way
		// out, nosniff notwithstanding.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		for _, k := range responseHeaderAllowlist {
			if k == "Content-Type" {
				continue
			}
			for _, v := range resp.Header.Values(k) {
				w.Header().Add(k, v)
			}
		}
		dropRequest()
		releaseBudget()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "upstream returned an unsupported content type"})
		return resp.StatusCode, true, false, nil
	}
	// Only a small allowlist of upstream response headers is passed
	// back. Everything else (Set-Cookie, CORS and security headers the
	// upstream chose for itself, headers named by a Connection token,
	// ...) stays between the router and the upstream.
	for _, k := range responseHeaderAllowlist {
		if k == "Content-Type" {
			continue // set below, from the validated re-serialization
		}
		for _, v := range resp.Header.Values(k) {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Content-Type", ctValue)
	dropRequest()
	// The body has been sent upstream and the response is about to
	// be relayed: the body budget's work is done (see handleChat).
	releaseBudget()
	w.WriteHeader(resp.StatusCode)
	// From here the response is committed to the client (sent=true):
	// if relayBody fails, the caller must not append an error body.
	if err := relayBody(w, ctx, resp, timer); err != nil {
		// The status (and possibly bytes) already went out; a fallback
		// cannot take them back, so this failure is final.
		return resp.StatusCode, true, false, err
	}
	return resp.StatusCode, true, false, nil
}

var responseHeaderAllowlist = []string{
	"Content-Type", "X-Request-Id", "Retry-After",
}

// relayBody streams an upstream response body to the client with two
// guards a plain io.Copy does not have: the upstream must keep
// producing bytes (the caller owns an idle timer that cancels the
// request context, aborting a Read blocked on a silent body; this
// function resets that timer on every chunk), each write to the
// client gets a fresh write deadline, and the total relayed size is
// capped.
func relayBody(w http.ResponseWriter, ctx context.Context, resp *http.Response, timer *time.Timer) error {
	// The attempt context arrives as a parameter rather than via
	// resp.Request: tryAlias drops its references to the request
	// (and with them the request body) before the relay starts.
	rc := http.NewResponseController(w)
	// The per-chunk write deadlines set below live on the shared
	// connection: left in place, they would poison the NEXT request
	// reusing this keep-alive connection (the server's IdleTimeout is
	// longer than the write deadline, so a reused connection could
	// inherit an already-expired deadline). Always clear on exit.
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	var total int64
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("upstream stream stalled or aborted: %w", ctx.Err())
		default:
		}
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			timer.Reset(upstreamIdleTimeout)
			total += int64(n)
			if total > maxResponseBytes {
				return fmt.Errorf("upstream response exceeds %d bytes", maxResponseBytes)
			}
			_ = rc.SetWriteDeadline(time.Now().Add(clientWriteTimeout))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return werr
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

// marshalWithModel re-marshals the fields collected by
// parseModelField with the "model" value replaced by the alias's
// real model. Parsing once and reusing the map (instead of decoding
// the body a second time here) halves the transient copies a large
// body makes. Key order may change; JSON semantics do not depend on
// it.
func marshalWithModel(fields map[string]json.RawMessage, model string) ([]byte, error) {
	raw, err := json.Marshal(model)
	if err != nil {
		return nil, err
	}
	fields["model"] = raw
	// HTML escaping must be OFF: encoding/json otherwise rewrites
	// every "<", ">" and "&" inside the forwarded values as a
	// six-byte \uXXXX sequence, so a body full of "<" comes back
	// out up to ~6x larger than the size the body budget reserved
	// for it. The escaping is a presentation concern for HTML
	// documents; this body is JSON for an API.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(fields); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// maxTopLevelKeys bounds the fields map parseModelField builds: a
// chat request has a handful of top-level keys, and an unbounded
// map of RawMessage copies is a memory amplifier for adversarial
// bodies (many tiny keys inflate several-fold in map overhead).
const maxTopLevelKeys = 1024

// allowedChatFields is the set of top-level chat-completion fields
// the router forwards. It covers the OpenAI chat API's parameters
// (current and legacy); routing-shaped fields ("models",
// "provider", "route", ...) are deliberately absent.
var allowedChatFields = map[string]bool{
	"model": true, "messages": true,
	"temperature": true, "top_p": true, "n": true,
	"stream": true, "stream_options": true, "stop": true,
	"max_tokens": true, "max_completion_tokens": true,
	"presence_penalty": true, "frequency_penalty": true,
	"logit_bias": true, "logprobs": true, "top_logprobs": true,
	"user": true, "seed": true,
	"tools": true, "tool_choice": true, "parallel_tool_calls": true,
	"functions": true, "function_call": true,
	"response_format": true, "modalities": true, "audio": true,
	"reasoning_effort": true, "service_tier": true,
	"metadata": true, "prediction": true,
	// Deliberately absent, beyond the routing-shaped fields:
	// "store" asks the upstream to RETAIN the conversation, and
	// "web_search_options" makes the upstream fetch external web
	// content — side effects beyond relaying a completion, which
	// an operator who wants them can re-enable explicitly.
}

// parseModelField extracts the "model" value with strict key rules.
// encoding/json matches struct fields case-insensitively and lets a
// repeated key silently override earlier ones, so a body such as
// {"model":"main","Model":"other"} could make this router and the
// upstream disagree about which model was requested. Reject those
// shapes instead of guessing: any duplicated top-level key, any
// case-variant of "model", and any trailing data after the object is
// an error.
func parseModelField(body []byte) (string, map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	t, err := dec.Token()
	if err != nil {
		return "", nil, fmt.Errorf("body is not valid JSON")
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return "", nil, fmt.Errorf("body is not a JSON object")
	}
	fields := map[string]json.RawMessage{}
	model := ""
	modelSeen := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", nil, fmt.Errorf("body is not valid JSON")
		}
		key, _ := kt.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", nil, fmt.Errorf("body is not valid JSON")
		}
		if _, dup := fields[key]; dup {
			return "", nil, fmt.Errorf("duplicate key %q", key)
		}
		if len(fields) >= maxTopLevelKeys {
			return "", nil, fmt.Errorf("too many top-level keys (over %d)", maxTopLevelKeys)
		}
		fields[key] = raw
		if key != "model" && strings.EqualFold(key, "model") {
			return "", nil, fmt.Errorf("ambiguous model key %q", key)
		}
		if key == "model" {
			if err := json.Unmarshal(raw, &model); err != nil {
				return "", nil, fmt.Errorf("model is not a string")
			}
			modelSeen = true
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return "", nil, fmt.Errorf("body is not valid JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", nil, fmt.Errorf("trailing data after JSON object")
	}
	if !modelSeen {
		return "", nil, fmt.Errorf("model is missing")
	}
	return model, fields, nil
}

// chatCompletionsURL builds the request URL from the parsed base
// URL instead of string concatenation, so a base that somehow
// carried a query or fragment could not smuggle the path into it
// (config validation already rejects those; this keeps the
// construction honest regardless).
func chatCompletionsURL(upstream string) (string, error) {
	u, err := url.Parse(upstream)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + "/v1/chat/completions"
	return u.String(), nil
}

// sanitizeForLog renders an upstream-supplied string safe and short
// for a log line: control characters are replaced and the result is
// rune-capped, so a hostile or broken upstream cannot bloat or
// forge log lines through a header value.
func sanitizeForLog(s string, maxRunes int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		// unicode.IsPrint excludes the C0 and C1 control ranges
		// AND the format characters (bidi overrides such as
		// U+202E, zero-width marks, unassigned code points):
		// anything a terminal or log viewer could interpret as
		// an instruction rather than text becomes a dot.
		if !unicode.IsPrint(r) {
			r = '.'
		}
		if n >= maxRunes {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// safeAliasForLog renders a client-supplied alias name safe to write
// to logs: a model field is attacker-controlled text and may contain
// secrets or kilobytes of junk, so anything that is not a short,
// plain alias token is logged as a fixed placeholder.
func safeAliasForLog(name string) string {
	if len(name) == 0 || len(name) > 32 || !validAliasChars(name) {
		return "invalid"
	}
	return name
}

// validAliasChars is the alias-name alphabet, shared by config
// validation (operator-chosen names) and log sanitizing (client-
// supplied names).
func validAliasChars(name string) bool {
	for _, ch := range name {
		ok := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return false
		}
	}
	return len(name) > 0
}

// authMiddleware enforces ROUTER_API_KEY on everything except
// /healthz. When the env var is unset the router is open — main()
// refuses to start in that state on a non-loopback address.
func authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Every response from this server, health checks included,
		// carries nosniff: error and status bodies are JSON and must
		// never be reinterpreted as something else by a client.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// DNS-rebinding guard for the keyless mode: with no
		// ROUTER_API_KEY, any web page open in a browser on this
		// machine could point its own hostname at 127.0.0.1 and use
		// (and read) the router as that origin. A request whose Host
		// is not a loopback name did not come from a local client,
		// so refuse it. With a key set, the key itself is the
		// credential and Host adds nothing; with ROUTER_ALLOW_OPEN=1
		// the operator has explicitly accepted a trusted network.
		if effectiveRouterKey() == "" && os.Getenv("ROUTER_ALLOW_OPEN") != "1" {
			// An empty Host (HTTP/1.0-style) is refused too: local
			// clients always name the host they meant to reach.
			if host := hostOnly(r.Host); host == "" || !isLoopbackHost(host) {
				authFailures.record(http.StatusForbidden, sourceHost(r.RemoteAddr))
				writeJSONErrorClose(w, r, http.StatusForbidden, "forbidden host")
				return
			}
		}
		// The /healthz auth bypass exists only while the endpoint
		// actually lives on THIS listener. With a separate health
		// listener configured, main() does not register it here —
		// and the bypass must not survive it: an unauthenticated
		// POST /healthz with a declared-but-unsent body would
		// otherwise sail past auth into the mux's 404 and hold its
		// connection in the drain like any phantom body.
		if r.URL.Path == "/healthz" && os.Getenv("ROUTER_HEALTH_LISTEN") == "" {
			next.ServeHTTP(w, r)
			return
		}
		// Header.Get would silently use the first of several
		// Authorization headers; ambiguity here is refused outright.
		if len(r.Header.Values("Authorization")) > 1 {
			authFailures.record(http.StatusBadRequest, sourceHost(r.RemoteAddr))
			writeJSONErrorClose(w, r, http.StatusBadRequest, "multiple authorization headers")
			return
		}
		if !clientKeyOK(r.Header.Get("Authorization")) {
			authFailures.record(http.StatusUnauthorized, sourceHost(r.RemoteAddr))
			writeJSONErrorClose(w, r, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// authFailures makes authentication rejections visible in the log —
// brute-force attempts and misconfigured clients are otherwise
// invisible — without logging anything the REQUEST supplied: counts
// by status, never header values or paths. The one addition is the
// most recent peer host: it comes from the TCP connection, not from
// request text, and without any source at all a flood cannot be
// attributed. Reports are throttled to at most one line per minute;
// the first failure reports immediately.
var authFailures = &authFailureLog{window: time.Minute}

type authFailureLog struct {
	mu         sync.Mutex
	window     time.Duration
	last       time.Time
	unauth     int
	badRequest int
	forbidden  int
	lastRemote string
}

func (f *authFailureLog) record(status int, remote string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch status {
	case http.StatusUnauthorized:
		f.unauth++
	case http.StatusBadRequest:
		f.badRequest++
	case http.StatusForbidden:
		f.forbidden++
	}
	f.lastRemote = remote
	if time.Since(f.last) >= f.window {
		log.Printf("auth failures since last report: status401=%d status400=%d status403=%d last_remote=%s", f.unauth, f.badRequest, f.forbidden, f.lastRemote)
		f.unauth, f.badRequest, f.forbidden = 0, 0, 0
		f.last = time.Now()
	}
}

// hostOnly extracts the host part of a Host header value, tolerating
// a missing port and bracketed IPv6 literals.
func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}

// routerKey holds the router's own client key when main loaded it
// from the file ROUTER_API_KEY_FILE names; empty means the key
// comes from the ROUTER_API_KEY variable. main sets it once before
// the server starts; nothing else writes it.
var routerKey string

// effectiveRouterKey is the client key from whichever source
// configured it. Keeping the key in a file (a Docker/Kubernetes
// secret mount) keeps it out of the process environment, where
// any child process — or a reader of /proc/<pid>/environ — could
// lift it.
func effectiveRouterKey() string {
	if routerKey != "" {
		return routerKey
	}
	return os.Getenv("ROUTER_API_KEY")
}

// clientKeyOK compares the presented Bearer key with the router key
// in constant time (both sides are hashed first, so the comparison
// does not leak length or prefix information through timing).
func clientKeyOK(rAuth string) bool {
	want := effectiveRouterKey()
	if want == "" {
		return true
	}
	// The "Bearer " scheme is mandatory; a bare key is not accepted.
	got, ok := strings.CutPrefix(rAuth, "Bearer ")
	if !ok {
		return false
	}
	return constantTimeEqual(got, want)
}

func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}
