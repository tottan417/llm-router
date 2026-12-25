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
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

type Router struct {
	cfg    *Config
	client *http.Client
	sem    chan struct{} // bounds concurrent upstream relays
}

const (
	// maxConcurrentChats bounds relays in flight. It is acquired only
	// after the request body has been read and validated: a semaphore
	// taken before the read could be exhausted by slowloris-style
	// clients that never finish sending their body.
	maxConcurrentChats = 128
	// bodyReadDeadline bounds how long a client may take to deliver
	// its request body.
	bodyReadDeadline = 30 * time.Second
	// upstreamIdleTimeout bounds silence on an upstream response body:
	// headers arriving is not enough, the body must keep moving.
	upstreamIdleTimeout = 60 * time.Second
	// clientWriteTimeout bounds each write to the downstream client,
	// refreshed per chunk, so a stalled reader cannot hold a relay
	// open forever.
	clientWriteTimeout = 60 * time.Second
	// maxResponseBytes caps a single upstream response relay.
	maxResponseBytes = 64 << 20
)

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

type dialModeKey struct{}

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

var cgnatRange = func() *net.IPNet {
	_, n, _ := net.ParseCIDR("100.64.0.0/10")
	return n
}()

// ipAllowed is the pure policy behind the dial guard.
func ipAllowed(ip net.IP, mode dialMode) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	switch mode {
	case dialLoopbackOnly:
		return ip.IsLoopback()
	case dialAllowPrivate:
		return !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
			!ip.IsUnspecified() && !ip.IsMulticast()
	default: // dialStrict
		return !ip.IsLoopback() && !ip.IsPrivate() &&
			!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() &&
			!ip.IsUnspecified() && !ip.IsMulticast() &&
			!cgnatRange.Contains(ip)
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

// guardedDialContext enforces the dial mode carried by the request
// context on every dial, after resolution.
func guardedDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	mode, _ := ctx.Value(dialModeKey{}).(dialMode)
	d := &net.Dialer{
		Timeout: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return checkDialIP(address, mode)
		},
	}
	return d.DialContext(ctx, network, addr)
}

// newUpstreamClient builds the one HTTP client configuration every
// upstream call in this program uses (router and smoke alike):
//
//   - Proxy is nil. Environment proxy variables would route the
//     connection through an intermediary whose address is all the dial
//     guard could see, defeating the destination checks.
//   - Redirects are never followed. A 30x from an upstream would carry
//     the request (and, for 307/308, the body and the upstream key) to
//     a destination outside the configured allowlist.
func newUpstreamClient() *http.Client {
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           guardedDialContext,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func withDialMode(ctx context.Context, a Alias) context.Context {
	return context.WithValue(ctx, dialModeKey{}, modeForAlias(a))
}

func NewRouter(cfg *Config) *Router {
	return &Router{cfg: cfg, client: newUpstreamClient(), sem: make(chan struct{}, maxConcurrentChats)}
}

// --- request handling -----------------------------------------------------

func (rt *Router) handleChat(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		http.Error(w, `{"error":"content type must be application/json"}`, http.StatusUnsupportedMediaType)
		return
	}
	// Bound the body read itself so a client that never finishes
	// sending cannot hold this handler (or, later, a semaphore slot)
	// open indefinitely.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyReadDeadline))
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rt.cfg.MaxBodyBytes))
	_ = rc.SetReadDeadline(time.Time{})
	if err != nil {
		http.Error(w, `{"error":"request body too large or unreadable"}`, http.StatusRequestEntityTooLarge)
		return
	}
	aliasName, err := parseModelField(body)
	if err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		log.Printf("chat alias=invalid status=400 ms=%d", time.Since(start).Milliseconds())
		return
	}
	alias, ok := rt.cfg.Aliases[aliasName]
	if !ok {
		http.Error(w, `{"error":"unknown model alias"}`, http.StatusBadRequest)
		log.Printf("chat alias=%s status=400 ms=%d", safeAliasForLog(aliasName), time.Since(start).Milliseconds())
		return
	}
	// The semaphore guards the upstream relay only, and is taken now
	// that the request is fully read and validated.
	select {
	case rt.sem <- struct{}{}:
		defer func() { <-rt.sem }()
	default:
		http.Error(w, `{"error":"too many concurrent requests"}`, http.StatusServiceUnavailable)
		return
	}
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
	for i, at := range attempts {
		status, retryable, err := rt.tryAlias(w, r, at.alias, body)
		if err == nil {
			used = at.name
			_ = status
			break
		}
		log.Printf("upstream alias=%s attempt=%d failed: %v", at.name, i+1, err)
		if !retryable {
			break
		}
	}
	if used == "" {
		// If headers were already sent by a failed streaming attempt,
		// this write is a no-op; the client sees the stream end.
		http.Error(w, `{"error":"upstream unavailable"}`, http.StatusBadGateway)
	}
	// Bodies and headers (which may carry keys) are never logged.
	log.Printf("chat alias=%s used=%s ms=%d", safeAliasForLog(aliasName), used, time.Since(start).Milliseconds())
}

func (rt *Router) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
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
// response, streams it back. It reports whether a failure is worth
// retrying against the fallback (transport errors, response timeouts
// and upstream 5xx are; a response already streaming to the client is
// not, because bytes may already have reached the caller).
func (rt *Router) tryAlias(w http.ResponseWriter, r *http.Request, alias Alias, body []byte) (int, bool, error) {
	newBody, err := rewriteModel(body, alias.Model)
	if err != nil {
		return 0, false, fmt.Errorf("rewrite body: %w", err)
	}
	url := strings.TrimSuffix(alias.Upstream, "/") + "/v1/chat/completions"
	ctx := withDialMode(r.Context(), alias)
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(newBody))
	if err != nil {
		return 0, false, err
	}
	upReq.Header.Set("Content-Type", "application/json")
	upReq.Header.Set("Accept", r.Header.Get("Accept"))
	// The upstream gets its own key from the environment — never the
	// client's router key, and never anything from the incoming headers.
	if alias.APIKeyEnv != "" {
		if key := os.Getenv(alias.APIKeyEnv); key != "" {
			upReq.Header.Set("Authorization", "Bearer "+key)
		}
	}
	resp, err := rt.client.Do(upReq)
	if err != nil {
		return 0, true, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return resp.StatusCode, true, fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	// On a success response, only the two media types a chat API
	// legitimately returns are relayed. Anything else (an HTML error
	// page from a middlebox, an SVG, ...) is an upstream failure, not
	// content for the client. Error and redirect statuses are passed
	// through as-is: a 30x is the client's to see (it is never
	// followed), and error bodies ride under the header allowlist and
	// nosniff.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if mt != "application/json" && mt != "text/event-stream" {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			return resp.StatusCode, true, fmt.Errorf("upstream returned unexpected content type %q", mt)
		}
	}
	// Only a small allowlist of upstream response headers is passed
	// back. Everything else (Set-Cookie, CORS and security headers the
	// upstream chose for itself, headers named by a Connection token,
	// ...) stays between the router and the upstream.
	for _, k := range responseHeaderAllowlist {
		for _, v := range resp.Header.Values(k) {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	if err := relayBody(w, resp); err != nil {
		// The status (and possibly bytes) already went out; a fallback
		// cannot take them back, so this failure is final.
		return resp.StatusCode, false, err
	}
	return resp.StatusCode, false, nil
}

var responseHeaderAllowlist = []string{
	"Content-Type", "X-Request-Id", "Retry-After",
}

// relayBody streams an upstream response body to the client with two
// guards a plain io.Copy does not have: the upstream must keep
// producing bytes (an idle timer cancels the request context, which
// aborts a silent body), each write to the client gets a fresh write
// deadline, and the total relayed size is capped.
func relayBody(w http.ResponseWriter, resp *http.Response) error {
	ctx, cancel := context.WithCancel(resp.Request.Context())
	defer cancel()
	timer := time.AfterFunc(upstreamIdleTimeout, cancel)
	defer timer.Stop()
	rc := http.NewResponseController(w)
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

// rewriteModel returns body with the top-level "model" value replaced.
// Every other field is preserved; the body is re-marshalled from a map,
// so key order may change (JSON semantics do not depend on it).
func rewriteModel(body []byte, model string) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(model)
	if err != nil {
		return nil, err
	}
	m["model"] = raw
	return json.Marshal(m)
}

// parseModelField extracts the "model" value with strict key rules.
// encoding/json matches struct fields case-insensitively and lets a
// repeated key silently override earlier ones, so a body such as
// {"model":"main","Model":"other"} could make this router and the
// upstream disagree about which model was requested. Reject those
// shapes instead of guessing: any duplicated top-level key, any
// case-variant of "model", and any trailing data after the object is
// an error.
func parseModelField(body []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	t, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("body is not valid JSON")
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return "", fmt.Errorf("body is not a JSON object")
	}
	seen := map[string]bool{}
	model := ""
	modelSeen := false
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("body is not valid JSON")
		}
		key, _ := kt.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", fmt.Errorf("body is not valid JSON")
		}
		if seen[key] {
			return "", fmt.Errorf("duplicate key %q", key)
		}
		seen[key] = true
		if key != "model" && strings.EqualFold(key, "model") {
			return "", fmt.Errorf("ambiguous model key %q", key)
		}
		if key == "model" {
			if err := json.Unmarshal(raw, &model); err != nil {
				return "", fmt.Errorf("model is not a string")
			}
			modelSeen = true
		}
	}
	if _, err := dec.Token(); err != nil { // closing '}'
		return "", fmt.Errorf("body is not valid JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", fmt.Errorf("trailing data after JSON object")
	}
	if !modelSeen {
		return "", fmt.Errorf("model is missing")
	}
	return model, nil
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
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		// Header.Get would silently use the first of several
		// Authorization headers; ambiguity here is refused outright.
		if len(r.Header.Values("Authorization")) > 1 {
			http.Error(w, `{"error":"multiple authorization headers"}`, http.StatusBadRequest)
			return
		}
		if !clientKeyOK(r.Header.Get("Authorization")) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// clientKeyOK compares the presented Bearer key with ROUTER_API_KEY in
// constant time (both sides are hashed first, so the comparison does
// not leak length or prefix information through timing).
func clientKeyOK(rAuth string) bool {
	want := os.Getenv("ROUTER_API_KEY")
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
