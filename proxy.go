package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"strings"
	"syscall"
	"time"
)

// constantTimeEqual compares two secrets without leaking length or
// prefix information through timing.
func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

var responseHeaderAllowlist = []string{
	"Content-Type", "X-Request-Id", "Retry-After",
}

type Router struct {
	cfg    *Config
	client *http.Client
	sem    chan struct{} // bounds concurrent chat relays
}

const maxConcurrentChats = 128

// dialGuard runs after DNS resolution, on the exact IP being dialed,
// and refuses destinations a configured hostname must never reach:
// link-local addresses (which include cloud metadata endpoints such
// as 169.254.169.254) and the unspecified address. Loopback stays
// allowed: local upstreams are a supported configuration.
func dialGuard(network, address string, c syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("dial: unparseable address %q", address)
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("dial: refusing link-local/unspecified destination %s", host)
	}
	return nil
}

func NewRouter(cfg *Config) *Router {
	dialer := &net.Dialer{
		Timeout: 30 * time.Second,
		Control: dialGuard,
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           dialer.DialContext,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}
	client := &http.Client{
		Transport: tr,
		// A proxy must never chase redirects: a 30x from an upstream
		// would carry the request (and, for 307/308, the body and the
		// upstream key) to a destination outside the configured
		// allowlist. Hand the 30x back to the caller instead.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &Router{cfg: cfg, client: client, sem: make(chan struct{}, maxConcurrentChats)}
}

// rewriteModel swaps the "model" field of a chat request body for the
// upstream model name. All other fields pass through byte-identical.
func rewriteModel(body []byte, model string) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, fmt.Errorf("request body is not a JSON object")
	}
	m, _ := json.Marshal(model)
	fields["model"] = m
	return json.Marshal(fields)
}

// parseModelField extracts the "model" value with strict key rules.
// encoding/json matches struct fields case-insensitively and lets a
// repeated key silently override earlier ones, so a body such as
// {"model":"main","Model":"other"} could make this router and the
// upstream disagree about which model was requested. Reject those
// shapes instead of guessing: any duplicated top-level key, and any
// case-variant of "model", is an error.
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
	if len(name) == 0 || len(name) > 32 {
		return "invalid"
	}
	for _, ch := range name {
		ok := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' ||
			ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return "invalid"
		}
	}
	return name
}

// tryAlias performs one upstream call and streams the response back.
// It returns false without writing anything if the attempt failed in a
// way that makes a fallback retry worthwhile (transport error or 5xx).
func (rt *Router) tryAlias(w http.ResponseWriter, r *http.Request, name string, a Alias, body []byte) bool {
	upstreamBody, err := rewriteModel(body, a.Model)
	if err != nil {
		http.Error(w, `{"error":"invalid request body"}`, http.StatusBadRequest)
		return true // handled; do not fall back on a client error
	}
	url := strings.TrimSuffix(a.Upstream, "/") + "/v1/chat/completions"
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, url, bytes.NewReader(upstreamBody))
	if err != nil {
		log.Printf("alias=%s build request: %v", name, err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	// Never forward the client's router key upstream. If the alias has
	// its own upstream key, attach that one instead.
	if key := a.UpstreamKey(); key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := rt.client.Do(req)
	if err != nil {
		log.Printf("alias=%s upstream error: %v", name, err)
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 {
		// Drain a little so the connection can be reused, then let the
		// caller decide on the fallback.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		log.Printf("alias=%s upstream status=%d", name, resp.StatusCode)
		return false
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
	flushCopy(w, resp.Body)
	return true
}

// flushCopy streams the body, flushing after every chunk so SSE tokens
// reach the client as they arrive instead of in buffered blocks.
func flushCopy(w http.ResponseWriter, body io.Reader) {
	fl, _ := w.(http.Flusher)
	buf := make([]byte, 4096)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func (rt *Router) handleChat(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		http.Error(w, `{"error":"content type must be application/json"}`, http.StatusUnsupportedMediaType)
		return
	}
	select {
	case rt.sem <- struct{}{}:
		defer func() { <-rt.sem }()
	default:
		http.Error(w, `{"error":"too many concurrent requests"}`, http.StatusServiceUnavailable)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rt.cfg.MaxBodyBytes))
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
	used := aliasName
	if !rt.tryAlias(w, r, aliasName, alias, body) {
		if alias.Fallback != "" {
			fb := rt.cfg.Aliases[alias.Fallback]
			used = alias.Fallback
			if !rt.tryAlias(w, r, alias.Fallback, fb, body) {
				http.Error(w, `{"error":"upstream unavailable"}`, http.StatusBadGateway)
			}
		} else {
			http.Error(w, `{"error":"upstream unavailable"}`, http.StatusBadGateway)
		}
	}
	// Note: status here is the router-level outcome; per-alias upstream
	// statuses are logged inside tryAlias. Bodies and headers (which may
	// carry keys) are never logged.
	log.Printf("chat alias=%s used=%s ms=%d", safeAliasForLog(aliasName), used, time.Since(start).Milliseconds())
}

func (rt *Router) handleModels(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	type modelObj struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}
	out := struct {
		Object string     `json:"object"`
		Data   []modelObj `json:"data"`
	}{Object: "list"}
	for _, n := range rt.cfg.AliasNames() {
		out.Data = append(out.Data, modelObj{ID: n, Object: "model", Created: 0, OwnedBy: "llm-router"})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if !clientKeyOK(r.Header.Get("Authorization")) {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
