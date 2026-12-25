package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// constantTimeEqual compares two secrets without leaking length or
// prefix information through timing.
func constantTimeEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

var hopHeaders = []string{
	"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade",
}

func stripHopHeaders(h http.Header) {
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

type Router struct {
	cfg    *Config
	client *http.Client
}

func NewRouter(cfg *Config) *Router {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 120 * time.Second,
	}
	return &Router{cfg: cfg, client: &http.Client{Transport: tr}}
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

func requestedModel(body []byte) string {
	var probe struct {
		Model string `json:"model"`
	}
	_ = json.Unmarshal(body, &probe)
	return probe.Model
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
	stripHopHeaders(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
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
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rt.cfg.MaxBodyBytes))
	if err != nil {
		http.Error(w, `{"error":"request body too large or unreadable"}`, http.StatusRequestEntityTooLarge)
		return
	}
	aliasName := requestedModel(body)
	alias, ok := rt.cfg.Aliases[aliasName]
	if !ok {
		http.Error(w, `{"error":"unknown model alias"}`, http.StatusBadRequest)
		log.Printf("chat alias=%q status=400 ms=%d", aliasName, time.Since(start).Milliseconds())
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
	log.Printf("chat alias=%s used=%s ms=%d", aliasName, used, time.Since(start).Milliseconds())
}

func (rt *Router) handleModels(w http.ResponseWriter, r *http.Request) {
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
