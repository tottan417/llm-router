package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseModelFieldStrict(t *testing.T) {
	cases := []struct {
		name    string
		body    string
		want    string
		wantErr bool
	}{
		{"plain", `{"model":"main","messages":[]}`, "main", false},
		{"duplicate model", `{"model":"main","model":"fast"}`, "", true},
		{"case variant", `{"model":"main","Model":"fast"}`, "", true},
		{"only case variant", `{"Model":"main"}`, "", true},
		{"duplicate other key", `{"model":"main","messages":[],"messages":[]}`, "", true},
		{"missing model", `{"messages":[]}`, "", true},
		{"model not a string", `{"model":42}`, "", true},
		{"not an object", `["model"]`, "", true},
		{"invalid json", `{"model":`, "", true},
	}
	for _, tc := range cases {
		got, err := parseModelField([]byte(tc.body))
		if tc.wantErr && err == nil {
			t.Errorf("%s: expected error, got model %q", tc.name, got)
		}
		if !tc.wantErr && (err != nil || got != tc.want) {
			t.Errorf("%s: got (%q, %v), want %q", tc.name, got, err, tc.want)
		}
	}
}

func TestClientKeyOK(t *testing.T) {
	t.Setenv("ROUTER_API_KEY", "s3cret")
	if !clientKeyOK("Bearer s3cret") {
		t.Error("correct bearer key rejected")
	}
	if clientKeyOK("s3cret") {
		t.Error("bare key without Bearer scheme accepted")
	}
	if clientKeyOK("Bearer wrong") {
		t.Error("wrong key accepted")
	}
	if clientKeyOK("") {
		t.Error("empty header accepted while key is set")
	}
}

func TestClientKeyUnsetPasses(t *testing.T) {
	t.Setenv("ROUTER_API_KEY", "")
	if !clientKeyOK("") {
		t.Error("unset router key should pass (startup guards non-loopback binds)")
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestConfigValidation(t *testing.T) {
	bad := []struct{ name, body string }{
		{"unknown field", `{"listen":"127.0.0.1:8080","fallbak":1,"aliases":{"main":{"upstream":"http://127.0.0.1:9000","model":"m"}}}`},
		{"env without prefix", `{"aliases":{"main":{"upstream":"https://api.example.com","model":"m","api_key_env":"AWS_SECRET_ACCESS_KEY"}}}`},
		{"upstream with path", `{"aliases":{"main":{"upstream":"https://api.example.com/v1","model":"m"}}}`},
		{"upstream with userinfo", `{"aliases":{"main":{"upstream":"https://user:pass@api.example.com","model":"m"}}}`},
		{"upstream with query", `{"aliases":{"main":{"upstream":"https://api.example.com/?x=1","model":"m"}}}`},
		{"http non-loopback", `{"aliases":{"main":{"upstream":"http://api.example.com","model":"m"}}}`},
		{"self fallback", `{"aliases":{"main":{"upstream":"http://127.0.0.1:9000","model":"m","fallback":"main"}}}`},
	}
	for _, tc := range bad {
		if _, err := LoadConfig(writeConfig(t, tc.body)); err == nil {
			t.Errorf("%s: expected config error, got none", tc.name)
		}
	}
	good := []struct{ name, body string }{
		{"127.0.0.2 http", `{"aliases":{"main":{"upstream":"http://127.0.0.2:9000","model":"m"}}}`},
		{"ipv4-mapped loopback", `{"aliases":{"main":{"upstream":"http://[::ffff:127.0.0.1]:9000","model":"m"}}}`},
		{"localhost http", `{"aliases":{"main":{"upstream":"http://localhost:9000","model":"m"}}}`},
		{"prefixed env", `{"aliases":{"main":{"upstream":"https://api.example.com","model":"m","api_key_env":"LLM_UPSTREAM_X"}}}`},
	}
	for _, tc := range good {
		if _, err := LoadConfig(writeConfig(t, tc.body)); err != nil {
			t.Errorf("%s: unexpected config error: %v", tc.name, err)
		}
	}
}

func TestListenIsLoopback(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:8080": true,
		"localhost:8080": true,
		":8080":          false,
		"0.0.0.0:8080":   false,
		"192.168.1.5:80": false,
	}
	for listen, want := range cases {
		if got := listenIsLoopback(listen); got != want {
			t.Errorf("listenIsLoopback(%q) = %v, want %v", listen, got, want)
		}
	}
}

// upstreamStub records what the router sent and replies with a canned
// chat completion, plus headers that must NOT all reach the client.
type upstreamStub struct {
	server   *httptest.Server
	lastAuth string
	lastBody string
	status   int
	redirect string
}

func newStub(status int) *upstreamStub {
	s := &upstreamStub{status: status}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.lastAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		s.lastBody = string(b)
		if s.redirect != "" {
			w.Header().Set("Location", s.redirect)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "req-1")
		w.Header().Set("Set-Cookie", "session=abc")
		w.WriteHeader(s.status)
		_, _ = w.Write([]byte(`{"id":"x","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	return s
}

func routerWith(t *testing.T, aliases map[string]Alias) (*Router, http.Handler) {
	t.Helper()
	cfg := &Config{Listen: "127.0.0.1:0", MaxBodyBytes: defaultMaxBody, Aliases: aliases}
	rt := NewRouter(cfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", rt.handleChat)
	mux.HandleFunc("/v1/models", rt.handleModels)
	return rt, mux
}

func postChat(t *testing.T, h http.Handler, body, contentType, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestChatRewriteHeadersAndKeyHandling(t *testing.T) {
	t.Setenv("LLM_UPSTREAM_MAIN", "upstream-secret")
	stub := newStub(http.StatusOK)
	defer stub.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.server.URL, Model: "real-model", APIKeyEnv: "LLM_UPSTREAM_MAIN"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[{"role":"user","content":"hi"}]}`,
		"application/json", "Bearer client-router-key")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(stub.lastBody, `"model":"real-model"`) {
		t.Errorf("upstream did not receive rewritten model: %s", stub.lastBody)
	}
	if stub.lastAuth != "Bearer upstream-secret" {
		t.Errorf("upstream Authorization = %q, want the alias key", stub.lastAuth)
	}
	if rec.Header().Get("Set-Cookie") != "" {
		t.Error("Set-Cookie from upstream was passed to the client")
	}
	if rec.Header().Get("X-Request-Id") != "req-1" {
		t.Error("allowlisted X-Request-Id was not passed through")
	}
}

func TestChatContentTypeRequired(t *testing.T) {
	stub := newStub(http.StatusOK)
	defer stub.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.server.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main"}`, "text/plain", "")
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("status = %d, want 415", rec.Code)
	}
}

func TestFallbackOn500(t *testing.T) {
	bad := newStub(http.StatusInternalServerError)
	defer bad.server.Close()
	good := newStub(http.StatusOK)
	defer good.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: bad.server.URL, Model: "m1", Fallback: "fast"},
		"fast": {Upstream: good.server.URL, Model: "m2"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 via fallback", rec.Code)
	}
	if !strings.Contains(good.lastBody, `"model":"m2"`) {
		t.Errorf("fallback upstream received wrong body: %s", good.lastBody)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	target := newStub(http.StatusOK)
	defer target.server.Close()
	redir := newStub(http.StatusOK)
	redir.redirect = target.server.URL + "/v1/chat/completions"
	defer redir.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: redir.server.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusFound {
		t.Errorf("status = %d, want the upstream's own 302 (redirect must not be followed)", rec.Code)
	}
	if target.lastBody != "" {
		t.Error("redirect target received the request; the router followed a redirect")
	}
}

func TestModelsEndpoint(t *testing.T) {
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:9000", Model: "m"},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/models", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /v1/models status = %d, want 405", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"main"`) {
		t.Errorf("GET /v1/models = %d %s, want 200 listing main", rec.Code, rec.Body.String())
	}
}
