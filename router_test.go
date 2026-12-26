package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode"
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
		got, _, err := parseModelField([]byte(tc.body))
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
	server      *httptest.Server
	lastAuth    string
	lastBody    string
	status      int
	redirect    string
	contentType string
}

func newStub(status int) *upstreamStub {
	s := &upstreamStub{status: status, contentType: "application/json"}
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.lastAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		s.lastBody = string(b)
		if s.redirect != "" {
			w.Header().Set("Location", s.redirect)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", s.contentType)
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
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSONErrorClose(w, r, http.StatusNotFound, "not found")
	})
	return rt, authMiddleware(mux) // same wiring as main()
}

func postChat(t *testing.T, h http.Handler, body, contentType, auth string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	req.Host = "127.0.0.1:8080" // a local client's Host; httptest's default example.com would trip the rebinding guard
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

func TestIPAllowed(t *testing.T) {
	cases := []struct {
		ip   string
		mode dialMode
		want bool
	}{
		{"127.0.0.1", dialLoopbackOnly, true},
		{"127.0.0.2", dialLoopbackOnly, true},
		{"::1", dialLoopbackOnly, true},
		{"::ffff:127.0.0.1", dialLoopbackOnly, true},
		{"8.8.8.8", dialLoopbackOnly, false},
		{"169.254.169.254", dialLoopbackOnly, false},
		{"169.254.169.254", dialAllowPrivate, false},
		{"169.254.169.254", dialStrict, false},
		{"10.0.0.5", dialAllowPrivate, true},
		{"172.16.0.5", dialAllowPrivate, true},
		{"192.168.1.1", dialAllowPrivate, true},
		{"100.64.0.1", dialAllowPrivate, true},
		{"fd00::1", dialAllowPrivate, true},
		{"127.0.0.1", dialAllowPrivate, false}, // loopback is dialLoopbackOnly's alone, even for allow_private
		{"::ffff:0:a9fe:a9fe", dialStrict, false},
		{"::ffff:0:a9fe:a9fe", dialAllowPrivate, false},
		{"fec0::1", dialAllowPrivate, false},
		{"fec0::1", dialStrict, false},
		{"168.63.129.16", dialStrict, false},
		{"100.100.100.200", dialAllowPrivate, false},
		{"fd00:ec2::123", dialAllowPrivate, false},
		{"10.0.0.5", dialStrict, false},
		{"192.168.1.1", dialStrict, false},
		{"100.64.0.1", dialStrict, false},
		{"127.0.0.1", dialStrict, false},
		{"fd00::1", dialStrict, false},
		{"fe80::1", dialStrict, false},
		{"0.0.0.0", dialStrict, false},
		{"8.8.8.8", dialStrict, true},
		{"1.1.1.1", dialStrict, true},
		// Cloud metadata must be refused in EVERY mode: the IPv6 IMDS
		// address is ULA, not link-local, so range checks alone miss it.
		{"fd00:ec2::254", dialStrict, false},
		{"fd00:ec2::254", dialAllowPrivate, false},
		{"fd00:ec2::254", dialLoopbackOnly, false},
		// NAT64 well-known prefixes embed an IPv4 address; the
		// metadata IP in translation is still the metadata IP.
		{"64:ff9b::a9fe:a9fe", dialStrict, false},
		{"64:ff9b::a9fe:a9fe", dialAllowPrivate, false},
		{"64:ff9b:1::a9fe:a9fe", dialStrict, false},
		{"64:ff9b::808:808", dialStrict, false}, // 8.8.8.8 via NAT64
		// Reserved / special ranges dialStrict must not touch.
		{"0.0.0.1", dialStrict, false},
		{"0.1.2.3", dialStrict, false},
		{"240.0.0.1", dialStrict, false},
		{"198.18.0.5", dialStrict, false},
		// 6to4 and Teredo embed an IPv4 address (here: the metadata
		// IP) and are refused in every mode, like NAT64.
		{"2002:a9fe:a9fe::", dialStrict, false},
		{"2002:a9fe:a9fe::", dialAllowPrivate, false},
		{"2001:0:a9fe:a9fe::", dialStrict, false},
		{"2001:0:a9fe:a9fe::", dialAllowPrivate, false},
		// Deprecated IPv4-compatible IPv6 (::/96) embeds one too —
		// while ::1 itself stays a normal loopback address.
		{"::a9fe:a9fe", dialStrict, false},
		{"::a9fe:a9fe", dialAllowPrivate, false},
		{"::1", dialLoopbackOnly, true},
		{"::1", dialStrict, false},
		// OCI's legacy metadata address is refused in every mode.
		{"192.0.0.192", dialStrict, false},
		{"192.0.0.192", dialAllowPrivate, false},
		{"192.0.0.192", dialLoopbackOnly, false},
		// allow_private still refuses "this host" and reserved space.
		{"0.1.2.3", dialAllowPrivate, false},
		{"240.1.2.3", dialAllowPrivate, false},
		{"255.255.255.255", dialAllowPrivate, false},
	}
	for _, tc := range cases {
		ip := net.ParseIP(tc.ip)
		if got := ipAllowed(ip, tc.mode); got != tc.want {
			t.Errorf("ipAllowed(%s, %d) = %v, want %v", tc.ip, tc.mode, got, tc.want)
		}
	}
}

func TestSafeAliasForLog(t *testing.T) {
	if got := safeAliasForLog("main"); got != "main" {
		t.Errorf("safeAliasForLog(main) = %q", got)
	}
	if got := safeAliasForLog("a.b-c_d"); got != "a.b-c_d" {
		t.Errorf("safeAliasForLog(a.b-c_d) = %q", got)
	}
	for _, bad := range []string{"", "a b", "日本語", "a\nb", strings.Repeat("a", 33), "x;rm"} {
		if got := safeAliasForLog(bad); got != "invalid" {
			t.Errorf("safeAliasForLog(%q) = %q, want invalid", bad, got)
		}
	}
}

func TestSanitizeSnippet(t *testing.T) {
	got := sanitizeSnippet("ok\x1b[31mred\x1b[0m\nnext\x07end", 120)
	if strings.Contains(got, "\x1b") || strings.Contains(got, "\x07") || strings.Contains(got, "\n") {
		t.Errorf("sanitizeSnippet left control characters: %q", got)
	}
	if !strings.Contains(got, "red") || !strings.Contains(got, "next") {
		t.Errorf("sanitizeSnippet dropped printable text: %q", got)
	}
	long := sanitizeSnippet(strings.Repeat("あ", 200), 120)
	if len([]rune(long)) > 120 {
		t.Errorf("sanitizeSnippet did not cap runes: %d", len([]rune(long)))
	}
}

func TestMultipleAuthorizationHeadersRejected(t *testing.T) {
	t.Setenv("ROUTER_API_KEY", "0123456789abcdef")
	h := authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Add("Authorization", "Bearer 0123456789abcdef")
	req.Header.Add("Authorization", "Bearer 0123456789abcdef")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 for duplicate Authorization headers", rec.Code)
	}
}

func TestSemaphoreFullReturns503(t *testing.T) {
	stub := newStub(http.StatusOK)
	defer stub.server.Close()
	rt, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.server.URL, Model: "m"},
	})
	for i := 0; i < maxConcurrentChats; i++ {
		rt.sem <- struct{}{}
	}
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 when the relay semaphore is full", rec.Code)
	}
}

func TestUpstreamContentTypeGate(t *testing.T) {
	stub := newStub(http.StatusOK)
	stub.contentType = "text/html"
	defer stub.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.server.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 when upstream returns text/html", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Error("chat responses must carry X-Content-Type-Options: nosniff")
	}
}

func TestConfigTrailingDataRejected(t *testing.T) {
	base := `{"aliases":{"main":{"upstream":"http://127.0.0.1:9000","model":"m"}}}`
	for _, suffix := range []string{" {}", " garbage", "\n{}", "}", "]"} {
		if _, err := LoadConfig(writeConfig(t, base+suffix)); err == nil {
			t.Errorf("trailing data %q accepted", suffix)
		}
	}
	if _, err := LoadConfig(writeConfig(t, base+"\n")); err != nil {
		t.Errorf("trailing newline rejected: %v", err)
	}
}

func TestMultipleContentTypeHeadersRejected(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Content-Type", "application/json")
		w.Header().Add("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer stub.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 when upstream sends two Content-Type headers", rec.Code)
	}
}

func TestErrorStatusWithBadContentTypeIsReplaced(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`<html><body>middlebox error page</body></html>`))
	}))
	defer stub.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want the upstream's 400 preserved", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type = %q, want the router's application/json replacement", ct)
	}
	if strings.Contains(rec.Body.String(), "middlebox") {
		t.Fatalf("upstream HTML body was relayed: %q", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"error"`) {
		t.Fatalf("replacement body is not the router's JSON error: %q", rec.Body.String())
	}
}

func TestParseModelFieldKeyCap(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"model":"main"`)
	for i := 0; i < maxTopLevelKeys+1; i++ {
		fmt.Fprintf(&sb, `,"key%d":0`, i)
	}
	sb.WriteString(`}`)
	if _, _, err := parseModelField([]byte(sb.String())); err == nil {
		t.Fatal("a body with more than maxTopLevelKeys top-level keys was accepted")
	}
}

func TestConfigUpstreamQueryFragmentRejected(t *testing.T) {
	for _, up := range []string{
		"https://api.example.com?",
		"https://api.example.com#",
		"https://api.example.com?x=1",
		"https://api.example.com#frag",
	} {
		body := `{"aliases":{"main":{"upstream":"` + up + `","model":"m"}}}`
		if _, err := LoadConfig(writeConfig(t, body)); err == nil {
			t.Errorf("upstream %q accepted", up)
		}
	}
}

func TestBodyBudgetReleasedWhenRelayStarts(t *testing.T) {
	old := totalBodyBudgetBytes
	totalBodyBudgetBytes = 1 << 20 // exactly one reservation
	defer func() { totalBodyBudgetBytes = old }()

	release := make(chan struct{})
	streaming := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: x\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-release // hold the stream open
	}))
	defer streaming.Close()
	fast := newStub(http.StatusOK)
	defer fast.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: streaming.URL, Model: "m"},
		"fast": {Upstream: fast.server.URL, Model: "m"},
	})
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		first <- postChat(t, h, `{"model":"main","stream":true,"messages":[]}`, "application/json", "")
	}()
	// The first request is now mid-stream. Its body reservation must
	// already be released, so a second request fits the budget.
	time.Sleep(300 * time.Millisecond)
	rec := postChat(t, h, `{"model":"fast","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("second request status = %d, want 200 (budget released at relay start)", rec.Code)
	}
	close(release)
	if rec := <-first; rec.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", rec.Code)
	}
}

func TestConfigBarePrefixAndBadAliasName(t *testing.T) {
	bare := `{"aliases":{"main":{"upstream":"https://api.example.com","model":"m","api_key_env":"LLM_UPSTREAM_"}}}`
	if _, err := LoadConfig(writeConfig(t, bare)); err == nil {
		t.Error("api_key_env equal to the bare prefix accepted")
	}
	badName := `{"aliases":{"bad name!":{"upstream":"http://127.0.0.1:9000","model":"m"}}}`
	if _, err := LoadConfig(writeConfig(t, badName)); err == nil {
		t.Error("alias name with illegal characters accepted")
	}
}

func TestParseModelFieldTrailingData(t *testing.T) {
	if _, _, err := parseModelField([]byte(`{"model":"main"} {"x":1}`)); err == nil {
		t.Error("trailing JSON object accepted")
	}
	if _, _, err := parseModelField([]byte("{\"model\":\"main\"}  \n")); err != nil {
		t.Errorf("trailing whitespace rejected: %v", err)
	}
}

func TestClientsSeparatedByMode(t *testing.T) {
	rt, _ := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:9000", Model: "m"},
	})
	if rt.clientFor(dialStrict) == rt.clientFor(dialAllowPrivate) {
		t.Error("dial modes share one client/transport: idle connections could cross modes")
	}
	if rt.clientFor(dialStrict) != rt.clientFor(dialStrict) {
		t.Error("clientFor is not stable for a mode")
	}
}

func TestIdleTimeoutAbortsSilentUpstream(t *testing.T) {
	old := upstreamIdleTimeout
	upstreamIdleTimeout = 300 * time.Millisecond
	defer func() { upstreamIdleTimeout = old }()

	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"partial\""))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done() // headers sent, then silence forever
	}))
	defer hang.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: hang.URL, Model: "m"},
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	}()
	select {
	case <-done:
		// The relay aborted on the idle timeout instead of hanging.
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not abort: idle timeout is not wired to the request context")
	}
}

func TestSlowDripUpstreamHitsOverallDeadline(t *testing.T) {
	oldIdle, oldMax := upstreamIdleTimeout, maxUpstreamDuration
	upstreamIdleTimeout = 10 * time.Second // idle never fires: bytes keep coming
	maxUpstreamDuration = 300 * time.Millisecond
	defer func() { upstreamIdleTimeout, maxUpstreamDuration = oldIdle, oldMax }()

	drip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		f, _ := w.(http.Flusher)
		for {
			select {
			case <-r.Context().Done():
				return
			default:
			}
			_, err := w.Write([]byte("x"))
			if err != nil {
				return
			}
			if f != nil {
				f.Flush()
			}
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer drip.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: drip.URL, Model: "m"},
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	}()
	select {
	case <-done:
		// The overall deadline ended the relay despite the steady drip.
	case <-time.After(5 * time.Second):
		t.Fatal("slow-drip upstream was not cut off by the overall deadline")
	}
}

func TestStreamFailureDoesNotAppendErrorJSON(t *testing.T) {
	oldIdle := upstreamIdleTimeout
	upstreamIdleTimeout = 200 * time.Millisecond
	defer func() { upstreamIdleTimeout = oldIdle }()

	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: partial\n\n"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done() // then silence until the router gives up
	}))
	defer stall.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stall.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","stream":true,"messages":[]}`, "application/json", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (the status the client actually saw)", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "data: partial") {
		t.Fatalf("body missing the streamed chunk: %q", body)
	}
	if strings.Contains(body, `"error"`) {
		t.Fatalf("error JSON was appended to the committed stream body: %q", body)
	}
}

func TestStalledErrorBodyDrainIsBounded(t *testing.T) {
	oldIdle := upstreamIdleTimeout
	upstreamIdleTimeout = 200 * time.Millisecond
	defer func() { upstreamIdleTimeout = oldIdle }()

	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("partial error body"))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done() // body never finishes
	}))
	defer stall.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stall.URL, Model: "m"},
	})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	}()
	select {
	case rec := <-done:
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502 after the bounded drain fails over", rec.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("draining a stalled 5xx body was not bounded by the idle timeout")
	}
}

func TestMissingKeyEnvWarning(t *testing.T) {
	t.Setenv("LLM_UPSTREAM_SET_FOR_TEST", "x")
	cfg := &Config{Aliases: map[string]Alias{
		"a": {Upstream: "http://127.0.0.1:1", Model: "m", APIKeyEnv: "LLM_UPSTREAM_SET_FOR_TEST"},
		"b": {Upstream: "http://127.0.0.1:1", Model: "m", APIKeyEnv: "LLM_UPSTREAM_UNSET_FOR_TEST"},
		"c": {Upstream: "http://127.0.0.1:1", Model: "m"},
	}}
	got := cfg.MissingKeyEnv()
	if len(got) != 1 || !strings.Contains(got[0], "b (LLM_UPSTREAM_UNSET_FOR_TEST)") {
		t.Fatalf("MissingKeyEnv = %v, want only alias b", got)
	}
}

func TestLimitListenerCloseUnblocksAccept(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ll := &limitListener{Listener: raw, sem: make(chan struct{}, 1), done: make(chan struct{})}
	// Fill the single slot.
	c1, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	srvConn, err := ll.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer srvConn.Close()
	// The next Accept blocks on the full semaphore...
	acceptErr := make(chan error, 1)
	go func() {
		_, err := ll.Accept()
		acceptErr <- err
	}()
	time.Sleep(100 * time.Millisecond)
	// ...until Close, which must release it immediately.
	_ = ll.Close()
	select {
	case err := <-acceptErr:
		if err == nil {
			t.Fatal("blocked Accept returned nil error after Close")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("blocked Accept did not return after Close")
	}
}

func TestBodyBudgetExhaustionReturns503(t *testing.T) {
	old := totalBodyBudgetBytes
	totalBodyBudgetBytes = 1 << 20 // exactly one routerWith-sized reservation
	defer func() { totalBodyBudgetBytes = old }()

	release := make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[]}`))
	}))
	defer hanging.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: hanging.URL, Model: "m"},
	})
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		first <- postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	}()
	// Give the first request time to reserve the whole budget and
	// block at the upstream; the second must then be refused.
	time.Sleep(300 * time.Millisecond)
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("second request status = %d, want 503 (body budget exhausted)", rec.Code)
	}
	close(release)
	if rec := <-first; rec.Code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", rec.Code)
	}
}

func TestAuthFailuresAreLoggedByCount(t *testing.T) {
	t.Setenv("ROUTER_API_KEY", "testkey1234567890")
	var buf bytes.Buffer
	oldOut, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(oldOut); log.SetFlags(oldFlags) }()
	authFailures.last = time.Time{} // force an immediate report

	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if !strings.Contains(buf.String(), "auth failures") || !strings.Contains(buf.String(), "status401=1") {
		t.Fatalf("auth failure was not logged by count: %q", buf.String())
	}
	if strings.Contains(buf.String(), "Bearer") {
		t.Fatalf("log line leaked header material: %q", buf.String())
	}
}

func TestHostRebindingGuard(t *testing.T) {
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	// Keyless mode: a foreign Host (a rebinding page's origin) is refused.
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Host = "attacker.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("foreign Host status = %d, want 403", rec.Code)
	}
	// A loopback Host passes.
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Host = "localhost:8080"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("loopback Host status = %d, want 200", rec.Code)
	}
	// With a key set, the key is the credential: Host is not checked.
	t.Setenv("ROUTER_API_KEY", "testkey1234567890")
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Host = "router.internal"
	req.Header.Set("Authorization", "Bearer testkey1234567890")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("keyed request with foreign Host status = %d, want 200", rec.Code)
	}
}

func TestUnsupportedFieldRejected(t *testing.T) {
	stub := newStub(http.StatusOK)
	defer stub.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.server.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","models":["expensive"],"messages":[]}`, "application/json", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for the routing-shaped field \"models\"", rec.Code)
	}
	rec = postChat(t, h, `{"model":"main","temperature":0.5,"messages":[]}`, "application/json", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 for a standard field", rec.Code)
	}
}

func TestMarshalWithModelDoesNotEscapeHTML(t *testing.T) {
	fields := map[string]json.RawMessage{
		"model":    json.RawMessage(`"main"`),
		"messages": json.RawMessage(`[{"role":"user","content":"<<<<>>>>&&&&"}]`),
	}
	out, err := marshalWithModel(fields, "real-model")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), `\u003c`) || strings.Contains(string(out), `\u0026`) {
		t.Fatalf("output HTML-escapes forwarded values: %s", out)
	}
	if !strings.Contains(string(out), "<<<<>>>>&&&&") {
		t.Fatalf("output lost the literal values: %s", out)
	}
}

func TestErrorStatusWithoutContentTypeIsReplaced(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header()["Content-Type"] = nil // suppress: no CT, and no sniffing on the stub side
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`<html><body>middlebox error page</body></html>`))
	}))
	defer stub.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want the upstream's 400 preserved", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type = %q, want the router's application/json replacement (an absent upstream CT must not let the body be sniffed as HTML)", ct)
	}
	if strings.Contains(rec.Body.String(), "middlebox") {
		t.Fatalf("upstream HTML body was relayed: %q", rec.Body.String())
	}
}

func TestPhantomBodyConnectionIsClosed(t *testing.T) {
	t.Setenv("ROUTER_API_KEY", "testkey1234567890")
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// ReadTimeout is deliberately LONG (30s, as in main): the prompt
	// close must come from the rejection path itself (Connection:
	// close + an expired read deadline), not from ReadTimeout —
	// otherwise this test would pass even without that mechanism.
	srv := &http.Server{Handler: h, ReadTimeout: 30 * time.Second, IdleTimeout: time.Minute}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// Headers declare a 1000-byte body that is never sent, with a
	// bad key: auth answers 401 without reading the body, and the
	// server must not then sit draining the phantom body.
	_, _ = conn.Write([]byte("POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nAuthorization: Bearer wrong\r\nContent-Length: 1000\r\n\r\n"))
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	start := time.Now()
	buf := make([]byte, 4096)
	var got []byte
	for {
		n, err := conn.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	elapsed := time.Since(start)
	if !strings.Contains(string(got), "401") {
		t.Fatalf("did not receive the 401 response: %q", got)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("connection was held %v by the phantom body; the rejection should close it promptly, not at the 30s ReadTimeout", elapsed)
	}
}

func TestPreReadRejectionsCloseConnection(t *testing.T) {
	t.Setenv("ROUTER_API_KEY", "testkey1234567890")
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	// Auth rejection (body never read): Connection: close must be
	// set so the server skips draining a possibly-phantom body.
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"main"}`))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if got := rec.Header().Get("Connection"); got != "close" {
		t.Fatalf("401 response Connection = %q, want close", got)
	}
	// Wrong media type with a valid key: also a pre-read rejection.
	req = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`x`))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Authorization", "Bearer testkey1234567890")
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415", rec.Code)
	}
	if got := rec.Header().Get("Connection"); got != "close" {
		t.Fatalf("415 response Connection = %q, want close", got)
	}
}

func TestEmptyHostRejectedInKeylessMode(t *testing.T) {
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Host = ""
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("empty Host status = %d, want 403", rec.Code)
	}
}

func TestSideEffectFieldsRejected(t *testing.T) {
	stub := newStub(http.StatusOK)
	defer stub.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.server.URL, Model: "m"},
	})
	for _, field := range []string{`"store":true`, `"web_search_options":{}`} {
		rec := postChat(t, h, `{"model":"main","messages":[],`+field+`}`, "application/json", "")
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("field %s: status = %d, want 400", field, rec.Code)
		}
	}
}

func TestMalformedContentTypeParamsRejected(t *testing.T) {
	stub := newStub(http.StatusOK)
	stub.contentType = "application/json; invalid; text/html"
	defer stub.server.Close()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.server.URL, Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (malformed CT params must not pass on the media type alone)", rec.Code)
	}
}

func TestSanitizeForLogStripsFormatChars(t *testing.T) {
	got := sanitizeForLog("a\u202eb\u0085c\u009bd\u200b", 32)
	for _, r := range got {
		if !unicode.IsPrint(r) {
			t.Fatalf("sanitizeForLog left non-print rune %U in %q", r, got)
		}
	}
	if strings.Contains(got, "\u202e") || strings.Contains(got, "\u0085") {
		t.Fatalf("control/format characters survived: %q", got)
	}
}

func TestHealthzWithDeclaredBodyCloses(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.ContentLength = 1000 // declared, never sent
	rec := httptest.NewRecorder()
	healthzHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Connection"); got != "close" {
		t.Fatalf("Connection = %q, want close (the declared body is never read)", got)
	}
}

func TestModelsWithDeclaredBodyCloses(t *testing.T) {
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Host = "127.0.0.1:8080"
	req.ContentLength = 1000
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Connection"); got != "close" {
		t.Fatalf("Connection = %q, want close", got)
	}
}

func TestWriteJSONErrorCloseSkipsHTTP2(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.ProtoMajor = 2
	rec := httptest.NewRecorder()
	writeJSONErrorClose(rec, req, http.StatusUnauthorized, "unauthorized")
	if got := rec.Header().Get("Connection"); got != "" {
		t.Fatalf("HTTP/2 rejection carried Connection: %q, want none", got)
	}
}

func TestEmptyHostnameUpstreamRejected(t *testing.T) {
	dir := t.TempDir()
	good := `{"listen":"127.0.0.1:0","aliases":{"main":{"upstream":"https://:8080","model":"m"}}}`
	p := filepath.Join(dir, "c.json")
	if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("upstream with an empty hostname was accepted")
	}
}

func TestHealthzBypassEndsWithSeparateHealthListener(t *testing.T) {
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	// Without ROUTER_HEALTH_LISTEN the path skips auth (the test
	// mux has no /healthz handler, so it lands on the catch-all:
	// what matters is that it is NOT a 401).
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusUnauthorized {
		t.Fatal("/healthz was auth-checked without a separate health listener")
	}
	// With one configured, the bypass is gone. Keyless, the request
	// lands on the catch-all: a JSON 404 on a promptly closed
	// connection — not net/http's default 404 with its 30s drain.
	t.Setenv("ROUTER_HEALTH_LISTEN", "127.0.0.1:9999")
	req = httptest.NewRequest(http.MethodPost, "/healthz", strings.NewReader(""))
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 once ROUTER_HEALTH_LISTEN is set", rec.Code)
	}
	if got := rec.Header().Get("Connection"); got != "close" {
		t.Fatalf("Connection = %q, want close", got)
	}
	// And with a key configured it is auth-checked like any path.
	t.Setenv("ROUTER_API_KEY", "testkey1234567890")
	req = httptest.NewRequest(http.MethodPost, "/healthz", strings.NewReader(""))
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 with a key configured", rec.Code)
	}
}

func TestUnknownPath404Closes(t *testing.T) {
	t.Setenv("ROUTER_API_KEY", "testkey1234567890")
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	req := httptest.NewRequest(http.MethodPost, "/nope", strings.NewReader("x"))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Authorization", "Bearer testkey1234567890")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if got := rec.Header().Get("Connection"); got != "close" {
		t.Fatalf("Connection = %q, want close", got)
	}
}

func TestInflightFullReturns503(t *testing.T) {
	stub := newStub(http.StatusOK)
	defer stub.server.Close()
	rt, h := routerWith(t, map[string]Alias{
		"main": {Upstream: stub.server.URL, Model: "m"},
	})
	for i := 0; i < maxInflightRequests; i++ {
		rt.inflight <- struct{}{}
	}
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503 when the in-flight cap is full", rec.Code)
	}
}

func TestConfigMaxBodyCeiling(t *testing.T) {
	tooBig := `{"max_body_bytes":104857600,"aliases":{"main":{"upstream":"http://127.0.0.1:9000","model":"m"}}}`
	if _, err := LoadConfig(writeConfig(t, tooBig)); err == nil {
		t.Error("max_body_bytes above the ceiling accepted")
	}
	negative := `{"max_body_bytes":-1,"aliases":{"main":{"upstream":"http://127.0.0.1:9000","model":"m"}}}`
	if _, err := LoadConfig(writeConfig(t, negative)); err == nil {
		t.Error("negative max_body_bytes accepted")
	}
}

func TestModelsEndpoint(t *testing.T) {
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:9000", Model: "m"},
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/models", nil)
	req.Host = "127.0.0.1:8080"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /v1/models status = %d, want 405", rec.Code)
	}
	req = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"main"`) {
		t.Errorf("GET /v1/models = %d %s, want 200 listing main", rec.Code, rec.Body.String())
	}
}

// --- round 15: source caps, OPTIONS *, upstream 101, key files ---

func TestLimitListenerPerSourceCap(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ll := &limitListener{Listener: raw, sem: make(chan struct{}, 16), done: make(chan struct{}), perIPMax: 2}
	defer ll.Close()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ll.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", raw.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c1, c2 := dial(), dial()
	a1 := <-accepted
	a2 := <-accepted
	defer a2.Close()
	defer c1.Close()
	defer c2.Close()
	// A third connection from the same source is refused: the
	// listener closes it instead of handing it to the server.
	c3 := dial()
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = c3.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("third connection from one source was admitted")
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("third connection was left open, not refused")
	}
	// Freeing one of the source's slots admits the next connection.
	a1.Close()
	c4 := dial()
	defer c4.Close()
	select {
	case a4 := <-accepted:
		a4.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("connection after a freed slot was not admitted")
	}
}

func TestOptionsStarGoesThroughAuth(t *testing.T) {
	t.Setenv("ROUTER_API_KEY", "testkey1234567890")
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://127.0.0.1:1", Model: "m"},
	})
	srv := httptest.NewUnstartedServer(h)
	srv.Config.DisableGeneralOptionsHandler = true // the flag main() sets
	srv.Start()
	defer srv.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "OPTIONS * HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	// With net/http's general handler this would be a free 200;
	// routed through the mux it is an auth rejection like any
	// other unauthenticated request.
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("OPTIONS * status = %d, want 401", resp.StatusCode)
	}
}

func TestUpstream101Rejected(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				if req, err := http.ReadRequest(br); err == nil {
					_, _ = io.Copy(io.Discard, req.Body)
				}
				_, _ = fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Type: application/json\r\n\r\n")
				time.Sleep(100 * time.Millisecond)
			}(c)
		}
	}()
	_, h := routerWith(t, map[string]Alias{
		"main": {Upstream: "http://" + ln.Addr().String(), Model: "m"},
	})
	rec := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502 for an upstream 101", rec.Code)
	}
}

func TestPerSourceInflightCap(t *testing.T) {
	entered := make(chan struct{}, 1)
	releaseUp := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-releaseUp
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer up.Close()
	rt, h := routerWith(t, map[string]Alias{
		"main": {Upstream: up.URL, Model: "m"},
	})
	rt.perSource = newSourceLimiter(1)
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "") }()
	<-entered // the first request now holds the only per-source slot
	rec2 := postChat(t, h, `{"model":"main","messages":[]}`, "application/json", "")
	if rec2.Code != http.StatusServiceUnavailable {
		t.Errorf("second request status = %d, want 503 (per-source cap)", rec2.Code)
	}
	close(releaseUp)
	if rec1 := <-done; rec1.Code != http.StatusOK {
		t.Errorf("first request status = %d, want 200", rec1.Code)
	}
}

func TestAPIKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key.txt")
	if err := os.WriteFile(keyPath, []byte("file-key-1234567890\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"aliases":{"main":{"upstream":"http://127.0.0.1:9000","model":"m","api_key_file":%q}}}`, keyPath)
	cfg, err := LoadConfig(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Aliases["main"].UpstreamKey(); got != "file-key-1234567890" {
		t.Errorf("UpstreamKey = %q, want the file contents trimmed", got)
	}
	if m := cfg.MissingKeyEnv(); len(m) != 0 {
		t.Errorf("MissingKeyEnv = %v, want empty", m)
	}
	both := fmt.Sprintf(`{"aliases":{"main":{"upstream":"http://127.0.0.1:9000","model":"m","api_key_env":"LLM_UPSTREAM_X","api_key_file":%q}}}`, keyPath)
	if _, err := LoadConfig(writeConfig(t, both)); err == nil {
		t.Error("api_key_env and api_key_file together were accepted")
	}
	missing := fmt.Sprintf(`{"aliases":{"main":{"upstream":"http://127.0.0.1:9000","model":"m","api_key_file":%q}}}`, filepath.Join(dir, "nope"))
	cfg2, err := LoadConfig(writeConfig(t, missing))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg2.Aliases["main"].UpstreamKey(); got != "" {
		t.Errorf("UpstreamKey for a missing file = %q, want empty", got)
	}
	if m := cfg2.MissingKeyEnv(); len(m) != 1 {
		t.Errorf("MissingKeyEnv = %v, want the alias flagged", m)
	}
}

func TestRouterKeyVariable(t *testing.T) {
	old := routerKey
	defer func() { routerKey = old }()
	routerKey = "file-loaded-key-123456"
	if !clientKeyOK("Bearer file-loaded-key-123456") {
		t.Error("key loaded from a file was not accepted")
	}
	if clientKeyOK("Bearer something-else-123456") {
		t.Error("a wrong key was accepted")
	}
}
