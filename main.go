// llm-router: a minimal, dependency-free OpenAI-compatible router.
//
// Applications call fixed alias names ("main", "fast", ...) and this
// router relays the request to the configured upstream model. Swapping
// a model is a config change, never an application change.
//
// Design rules (from the owner's design notes):
//   - standard library only: the attack surface is the config file and
//     this one binary
//   - upstreams are reachable only through configured aliases; remote
//     upstreams must be HTTPS, plain HTTP is loopback-only
//   - API keys live in environment variables or key files, never in
//     the config file, and are never written to logs
//   - the client's router key is never forwarded upstream
//   - a candidate model is promoted only after `smoke` passes
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

func main() {
	log.SetFlags(log.LstdFlags)
	if len(os.Args) > 1 && os.Args[1] == "smoke" {
		fs := flag.NewFlagSet("smoke", flag.ExitOnError)
		cfgPath := fs.String("config", "config.json", "path to config file")
		alias := fs.String("alias", "main", "alias to test")
		_ = fs.Parse(os.Args[2:])
		cfg, err := LoadConfig(*cfgPath)
		if err != nil {
			fmt.Println("smoke: config error:", err)
			os.Exit(2)
		}
		os.Exit(runSmoke(cfg, *alias))
	}

	cfgPath := flag.String("config", "config.json", "path to config file")
	flag.Parse()
	cfg, err := LoadConfig(*cfgPath)
	if err != nil {
		log.Fatal("config error: ", err)
	}
	// The router's own key comes from ROUTER_API_KEY, or from the
	// file ROUTER_API_KEY_FILE names — a secret mount keeps the key
	// out of the process environment, where any child process (or
	// a reader of /proc/<pid>/environ) could lift it. Both sources
	// together are refused: which key a client must present must
	// never be ambiguous.
	if os.Getenv("ROUTER_API_KEY") != "" && os.Getenv("ROUTER_API_KEY_FILE") != "" {
		log.Fatal("refusing to start: set only one of ROUTER_API_KEY and ROUTER_API_KEY_FILE.")
	}
	if path := os.Getenv("ROUTER_API_KEY_FILE"); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			log.Fatal("refusing to start: cannot read ROUTER_API_KEY_FILE: ", err)
		}
		routerKey = strings.TrimRight(string(raw), "\r\n")
	}
	// A key that is only whitespace, padded, or very short is treated
	// as a configuration error, not as a weak-but-working key. Length
	// is counted in characters, not bytes.
	if key := effectiveRouterKey(); key != "" && (strings.TrimSpace(key) != key || utf8.RuneCountInString(key) < 16) {
		log.Fatal("refusing to start: the router key is whitespace, padded, or shorter than 16 characters. Set a long random key or unset it.")
	}
	// TLS is optional and configured as a pair; half a pair is a
	// configuration error, not a silent plain-HTTP start.
	tlsCert, tlsKey := os.Getenv("ROUTER_TLS_CERT"), os.Getenv("ROUTER_TLS_KEY")
	if (tlsCert == "") != (tlsKey == "") {
		log.Fatal("refusing to start: ROUTER_TLS_CERT and ROUTER_TLS_KEY must be set together (or both unset for plain HTTP behind a TLS-terminating proxy).")
	}
	// Fail closed: an unauthenticated relay must never be reachable
	// from other machines. Binding a non-loopback address without a
	// router key is a startup error, not a warning. ROUTER_ALLOW_OPEN=1
	// is the explicit escape hatch for a trusted, firewalled network.
	if effectiveRouterKey() == "" && !listenIsLoopback(cfg.Listen) && os.Getenv("ROUTER_ALLOW_OPEN") != "1" {
		log.Fatalf("refusing to start: listen address %q is not loopback and no router key is set. "+
			"Set ROUTER_API_KEY (or ROUTER_API_KEY_FILE), bind 127.0.0.1, or set ROUTER_ALLOW_OPEN=1 if this network is fully trusted.", cfg.Listen)
	}
	if effectiveRouterKey() == "" {
		if listenIsLoopback(cfg.Listen) {
			log.Print("WARNING: ROUTER_API_KEY is not set; the router accepts any caller on this loopback address.")
		} else {
			log.Printf("WARNING: ROUTER_API_KEY is not set and ROUTER_ALLOW_OPEN=1: the router accepts ANY caller that can reach %s. This must be a fully trusted, firewalled network.", cfg.Listen)
		}
	}
	rt := NewRouter(cfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", rt.handleChat)
	mux.HandleFunc("/v1/models", rt.handleModels)
	// With a separate health listener configured, /healthz leaves
	// the main mux entirely: the unauthenticated endpoint then
	// cannot be used to hold main-listener connections at all.
	if os.Getenv("ROUTER_HEALTH_LISTEN") == "" {
		mux.HandleFunc("/healthz", healthzHandler)
	}
	// Catch-all: an unknown path gets the same treatment as every
	// other pre-read rejection — a JSON body and a promptly closed
	// connection — instead of net/http's default plain-text 404,
	// whose unread-body drain would hold the connection just the
	// same. (Authentication still runs first: the mux sits behind
	// authMiddleware.)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSONErrorClose(w, r, http.StatusNotFound, "not found")
	})
	srv := &http.Server{
		Addr:    cfg.Listen,
		Handler: authMiddleware(mux),
		// ReadTimeout bounds reading a whole request, body included.
		// It exists for the connections the HANDLER never reads: a
		// client that declares a body and never sends it is rejected
		// by auth (or answered) without the body being consumed, and
		// the server's attempt to drain that phantom body before
		// reusing the connection would otherwise wait forever,
		// holding a listener slot. 30s matches the handler's own
		// body-read deadline. It does not bound responses: there is
		// deliberately no WriteTimeout, because SSE streams are
		// long-lived, and the handler never reads the request again
		// once the body is in.
		ReadTimeout: 30 * time.Second,
		// ReadHeaderTimeout is much shorter than ReadTimeout: a
		// request's headers are a few hundred bytes sent at once,
		// and the header phase is exactly where an UNAUTHENTICATED
		// connection can be held — no handler, no semaphore, only
		// the listener cap stands behind it. Five seconds is
		// generous for any real client and cuts the time one
		// connection can squat in that phase sixfold; the per-source
		// cap in limitListener bounds how many slots one address
		// can squat on at all.
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		// DisableGeneralOptionsHandler: net/http otherwise answers
		// "OPTIONS *" itself, ABOVE the handler — no auth, no
		// logging, a free liveness oracle for anyone who can reach
		// the port. Disabled, the request lands on the mux like any
		// other and is auth-checked (401 without the key).
		DisableGeneralOptionsHandler: true,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// atomic.Pointer: the goroutine below reads this while main is
	// still starting the health listener; an unsynchronized plain
	// variable would race (and could lose the health shutdown).
	var healthSrv atomic.Pointer[http.Server]
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// In parallel, sharing the one deadline: run serially, a
		// main server that takes the whole 10s would leave the
		// health server no time at all.
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { defer wg.Done(); _ = srv.Shutdown(shutdownCtx) }()
		if hs := healthSrv.Load(); hs != nil {
			wg.Add(1)
			go func() { defer wg.Done(); _ = hs.Shutdown(shutdownCtx) }()
		}
		wg.Wait()
	}()
	for _, m := range cfg.MissingKeyEnv() {
		log.Printf("WARNING: alias %s: its configured key source is unset, empty or unreadable; that upstream will be called without a key.", m)
	}
	// A large max_body_bytes against the fixed total body budget
	// silently collapses concurrency (at 64MiB, eight requests
	// exhaust it); surface that arithmetic instead of letting it
	// surprise the operator as unexplained 503s.
	if n := totalBodyBudgetBytes / cfg.MaxBodyBytes; n < 32 {
		log.Printf("WARNING: max_body_bytes=%d with the %d-byte total body budget allows at most %d concurrent request bodies; expect 503s under modest concurrency.", cfg.MaxBodyBytes, totalBodyBudgetBytes, n)
	}
	// A fallback that crosses the local/remote boundary changes
	// where prompts go when the primary fails — silently, by design
	// of the fallback mechanism. Say it out loud at startup.
	for _, name := range cfg.AliasNames() {
		a := cfg.Aliases[name]
		if a.Fallback == "" {
			continue
		}
		fb, ok := cfg.Aliases[a.Fallback]
		if !ok {
			continue
		}
		lu, lerr := parseUpstream(a.Upstream)
		lf, ferr := parseUpstream(fb.Upstream)
		if lerr != nil || ferr != nil {
			continue
		}
		// Two crossings are worth saying out loud: the classic
		// local/remote boundary, and any change of dial mode (a
		// LAN-trusted allow_private primary falling back to a
		// strict public API moves prompts OFF the trusted network
		// just as surely, without crossing the loopback line).
		boundary := isLoopbackHost(lu.Hostname()) != isLoopbackHost(lf.Hostname())
		modeChange := modeForAlias(a) != modeForAlias(fb)
		switch {
		case boundary:
			log.Printf("NOTICE: alias %q falls back to %q across the local/remote boundary: if the primary fails, prompts are sent to the %s upstream without further notice.", name, a.Fallback, map[bool]string{true: "local", false: "remote"}[isLoopbackHost(lf.Hostname())])
		case modeChange:
			log.Printf("NOTICE: alias %q falls back to %q under a different network trust mode (%s -> %s): if the primary fails, prompts leave the primary's network zone without further notice.", name, a.Fallback, modeForAlias(a), modeForAlias(fb))
		}
	}
	// The listener itself is capped: connections still in their
	// header phase never reach a handler, so the in-flight semaphore
	// cannot bound them — the accept queue has to. Note the cap is
	// TCP-wide: when it is saturated, health checks arriving on this
	// listener are queued too, so deployments should bound
	// connections at the front proxy as well (or health-check a
	// separate listener).
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		log.Fatal(err)
	}
	// Verify the ACTUAL bound address, not the configured string:
	// listenIsLoopback trusts the name "localhost", but /etc/hosts or
	// a container resolver can point that name at a non-loopback
	// address. An unauthenticated router bound there must not start.
	if effectiveRouterKey() == "" && os.Getenv("ROUTER_ALLOW_OPEN") != "1" {
		if ta, ok := ln.Addr().(*net.TCPAddr); ok && ta.IP != nil && !ta.IP.IsLoopback() {
			_ = ln.Close()
			log.Fatalf("refusing to start: %q resolved to non-loopback address %s and ROUTER_API_KEY is not set.", cfg.Listen, ta.IP)
		}
	}
	// Announced only after the bind succeeded: a port conflict must
	// not be preceded by a "listening" line in the log.
	scheme := "http"
	if tlsCert != "" {
		scheme = "https"
	}
	log.Printf("llm-router listening on %s (%s), aliases=%v", cfg.Listen, scheme, cfg.AliasNames())
	// Optional separate health listener: health checks then never
	// compete with unauthenticated client connections for the main
	// listener's slots, so a flood cannot turn into a health-check
	// failure restart loop. Internal use only — it serves nothing
	// but /healthz and takes no key, by design.
	if healthAddr := os.Getenv("ROUTER_HEALTH_LISTEN"); healthAddr != "" {
		hln, err := net.Listen("tcp", healthAddr)
		if err != nil {
			log.Fatal("health listener: ", err)
		}
		healthMux := http.NewServeMux()
		healthMux.HandleFunc("/healthz", healthzHandler)
		// Same catch-all as the main mux: an unknown path on the
		// health listener (an unauthenticated POST with a body
		// declared but never sent is the interesting case) gets a
		// JSON 404 on a promptly closed connection, not net/http's
		// default 404 with its 30s drain of the 256-slot listener.
		healthMux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			writeJSONErrorClose(w, r, http.StatusNotFound, "not found")
		})
		hs := &http.Server{Handler: healthMux, ReadTimeout: 30 * time.Second, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, DisableGeneralOptionsHandler: true}
		healthSrv.Store(hs)
		hll := &limitListener{Listener: hln, sem: make(chan struct{}, 256), done: make(chan struct{}), perIP: map[string]int{}, perIPMax: 64}
		log.Printf("health listener on %s (separate from the main listener)", healthAddr)
		go func() {
			if ctx.Err() != nil { // same startup-window guard as the main server
				_ = hs.Close()
				return
			}
			if err := hs.Serve(hll); err != nil && err != http.ErrServerClosed {
				log.Printf("health listener stopped: %v", err)
			}
		}()
	}
	// A signal that arrived during startup has already run the
	// shutdown goroutine — against servers that were not serving
	// yet, which makes its Shutdown calls no-ops. Do not then start
	// serving into a process that believes it is stopping.
	if ctx.Err() != nil {
		_ = ln.Close()
		log.Printf("shutdown requested during startup; exiting")
		return
	}
	ll := &limitListener{Listener: ln, sem: make(chan struct{}, maxListenerConns), done: make(chan struct{}), perIP: map[string]int{}, perIPMax: maxConnsPerSource}
	if tlsCert != "" {
		err = srv.ServeTLS(ll, tlsCert, tlsKey)
	} else {
		err = srv.Serve(ll)
	}
	if err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func healthzHandler(w http.ResponseWriter, r *http.Request) {
	// Set here as well as in authMiddleware: the separate health
	// listener does not pass through the middleware.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet {
		writeJSONErrorClose(w, r, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// Answered normally, but on a closing connection when the
	// request declares a body: this handler never reads one, and
	// bytes declared but never sent would otherwise hold the
	// connection in the server's drain until ReadTimeout — on the
	// unauthenticated health listener, that is free slot occupation.
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		markClose(w, r)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// maxListenerConns bounds simultaneous TCP connections, including
// ones that never finish sending headers.
const maxListenerConns = 2048

// maxConnsPerSource bounds how many of those connections ONE source
// address may hold. The global cap alone does not stop a lockout:
// a single unauthenticated address could otherwise take all 2048
// slots with slow or idle connections and leave nothing for
// legitimate clients. 128 is far above anything one real client
// needs (browsers pool ~6 per host; API clients a handful) and far
// below the global cap.
const maxConnsPerSource = 128

// limitListener is a net.Listener that admits at most len(sem)
// simultaneous connections — and at most perIPMax of them from one
// source address — releasing each slot when its connection closes.
// Accept never wedges on a full semaphore: Close (called by
// http.Server.Shutdown) closes done, and a blocked Accept returns at
// once instead of waiting for existing connections to drain.
type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	perIP     map[string]int
	perIPMax  int
	mu        sync.Mutex
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		select {
		case l.sem <- struct{}{}:
		case <-l.done:
			return nil, net.ErrClosed
		}
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.sem
			return nil, err
		}
		key := sourceHost(c.RemoteAddr().String())
		l.mu.Lock()
		if l.perIP == nil {
			l.perIP = map[string]int{}
		}
		if l.perIPMax > 0 && l.perIP[key] >= l.perIPMax {
			// Over this source's share: refuse the connection
			// outright and keep accepting. Looping here is
			// deliberate — returning the connection would hand
			// the server a live socket it believes is usable,
			// and returning an error would stop the listener.
			l.mu.Unlock()
			_ = c.Close()
			<-l.sem
			continue
		}
		l.perIP[key]++
		l.mu.Unlock()
		return &limitConn{Conn: c, sem: l.sem, onClose: func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			if l.perIP[key] <= 1 {
				delete(l.perIP, key)
			} else {
				l.perIP[key]--
			}
		}}, nil
	}
}

func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	sem     chan struct{}
	once    sync.Once
	onClose func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() {
		<-c.sem
		if c.onClose != nil {
			c.onClose()
		}
	})
	return err
}
