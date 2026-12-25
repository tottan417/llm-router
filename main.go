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
//   - API keys live in environment variables, never in the config file,
//     and are never written to logs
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
	"syscall"
	"time"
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
	// A key that is only whitespace, padded, or very short is treated
	// as a configuration error, not as a weak-but-working key.
	if key := os.Getenv("ROUTER_API_KEY"); key != "" && (strings.TrimSpace(key) != key || len(key) < 16) {
		log.Fatal("refusing to start: ROUTER_API_KEY is whitespace, padded, or shorter than 16 characters. Set a long random key or unset it.")
	}
	// Fail closed: an unauthenticated relay must never be reachable
	// from other machines. Binding a non-loopback address without a
	// router key is a startup error, not a warning. ROUTER_ALLOW_OPEN=1
	// is the explicit escape hatch for a trusted, firewalled network.
	if os.Getenv("ROUTER_API_KEY") == "" && !listenIsLoopback(cfg.Listen) && os.Getenv("ROUTER_ALLOW_OPEN") != "1" {
		log.Fatalf("refusing to start: listen address %q is not loopback and ROUTER_API_KEY is not set. "+
			"Set ROUTER_API_KEY, bind 127.0.0.1, or set ROUTER_ALLOW_OPEN=1 if this network is fully trusted.", cfg.Listen)
	}
	if os.Getenv("ROUTER_API_KEY") == "" {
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
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	srv := &http.Server{
		Addr:    cfg.Listen,
		Handler: authMiddleware(mux),
		// No ReadTimeout/WriteTimeout: chat requests carry large bodies
		// and SSE responses are long-lived by design. Header reads and
		// idle connections are bounded, the body size is capped in the
		// handler, and concurrency is bounded by the router semaphore.
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	for _, m := range cfg.MissingKeyEnv() {
		log.Printf("WARNING: alias %s: the api_key_env variable is not set; that upstream will be called without a key.", m)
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
	// Announced only after the bind succeeded: a port conflict must
	// not be preceded by a "listening" line in the log.
	log.Printf("llm-router listening on %s, aliases=%v", cfg.Listen, cfg.AliasNames())
	ll := &limitListener{Listener: ln, sem: make(chan struct{}, maxListenerConns), done: make(chan struct{})}
	if err := srv.Serve(ll); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

// maxListenerConns bounds simultaneous TCP connections, including
// ones that never finish sending headers.
const maxListenerConns = 2048

// limitListener is a net.Listener that admits at most len(sem)
// simultaneous connections, releasing each slot when its connection
// closes. Accept never wedges on a full semaphore: Close (called by
// http.Server.Shutdown) closes done, and a blocked Accept returns at
// once instead of waiting for existing connections to drain.
type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func (l *limitListener) Accept() (net.Conn, error) {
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
	return &limitConn{Conn: c, sem: l.sem}, nil
}

func (l *limitListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type limitConn struct {
	net.Conn
	sem  chan struct{}
	once sync.Once
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.sem })
	return err
}
