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
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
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
	rt := NewRouter(cfg)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", rt.handleChat)
	mux.HandleFunc("/v1/models", rt.handleModels)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	if os.Getenv("ROUTER_API_KEY") == "" {
		log.Print("WARNING: ROUTER_API_KEY is not set; the router accepts any caller. Set it unless this is loopback-only use.")
	}
	log.Printf("llm-router listening on %s, aliases=%v", cfg.Listen, cfg.AliasNames())
	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           authMiddleware(mux),
		ReadHeaderTimeout: 30 * time.Second,
	}
	log.Fatal(srv.ListenAndServe())
}
