package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
)

// Alias is one named route the app can call (e.g. "main", "fast").
// The app only ever sees alias names; the real upstream and model
// live here, outside the application code.
type Alias struct {
	Upstream  string `json:"upstream"`    // base URL, e.g. http://127.0.0.1:8080 (no path)
	Model     string `json:"model"`       // model name sent to the upstream
	APIKeyEnv string `json:"api_key_env"` // env var holding the upstream key (never the key itself)
	Fallback  string `json:"fallback"`    // alias name to retry with on upstream failure, "" = none
}

type Config struct {
	Listen       string           `json:"listen"`         // e.g. ":8080"
	MaxBodyBytes int64            `json:"max_body_bytes"` // request size cap, 0 = default
	Aliases      map[string]Alias `json:"aliases"`
}

const defaultMaxBody = 4 << 20 // 4 MiB

func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("config parse: %w", err)
	}
	if cfg.Listen == "" {
		cfg.Listen = ":8080"
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = defaultMaxBody
	}
	if len(cfg.Aliases) == 0 {
		return nil, fmt.Errorf("config: no aliases defined")
	}
	for name, a := range cfg.Aliases {
		if err := validateAlias(name, a, cfg.Aliases); err != nil {
			return nil, err
		}
	}
	return &cfg, nil
}

func validateAlias(name string, a Alias, all map[string]Alias) error {
	if a.Model == "" {
		return fmt.Errorf("alias %q: model is empty", name)
	}
	u, err := url.Parse(a.Upstream)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("alias %q: upstream %q is not a valid base URL", name, a.Upstream)
	}
	// Plain HTTP is allowed only towards loopback (local llama-server etc.).
	// Anything remote must be HTTPS so keys and prompts are not sent in clear.
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return fmt.Errorf("alias %q: http upstream %q is not loopback; use https", name, a.Upstream)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("alias %q: unsupported scheme %q", name, u.Scheme)
	}
	if a.Fallback != "" {
		if _, ok := all[a.Fallback]; !ok {
			return fmt.Errorf("alias %q: fallback %q is not a defined alias", name, a.Fallback)
		}
		if a.Fallback == name {
			return fmt.Errorf("alias %q: fallback points to itself", name)
		}
	}
	return nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// UpstreamKey returns the API key for an alias from the environment.
// Keys are never stored in the config file and never logged.
func (a Alias) UpstreamKey() string {
	if a.APIKeyEnv == "" {
		return ""
	}
	return os.Getenv(a.APIKeyEnv)
}

func (c *Config) AliasNames() []string {
	names := make([]string, 0, len(c.Aliases))
	for n := range c.Aliases {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// clientKeyOK reports whether the router's own API key check passes.
// The expected key comes from ROUTER_API_KEY; if it is unset the router
// runs open (and says so at startup) for local-only use.
func clientKeyOK(rAuth string) bool {
	want := os.Getenv("ROUTER_API_KEY")
	if want == "" {
		return true
	}
	got := strings.TrimPrefix(rAuth, "Bearer ")
	return constantTimeEqual(got, want)
}
