package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strings"
)

// apiKeyEnvPrefix is the only env namespace an alias may draw its
// upstream key from. Without this, a config could name e.g.
// AWS_SECRET_ACCESS_KEY or ROUTER_API_KEY and the router would ship
// that unrelated secret to the upstream as a Bearer token.
const apiKeyEnvPrefix = "LLM_UPSTREAM_"

// Alias is one named route the app can call (e.g. "main", "fast").
// The app only ever sees alias names; the real upstream and model
// live here, outside the application code.
type Alias struct {
	Upstream  string `json:"upstream"`    // base URL, e.g. http://127.0.0.1:8080 (no path)
	Model     string `json:"model"`       // model name sent to the upstream
	APIKeyEnv string `json:"api_key_env"` // env var holding the upstream key (never the key itself)
	// APIKeyFile names a file holding the upstream key instead —
	// a Docker/Kubernetes secret mount keeps the key out of the
	// process environment, where any child process (or a reader of
	// /proc/<pid>/environ) could lift it. Mutually exclusive with
	// APIKeyEnv: a config that sets both is refused, so there is
	// never a question about which source wins.
	APIKeyFile string `json:"api_key_file,omitempty"`
	Fallback   string `json:"fallback"` // alias name to retry with on upstream failure, "" = none
	// AllowPrivate opts this upstream into resolving to private/CGNAT
	// addresses (e.g. a GPU box on the LAN). Link-local addresses
	// (cloud metadata) stay refused for every alias.
	AllowPrivate bool `json:"allow_private,omitempty"`
}

type Config struct {
	Listen       string           `json:"listen"`         // e.g. ":8080"
	MaxBodyBytes int64            `json:"max_body_bytes"` // request size cap, 0 = default
	Aliases      map[string]Alias `json:"aliases"`
}

const defaultMaxBody = 4 << 20 // 4 MiB

// maxBodyCeiling bounds max_body_bytes itself: the cap exists to
// bound memory, so a config that raises it without limit (or to a
// negative value that some reader might treat as "unlimited") is a
// configuration error.
const maxBodyCeiling = 64 << 20 // 64 MiB

func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields() // a typo like "fallbak" must fail loudly
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config parse: %w", err)
	}
	// dec.More() is not enough here: it reports false for a stray
	// closing token ("}" or "]") at the top level. Require clean EOF,
	// the same check parseModelField applies to request bodies.
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("config parse: trailing data after the JSON object")
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:8080"
	}
	if cfg.MaxBodyBytes < 0 || cfg.MaxBodyBytes > maxBodyCeiling {
		return nil, fmt.Errorf("max_body_bytes %d out of range (0 = default, max %d)", cfg.MaxBodyBytes, maxBodyCeiling)
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = defaultMaxBody
	}
	if len(cfg.Aliases) == 0 {
		return nil, fmt.Errorf("config: no aliases defined")
	}
	for name, a := range cfg.Aliases {
		if len(name) > 64 || !validAliasChars(name) {
			return nil, fmt.Errorf("alias name %q: use 1-64 chars of [A-Za-z0-9._-]", name)
		}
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
	if a.APIKeyEnv != "" && (!strings.HasPrefix(a.APIKeyEnv, apiKeyEnvPrefix) || len(a.APIKeyEnv) == len(apiKeyEnvPrefix)) {
		return fmt.Errorf("alias %q: api_key_env %q must be %s followed by a name", name, a.APIKeyEnv, apiKeyEnvPrefix)
	}
	if a.APIKeyEnv != "" && a.APIKeyFile != "" {
		return fmt.Errorf("alias %q: set only one of api_key_env and api_key_file", name)
	}
	u, err := url.Parse(a.Upstream)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Hostname() == "" {
		// Hostname() too: "https://:8080" has a Host (":8080") but
		// no host in it, and would only fail later, at dial time.
		return fmt.Errorf("alias %q: upstream %q is not a valid base URL", name, a.Upstream)
	}
	// The upstream is a bare base URL. Anything else (credentials in the
	// URL, a path, a query, a fragment) is a config mistake or an attempt
	// to smuggle a different destination past review; reject it.
	if u.User != nil {
		return fmt.Errorf("alias %q: upstream must not contain userinfo", name)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("alias %q: upstream must not contain a path", name)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || strings.ContainsAny(a.Upstream, "?#") {
		// A trailing bare "?" or "#" leaves RawQuery/Fragment empty
		// but still corrupts later URL construction; reject on the
		// raw string as well as the parsed fields.
		return fmt.Errorf("alias %q: upstream must not contain a query or fragment", name)
	}
	// Plain HTTP is allowed only towards loopback (local llama-server etc.).
	// Anything remote must be HTTPS so keys and prompts are not sent in clear.
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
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

// isLoopbackHost reports whether a hostname denotes this machine:
// "localhost" (any case, optional trailing dot) or a loopback IP,
// including the whole 127.0.0.0/8 range and IPv4-mapped IPv6 forms
// such as ::ffff:127.0.0.1.
func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.IsLoopback()
	}
	return ip.IsLoopback()
}

// listenIsLoopback reports whether a listen address binds loopback
// only. An empty host (":8080") binds every interface and is NOT
// loopback.
func listenIsLoopback(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil || host == "" {
		return false
	}
	return isLoopbackHost(host)
}

// UpstreamKey returns the API key for an alias, from the file
// api_key_file names or from the environment variable api_key_env
// names. Keys are never stored in the config file itself and never
// logged. A key file that cannot be read yields "" — the alias then
// calls its upstream keyless, and MissingKeyEnv flags the alias at
// startup, the same as an unset variable.
func (a Alias) UpstreamKey() string {
	if a.APIKeyFile != "" {
		raw, err := os.ReadFile(a.APIKeyFile)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(raw))
	}
	if a.APIKeyEnv == "" {
		return ""
	}
	return os.Getenv(a.APIKeyEnv)
}

// MissingKeyEnv lists every alias whose configured key source — an
// api_key_env variable or an api_key_file — is unset, empty or
// unreadable in this process. Such an alias would call its upstream
// with no key at all — almost always an environment typo — so
// startup warns about it (it is not fatal: a keyless local upstream
// is legitimate when no key source is configured at all).
func (c *Config) MissingKeyEnv() []string {
	var out []string
	for _, name := range c.AliasNames() {
		a := c.Aliases[name]
		switch {
		case a.APIKeyEnv != "" && os.Getenv(a.APIKeyEnv) == "":
			out = append(out, name+" ("+a.APIKeyEnv+")")
		case a.APIKeyFile != "" && a.UpstreamKey() == "":
			out = append(out, name+" (file "+a.APIKeyFile+")")
		}
	}
	return out
}

func (c *Config) AliasNames() []string {
	names := make([]string, 0, len(c.Aliases))
	for n := range c.Aliases {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// parseUpstream parses an alias's upstream base URL. Callers that only
// need the hostname (dial-mode classification) use this instead of
// re-parsing; configuration validation happens in validateAlias.
func parseUpstream(raw string) (*url.URL, error) {
	return url.Parse(raw)
}
