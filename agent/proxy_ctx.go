package agent

import (
	"context"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
)

// ProxyAttribution identifies the owning task/intent/role/conversation for a
// dynamically allocated egress shim.
type ProxyAttribution struct {
	TaskID    int64
	IntentID  int64
	AgentRole string
	ConvID    int64
}

// ProxyAllocator allocates a per-run loopback proxy shim bound to attr. The
// returned cleanup func must be deferred after the agent run finishes.
type ProxyAllocator func(attr ProxyAttribution) (addr, caCert string, cleanup func())

type proxyOverride struct {
	addr   string
	caCert string
}

type proxyOverrideKey struct{}

// WithProxyOverride binds an explicit recording-proxy URL and CA cert path to ctx
// for child integrations (e.g. MCP servers and HTTP custom tools) assembled during a run.
func WithProxyOverride(ctx context.Context, addr, caCert string) context.Context {
	addr = strings.TrimSpace(addr)
	caCert = strings.TrimSpace(caCert)
	if addr == "" && caCert == "" {
		return ctx
	}
	return context.WithValue(ctx, proxyOverrideKey{}, proxyOverride{addr: addr, caCert: caCert})
}

// ProxyOverrideFrom reads the per-run proxy override attached by WithProxyOverride.
func ProxyOverrideFrom(ctx context.Context) (addr, caCert string, ok bool) {
	if ctx == nil {
		return "", "", false
	}
	v, ok := ctx.Value(proxyOverrideKey{}).(proxyOverride)
	if !ok || strings.TrimSpace(v.addr) == "" {
		return "", "", false
	}
	return v.addr, v.caCert, true
}

// ProxyEnv builds the subprocess env slice that routes child HTTP/HTTPS/SOCKS
// traffic through proxyAddr and injects caCert into common language/TLS trust bundles.
func ProxyEnv(proxyAddr, caCert string) []string {
	if proxyAddr == "" {
		return nil
	}
	env := []string{
		"HTTP_PROXY=" + proxyAddr, "HTTPS_PROXY=" + proxyAddr,
		"http_proxy=" + proxyAddr, "https_proxy=" + proxyAddr,
		"ALL_PROXY=" + proxyAddr, "all_proxy=" + proxyAddr,
		"NODE_USE_ENV_PROXY=1",
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

func resolveRunProxy(ctx context.Context, alloc ProxyAllocator, baseAddr, baseCA string, attr ProxyAttribution) (context.Context, string, string, func()) {
	cleanup := func() {}
	addr, ca := baseAddr, baseCA
	if alloc != nil {
		a, c, cl := alloc(attr)
		if cl != nil {
			cleanup = cl
		}
		if strings.TrimSpace(a) != "" {
			addr, ca = strings.TrimSpace(a), strings.TrimSpace(c)
		}
	}
	if strings.TrimSpace(addr) != "" {
		ctx = WithProxyOverride(ctx, addr, ca)
	}
	return ctx, addr, ca, cleanup
}

func applyEgressOptions(opts *agentcore.Options, proxyAddr, proxyCACert string, ws WebSearchOpts) {
	if opts == nil {
		return
	}
	opts.EnableWebFetch = true
	opts.WebFetchProxy = proxyAddr
	opts.WebFetchCACert = proxyCACert
	opts.BashEnv = proxyEnv(proxyAddr, proxyCACert)

	opts.EnableWebSearch = ws.Enabled
	opts.WebSearchBackend = ws.Backend
	opts.BraveSearchAPIKey = ws.BraveKey
	opts.TavilySearchAPIKey = ws.TavilyKey
	opts.DeepSeekSearchBaseURL = ws.DeepSeekBaseURL
	opts.DeepSeekSearchAPIKey = ws.DeepSeekAPIKey
	opts.DeepSeekSearchModel = ws.DeepSeekModel
	if ws.Backend == "deepseek" {
		// DeepSeek server-side search calls the LLM endpoint, not external websites.
		opts.WebSearchProxy = ws.Proxy
		return
	}
	if proxyAddr != "" {
		// Route non-DeepSeek web_search backends through the unified recording proxy + CA
		// so search queries also participate in egress capture and rate limiting.
		opts.WebSearchProxy = proxyAddr
		opts.WebSearchCACert = proxyCACert
		return
	}
	opts.WebSearchProxy = ws.Proxy
}

func parseConvID(sessionID string) int64 {
	s := strings.TrimSpace(sessionID)
	s = strings.TrimPrefix(s, "conv-")
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}
