package agent

import (
	"context"
	"os"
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

// egressSpec returns the code-owned, non-editable network-egress & lockdown
// guidance appended to agent system prompts when an egress proxy or container
// lockdown is active, preventing bypass attempts and retry loops on platform
// rate limits or iptables REJECT errors.
func egressSpec(proxyAddr, caCert string) string {
	lockdown := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOCKDOWN")) == "1"
	if strings.TrimSpace(proxyAddr) == "" && !lockdown {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n**出口网络与防死循环规约**：")
	if strings.TrimSpace(proxyAddr) != "" {
		mode := "统一出口代理"
		if strings.TrimSpace(caCert) != "" {
			mode = "统一录制与审计代理"
		}
		b.WriteString("\n- 当前会话已配置" + mode + "并自动注入 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` 及信任证书（`SSL_CERT_FILE`/`CURL_CA_BUNDLE`/`REQUESTS_CA_BUNDLE`）。所有目标探测必须走该代理通道；**禁止** `--noproxy`、`env -u`、清空代理环境变量或手写忽略代理的裸连接来绕过。")
		b.WriteString("\n- 若收到 `【ARTEX 平台限流】`（HTTP 429 / `X-Artex-Guard: ratelimit`），说明触发平台出口频控而非目标 WAF：**禁止**继续高频重试或拉起高并发脚本，应降低并发、稍候再试或转为低频手工/静态验证。")
	}
	if lockdown {
		b.WriteString("\n- 当前容器处于**安全出口隔离模式（iptables 强制白名单出网）**：未走代理直连外部/内网靶标的连接（如 `nmap`/裸 TCP/UDP 发包或忽略代理变量的请求）会被容器防火墙直接 `REJECT`（如 `Connection refused` / `No route to host` / `Operation not permitted`），**这不代表目标端口关闭或目标防御**。**严禁**反复换参数/换脚本重试直连或在容器内尝试修改防火墙规则；应改用遵循 `$HTTP_PROXY`/`$HTTPS_PROXY` 的 HTTP/HTTPS 工具或已开放的 MCP 服务，若某协议无法通过代理则如实记录为环境受限并立即停止无效重试。")
	}
	return b.String()
}
