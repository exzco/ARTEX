package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/agentcore"
)

func TestProxyEnvEmptyIsNil(t *testing.T) {
	if env := proxyEnv("", ""); env != nil {
		t.Fatalf("proxyEnv(\"\", \"\") = %v, want nil (direct)", env)
	}
}

func TestProxyEnvSetsAllProxyForSocks5(t *testing.T) {
	// Capture-off egress path: a socks5 proxy, no MITM CA. ALL_PROXY must be set
	// (curl reads socks5 only from there), and no CA vars should appear.
	env := proxyEnv("socks5://10.0.0.1:1080", "")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "all_proxy="} {
		if !has(want) {
			t.Errorf("proxyEnv missing %s: %v", want, env)
		}
	}
	if has("SSL_CERT_FILE=") || has("CURL_CA_BUNDLE=") {
		t.Errorf("proxyEnv without CA must not inject CA vars: %v", env)
	}
}

func TestProxyEnvInjectsCAWhenRecording(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:8788", "/data/ca.pem")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"SSL_CERT_FILE=", "CURL_CA_BUNDLE=", "REQUESTS_CA_BUNDLE=", "NODE_EXTRA_CA_CERTS="} {
		if !has(want) {
			t.Errorf("proxyEnv with CA missing %s: %v", want, env)
		}
	}
}

func TestRunProxyAndWebSearchRouting(t *testing.T) {
	cleaned := false
	alloc := func(attr ProxyAttribution) (string, string, func()) {
		if attr.TaskID != 7 || attr.AgentRole != "worker" {
			t.Fatalf("unexpected attr: %+v", attr)
		}
		return "http://127.0.0.1:41234", "/tmp/ca.pem", func() { cleaned = true }
	}
	ctx, addr, ca, cleanup := resolveRunProxy(context.Background(), alloc, "http://127.0.0.1:8788", "/data/ca.pem", ProxyAttribution{
		TaskID:    7,
		AgentRole: "worker",
	})
	if addr != "http://127.0.0.1:41234" || ca != "/tmp/ca.pem" {
		t.Fatalf("got addr=%q ca=%q", addr, ca)
	}
	gotAddr, gotCA, ok := ProxyOverrideFrom(ctx)
	if !ok || gotAddr != addr || gotCA != ca {
		t.Fatalf("ProxyOverrideFrom mismatch: (%q, %q, %v)", gotAddr, gotCA, ok)
	}

	var opts agentcore.Options
	applyEgressOptions(&opts, addr, ca, WebSearchOpts{Enabled: true, Backend: "ddgs", Proxy: "http://10.0.0.1:9999"})
	if opts.WebFetchProxy != addr || opts.WebSearchProxy != addr || opts.WebSearchCACert != ca {
		t.Fatalf("non-deepseek web_search should route via recording proxy shim: %+v", opts)
	}

	var dsOpts agentcore.Options
	applyEgressOptions(&dsOpts, addr, ca, WebSearchOpts{Enabled: true, Backend: "deepseek", Proxy: "http://llm-proxy:8080"})
	if dsOpts.WebSearchProxy != "http://llm-proxy:8080" || dsOpts.WebSearchCACert != "" {
		t.Fatalf("deepseek web_search should use direct/LLM proxy: %+v", dsOpts)
	}

	cleanup()
	if !cleaned {
		t.Fatal("cleanup func not invoked")
	}
}
