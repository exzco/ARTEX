package traffic

import (
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/audit"
)

func reserveFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy %s did not start listening in time", addr)
}

func startLiveTraffic(t *testing.T, cfg RateLimitConfig) (*Traffic, *audit.Sink, string) {
	t.Helper()
	dir := t.TempDir()
	addr := reserveFreeAddr(t)
	tr, err := Open(dir, addr)
	if err != nil {
		t.Fatal(err)
	}
	tr.SetRateLimitConfig(cfg)

	jsonl := filepath.Join(dir, "audit.jsonl")
	sink := audit.NewSink(audit.SIEMConfig{
		Enabled:     true,
		FileEnabled: true,
		FilePath:    jsonl,
	})
	tr.SetAuditSink(sink)

	go func() {
		_ = tr.Start()
	}()
	waitForTCP(t, addr)
	t.Cleanup(func() {
		sink.Close()
		_ = tr.Close()
	})
	return tr, sink, jsonl
}

func TestShimAttributionHTTPAndHTTPS(t *testing.T) {
	tr, sink, jsonl := startLiveTraffic(t, RateLimitConfig{Enabled: false})

	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("http-ok:" + r.URL.Path))
	}))
	defer httpTarget.Close()

	httpsTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https-ok:" + r.URL.Path))
	}))
	defer httpsTarget.Close()

	shim1, err := tr.StartShim(Attribution{TaskID: "task-101", IntentID: 12, AgentRole: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	defer shim1.Close()

	shim2, err := tr.StartShim(Attribution{TaskID: "task-202", AgentRole: "chat", ConvID: 77})
	if err != nil {
		t.Fatal(err)
	}
	defer shim2.Close()

	caBytes, err := os.ReadFile(tr.CACertPath())
	if err != nil {
		t.Fatalf("read proxy CA: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		t.Fatal("invalid proxy CA PEM")
	}

	clientFor := func(proxyAddr string) *http.Client {
		pu, _ := url.Parse(proxyAddr)
		trp := &http.Transport{Proxy: http.ProxyURL(pu)}
		trp.TLSClientConfig = httpsTarget.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		trp.TLSClientConfig.RootCAs = pool
		// InsecureSkipVerify lets MITM connect to httptest self-signed upstream, while
		// client still verifies via MITM CA when RootCAs matches.
		trp.TLSClientConfig.InsecureSkipVerify = true
		return &http.Client{Transport: trp, Timeout: 5 * time.Second}
	}

	resp1, err := clientFor(shim1.Addr()).Get(httpTarget.URL + "/probe-a")
	if err != nil {
		t.Fatalf("shim1 http: %v", err)
	}
	b1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	if string(b1) != "http-ok:/probe-a" {
		t.Fatalf("unexpected body1: %q", string(b1))
	}

	resp2, err := clientFor(shim2.Addr()).Get(httpsTarget.URL + "/probe-b")
	if err != nil {
		t.Fatalf("shim2 https: %v", err)
	}
	b2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(b2) != "https-ok:/probe-b" {
		t.Fatalf("unexpected body2: %q", string(b2))
	}

	rows1, total1, err := tr.Page(PageQuery{TaskID: "task-101", RespMin: -1, RespMax: -1}, 0, 20)
	if err != nil || total1 != 1 || len(rows1) != 1 {
		t.Fatalf("task-101 query: total=%d len=%d err=%v", total1, len(rows1), err)
	}
	if rows1[0].IntentID != 12 || rows1[0].AgentRole != "worker" || rows1[0].PolicyAction != "recorded" {
		t.Fatalf("unexpected attribution row1: %+v", rows1[0])
	}

	rows2, total2, err := tr.Page(PageQuery{TaskID: "task-202", AgentRole: "chat", RespMin: -1, RespMax: -1}, 0, 20)
	if err != nil || total2 != 1 || len(rows2) != 1 {
		t.Fatalf("task-202 query: total=%d len=%d err=%v", total2, len(rows2), err)
	}
	if rows2[0].ConvID != 77 || rows2[0].AgentRole != "chat" || rows2[0].PolicyAction != "recorded" {
		t.Fatalf("unexpected attribution row2: %+v", rows2[0])
	}

	sink.Close()
	siemBytes, err := os.ReadFile(jsonl)
	if err != nil {
		t.Fatalf("read siem jsonl: %v", err)
	}
	siemText := string(siemBytes)
	if !strings.Contains(siemText, `"task_id":"task-101"`) || !strings.Contains(siemText, `"task_id":"task-202"`) {
		t.Fatalf("siem log missing task attribution: %s", siemText)
	}
}

func TestRateLimitSmoothQueueAndPlatform429(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	// Strict burst=1, QPS=2, very short queue timeout=80ms so concurrent burst
	// reliably exercises both smooth pass and 429 overflow + audit logging.
	tr, sink, jsonl := startLiveTraffic(t, RateLimitConfig{
		Enabled:        true,
		DefaultQPS:     2,
		DefaultBurst:   1,
		MaxConcurrency: 2,
		QueueTimeoutMs: 80,
		MaxQueueDepth:  4,
	})

	shim, err := tr.StartShim(Attribution{TaskID: "task-rl", AgentRole: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	defer shim.Close()

	pu, _ := url.Parse(shim.Addr())
	cl := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pu)},
		Timeout:   5 * time.Second,
	}

	var mu sync.Mutex
	var codes []int
	var guardHeaders []string
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := cl.Get(target.URL + "/burst")
			if err != nil {
				t.Errorf("request failed: %v", err)
				return
			}
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
			mu.Lock()
			codes = append(codes, resp.StatusCode)
			guardHeaders = append(guardHeaders, resp.Header.Get("X-Artex-Guard"))
			mu.Unlock()
		}()
	}
	wg.Wait()

	allowedCount, limitedCount := 0, 0
	for i, code := range codes {
		if code == 200 {
			allowedCount++
		} else if code == 429 {
			limitedCount++
			if guardHeaders[i] != "ratelimit" {
				t.Fatalf("429 missing X-Artex-Guard=ratelimit header: %q", guardHeaders[i])
			}
		}
	}
	if allowedCount < 1 || limitedCount < 1 {
		t.Fatalf("expected mix of 200 and 429, got codes=%v", codes)
	}

	limitedRows, total, err := tr.Page(PageQuery{TaskID: "task-rl", PolicyAction: "rate_limited", RespMin: -1, RespMax: -1}, 0, 20)
	if err != nil || total == 0 || len(limitedRows) == 0 {
		t.Fatalf("rate_limited rows not persisted: total=%d err=%v", total, err)
	}

	// Per-task override raising limits allows immediate burst without 429.
	tr.SetTaskRateLimit("task-rl", &TaskRateLimit{QPS: 100, Burst: 20, MaxConcurrency: 10})
	resp, err := cl.Get(target.URL + "/after-override")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200 after override, got %d", resp.StatusCode)
	}

	sink.Close()
	rawSIEM, err := os.ReadFile(jsonl)
	if err != nil {
		t.Fatal(err)
	}
	var foundRL bool
	for _, line := range strings.Split(strings.TrimSpace(string(rawSIEM)), "\n") {
		if line == "" {
			continue
		}
		var ev audit.Event
		if json.Unmarshal([]byte(line), &ev) == nil && ev.EventType == "traffic_rate_limited" {
			foundRL = true
			break
		}
	}
	if !foundRL {
		t.Fatalf("expected traffic_rate_limited SIEM event in %s", string(rawSIEM))
	}
}
