package audit

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSinkForwardsToJSONLWebhookAndSyslog(t *testing.T) {
	dir := t.TempDir()
	jsonlPath := filepath.Join(dir, "audit", "siem.jsonl")

	var mu sync.Mutex
	var webhookPayloads []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != "secret-123" {
			w.WriteHeader(403)
			return
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(400)
			return
		}
		raw, _ := json.Marshal(body)
		mu.Lock()
		webhookPayloads = append(webhookPayloads, string(raw))
		mu.Unlock()
		w.WriteHeader(202)
	}))
	defer srv.Close()

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	syslogCh := make(chan string, 4)
	go func() {
		buf := make([]byte, 8192)
		for {
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			syslogCh <- string(buf[:n])
		}
	}()

	cfg := SIEMConfig{
		Enabled:        true,
		FileEnabled:    true,
		FilePath:       jsonlPath,
		SyslogEnabled:  true,
		SyslogNetwork:  "udp",
		SyslogAddr:     pc.LocalAddr().String(),
		SyslogTag:      "artex-test",
		WebhookEnabled: true,
		WebhookURL:     srv.URL,
		WebhookHeaders: map[string]string{"X-Token": "secret-123"},
	}
	sink := NewSink(cfg)
	sink.Emit(Event{
		EventType: "traffic_exchange",
		TaskID:    "42",
		IntentID:  9,
		AgentRole: "worker",
		Payload: map[string]any{
			"url":          "https://target.example.com/api",
			"authorization": "Bearer unredacted-token",
		},
	})
	sink.Close()

	data, err := os.ReadFile(jsonlPath)
	if err != nil {
		t.Fatalf("read jsonl: %v", err)
	}
	if !strings.Contains(string(data), "Bearer unredacted-token") || !strings.Contains(string(data), `"task_id":"42"`) {
		t.Fatalf("unexpected jsonl content: %s", string(data))
	}

	mu.Lock()
	gotWebhook := len(webhookPayloads)
	mu.Unlock()
	if gotWebhook != 1 {
		t.Fatalf("webhook payloads = %d, want 1", gotWebhook)
	}

	select {
	case msg := <-syslogCh:
		if !strings.Contains(msg, "artex-test:") || !strings.Contains(msg, "traffic_exchange") {
			t.Fatalf("unexpected syslog message: %q", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for syslog packet")
	}

	sent, failed, dropped := sink.Stats()
	if sent != 1 || failed != 0 || dropped != 0 {
		t.Fatalf("stats = (%d,%d,%d), want (1,0,0)", sent, failed, dropped)
	}
}

func TestValidateConfigRejectsBadInputs(t *testing.T) {
	for _, cfg := range []SIEMConfig{
		{Enabled: true, FileEnabled: true, FilePath: ""},
		{Enabled: true, SyslogEnabled: true, SyslogNetwork: "http", SyslogAddr: "127.0.0.1:514"},
		{Enabled: true, SyslogEnabled: true, SyslogNetwork: "udp", SyslogAddr: "missing-port"},
		{Enabled: true, WebhookEnabled: true, WebhookURL: "ftp://bad.example/hook"},
	} {
		if err := ValidateConfig(cfg); err == nil {
			t.Errorf("expected validation error for %+v", cfg)
		}
	}
	if err := ValidateConfig(SIEMConfig{Enabled: false, WebhookEnabled: true, WebhookURL: "bad"}); err != nil {
		t.Errorf("disabled config should be allowed: %v", err)
	}
}

func TestSinkTestDeliver(t *testing.T) {
	dir := t.TempDir()
	sink := NewSink(SIEMConfig{})
	defer sink.Close()

	cfg := SIEMConfig{
		Enabled:     true,
		FileEnabled: true,
		FilePath:    filepath.Join(dir, "test.jsonl"),
	}
	if err := sink.Test(context.Background(), cfg); err != nil {
		t.Fatalf("Test failed: %v", err)
	}
	b, err := os.ReadFile(cfg.FilePath)
	if err != nil || !strings.Contains(string(b), "siem_test") {
		t.Fatalf("missing test line: %v %s", err, string(b))
	}
}

func TestSinkWebhookTimeoutHonored(t *testing.T) {
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond):
			w.WriteHeader(200)
		case <-r.Context().Done():
		}
	}))
	defer slowSrv.Close()

	sink := NewSink(SIEMConfig{})
	defer sink.Close()

	if err := sink.Test(context.Background(), SIEMConfig{
		Enabled:          true,
		WebhookEnabled:   true,
		WebhookURL:       slowSrv.URL,
		WebhookTimeoutMs: 40,
	}); err == nil {
		t.Fatal("expected webhook timeout error with 40ms timeout against 300ms handler")
	}
}
