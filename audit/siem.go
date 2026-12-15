// Package audit provides an asynchronous, non-blocking SIEM audit event sink
// that delivers unredacted security events (traffic exchanges, passthroughs,
// proxy rate-limit hits, and tool-guard verdicts) to JSONL files, Syslog, and
// HTTP webhooks without blocking the hot proxy or tool-execution path.
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// SIEMConfig configures external audit forwarding destinations.
type SIEMConfig struct {
	Enabled        bool              `json:"enabled"`
	FileEnabled    bool              `json:"file_enabled"`
	FilePath       string            `json:"file_path"`
	SyslogEnabled  bool              `json:"syslog_enabled"`
	SyslogNetwork  string            `json:"syslog_network"` // udp | tcp
	SyslogAddr     string            `json:"syslog_addr"`
	SyslogTag      string            `json:"syslog_tag"`
	WebhookEnabled bool              `json:"webhook_enabled"`
	WebhookURL       string            `json:"webhook_url"`
	WebhookTimeoutMs int               `json:"webhook_timeout_ms"`
	WebhookHeaders   map[string]string `json:"webhook_headers,omitempty"`
}

// Event is a structured audit record forwarded to SIEM sinks.
type Event struct {
	Timestamp string         `json:"ts"`
	EventType string         `json:"event_type"` // traffic_exchange | traffic_passthrough | traffic_rate_limited | tool_guard
	TaskID    string         `json:"task_id,omitempty"`
	IntentID  int64          `json:"intent_id,omitempty"`
	AgentRole string         `json:"agent_role,omitempty"`
	ConvID    int64          `json:"conv_id,omitempty"`
	Payload   map[string]any `json:"payload"`
}

const (
	defaultQueueSize        = 4096
	defaultSyslogTag        = "artex-guard"
	defaultWebhookTimeoutMs = 3000
	syslogWriteTimeout      = 3 * time.Second
)

// Sink fans audit events out asynchronously to enabled SIEM targets.
type Sink struct {
	mu      sync.RWMutex
	cfg     SIEMConfig
	client  *http.Client
	ch      chan Event
	done    chan struct{}
	closed  atomic.Bool
	dropped atomic.Int64
	sent    atomic.Int64
	failed  atomic.Int64
	once    sync.Once
}

// NewSink creates and starts a background SIEM audit sink.
func NewSink(cfg SIEMConfig) *Sink {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Trusted infra channel: never route SIEM webhooks through the target pentest proxy.
	tr.Proxy = nil
	s := &Sink{
		cfg:    normalizeConfig(cfg),
		client: &http.Client{Transport: tr},
		ch:     make(chan Event, defaultQueueSize),
		done:   make(chan struct{}),
	}
	go s.loop()
	return s
}

func normalizeConfig(cfg SIEMConfig) SIEMConfig {
	cfg.FilePath = strings.TrimSpace(cfg.FilePath)
	cfg.SyslogNetwork = strings.ToLower(strings.TrimSpace(cfg.SyslogNetwork))
	if cfg.SyslogNetwork == "" {
		cfg.SyslogNetwork = "udp"
	}
	cfg.SyslogAddr = strings.TrimSpace(cfg.SyslogAddr)
	cfg.SyslogTag = strings.TrimSpace(cfg.SyslogTag)
	if cfg.SyslogTag == "" {
		cfg.SyslogTag = defaultSyslogTag
	}
	cfg.WebhookURL = strings.TrimSpace(cfg.WebhookURL)
	if cfg.WebhookTimeoutMs <= 0 {
		cfg.WebhookTimeoutMs = defaultWebhookTimeoutMs
	}
	if cfg.WebhookHeaders != nil {
		clean := make(map[string]string, len(cfg.WebhookHeaders))
		for k, v := range cfg.WebhookHeaders {
			if tk := strings.TrimSpace(k); tk != "" {
				clean[tk] = v
			}
		}
		cfg.WebhookHeaders = clean
	}
	return cfg
}

// ValidateConfig checks user-provided SIEM parameters before persisting.
func ValidateConfig(cfg SIEMConfig) error {
	c := normalizeConfig(cfg)
	if !c.Enabled {
		return nil
	}
	if c.FileEnabled && c.FilePath == "" {
		return errors.New("启用 JSONL 文件外发时 file_path 不能为空")
	}
	if c.SyslogEnabled {
		if c.SyslogNetwork != "udp" && c.SyslogNetwork != "tcp" {
			return fmt.Errorf("syslog_network 仅支持 udp 或 tcp，收到 %q", c.SyslogNetwork)
		}
		if c.SyslogAddr == "" {
			return errors.New("启用 Syslog 外发时 syslog_addr 不能为空")
		}
		if _, _, err := net.SplitHostPort(c.SyslogAddr); err != nil {
			return fmt.Errorf("syslog_addr 格式无效（需 host:port）：%w", err)
		}
	}
	if c.WebhookEnabled {
		if cfg.WebhookTimeoutMs < 0 {
			return errors.New("webhook_timeout_ms 不能为负数")
		}
		u, err := url.Parse(c.WebhookURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("webhook_url 必须是有效的 http:// 或 https:// 地址")
		}
	}
	return nil
}

// UpdateConfig hot-swaps the active SIEM forwarding configuration.
func (s *Sink) UpdateConfig(cfg SIEMConfig) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cfg = normalizeConfig(cfg)
	s.mu.Unlock()
}

// Config returns the current effective SIEM configuration.
func (s *Sink) Config() SIEMConfig {
	if s == nil {
		return SIEMConfig{}
	}
	s.mu.RLock()
	cfg := s.cfg
	s.mu.RUnlock()
	if cfg.WebhookHeaders != nil {
		h := make(map[string]string, len(cfg.WebhookHeaders))
		for k, v := range cfg.WebhookHeaders {
			h[k] = v
		}
		cfg.WebhookHeaders = h
	}
	return cfg
}

// Stats returns delivery counters (sent, failed, dropped).
func (s *Sink) Stats() (sent, failed, dropped int64) {
	if s == nil {
		return 0, 0, 0
	}
	return s.sent.Load(), s.failed.Load(), s.dropped.Load()
}

// Emit enqueues an event for asynchronous SIEM forwarding without blocking callers.
func (s *Sink) Emit(ev Event) {
	if s == nil || s.closed.Load() {
		return
	}
	cfg := s.Config()
	if !cfg.Enabled || (!cfg.FileEnabled && !cfg.SyslogEnabled && !cfg.WebhookEnabled) {
		return
	}
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}
	select {
	case s.ch <- ev:
	default:
		n := s.dropped.Add(1)
		if n == 1 || n%100 == 0 {
			log.Printf("[audit] SIEM 队列已满，已丢弃 %d 条事件", n)
		}
	}
}

// Test delivers one synthetic event synchronously against cfg for operator verification.
func (s *Sink) Test(ctx context.Context, cfg SIEMConfig) error {
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	c := normalizeConfig(cfg)
	if !c.FileEnabled && !c.SyslogEnabled && !c.WebhookEnabled {
		return errors.New("请至少启用一种外发通道（JSONL 文件 / Syslog / Webhook）")
	}
	ev := Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		EventType: "siem_test",
		AgentRole: "system",
		Payload: map[string]any{
			"message": "ARTEX 安全护栏 SIEM 连通性测试",
		},
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.deliverAll(ctx, c, raw)
}

// Close stops accepting new events and flushes buffered events before returning.
func (s *Sink) Close() {
	if s == nil {
		return
	}
	s.once.Do(func() {
		s.closed.Store(true)
		close(s.ch)
		<-s.done
	})
}

func (s *Sink) loop() {
	defer close(s.done)
	for ev := range s.ch {
		cfg := s.Config()
		if !cfg.Enabled {
			continue
		}
		raw, err := json.Marshal(ev)
		if err != nil {
			s.failed.Add(1)
			continue
		}
		callTimeout := syslogWriteTimeout
		if wt := webhookCallTimeout(cfg); wt > callTimeout {
			callTimeout = wt
		}
		ctx, cancel := context.WithTimeout(context.Background(), callTimeout+time.Second)
		err = s.deliverAll(ctx, cfg, raw)
		cancel()
		if err != nil {
			s.failed.Add(1)
			log.Printf("[audit] SIEM 外发失败: %v", err)
		} else {
			s.sent.Add(1)
		}
	}
}

func (s *Sink) deliverAll(ctx context.Context, cfg SIEMConfig, raw []byte) error {
	var errs []error
	if cfg.FileEnabled && cfg.FilePath != "" {
		if err := appendJSONL(cfg.FilePath, raw); err != nil {
			errs = append(errs, fmt.Errorf("jsonl: %w", err))
		}
	}
	if cfg.SyslogEnabled && cfg.SyslogAddr != "" {
		if err := sendSyslog(cfg.SyslogNetwork, cfg.SyslogAddr, cfg.SyslogTag, raw); err != nil {
			errs = append(errs, fmt.Errorf("syslog: %w", err))
		}
	}
	if cfg.WebhookEnabled && cfg.WebhookURL != "" {
		if err := s.sendWebhook(ctx, cfg.WebhookURL, cfg.WebhookHeaders, webhookCallTimeout(cfg), raw); err != nil {
			errs = append(errs, fmt.Errorf("webhook: %w", err))
		}
	}
	return errors.Join(errs...)
}

var fileMu sync.Mutex

func appendJSONL(path string, raw []byte) error {
	fileMu.Lock()
	defer fileMu.Unlock()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	line := make([]byte, len(raw)+1)
	copy(line, raw)
	line[len(raw)] = '\n'
	_, err = f.Write(line)
	return err
}

func sendSyslog(network, addr, tag string, raw []byte) error {
	d := net.Dialer{Timeout: syslogWriteTimeout}
	conn, err := d.Dial(network, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(syslogWriteTimeout))
	host, _ := os.Hostname()
	if host == "" {
		host = "artex"
	}
	// RFC 3164-compatible line with PRI <134> (local0.info).
	msg := fmt.Sprintf("<134>%s %s %s: %s\n", time.Now().UTC().Format(time.Stamp), host, tag, string(raw))
	_, err = io.WriteString(conn, msg)
	return err
}

func webhookCallTimeout(cfg SIEMConfig) time.Duration {
	if cfg.WebhookTimeoutMs > 0 {
		return time.Duration(cfg.WebhookTimeoutMs) * time.Millisecond
	}
	return time.Duration(defaultWebhookTimeoutMs) * time.Millisecond
}

func (s *Sink) sendWebhook(ctx context.Context, rawURL string, headers map[string]string, timeout time.Duration, raw []byte) error {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
