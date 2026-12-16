package server

import (
	"testing"
)

func TestParsePoCCurlJSON(t *testing.T) {
	raw := "```json\n{\"steps\":[{\"curl\":\"curl -i 'http://dvwa/vulnerabilities/exec/'\",\"note\":\"已注入 Cookie\",\"expected\":\"uid=33\"},{\"curl\":\"   \"}]}\n```"
	steps, err := parsePoCCurlJSON(raw)
	if err != nil {
		t.Fatalf("parsePoCCurlJSON unexpected error: %v", err)
	}
	if len(steps) != 1 {
		t.Fatalf("expected 1 non-empty step, got %d", len(steps))
	}
	if steps[0].Curl != "curl -i 'http://dvwa/vulnerabilities/exec/'" {
		t.Fatalf("unexpected curl: %q", steps[0].Curl)
	}
	if steps[0].Note != "已注入 Cookie" || steps[0].Expected != "uid=33" {
		t.Fatalf("unexpected metadata: %+v", steps[0])
	}

	if _, err := parsePoCCurlJSON("no json here"); err == nil {
		t.Fatal("expected error for non-json output")
	}
	if _, err := parsePoCCurlJSON(`{"steps":[]}`); err == nil {
		t.Fatal("expected error for empty steps")
	}
}

func TestBoundedUTF8Text(t *testing.T) {
	// Multi-byte UTF-8 boundary must not produce invalid UTF-8 when clipped.
	s := boundedUTF8Text([]byte("你好世界"), 4)
	if s != "你\n...[truncated]" {
		t.Fatalf("unexpected bounded UTF-8 result: %q", s)
	}
	bin := boundedUTF8Text([]byte{0x41, 0x00, 0x42}, 10)
	if bin != "[binary body omitted]" {
		t.Fatalf("expected binary marker, got %q", bin)
	}
}
