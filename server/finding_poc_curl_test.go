package server

import (
	"testing"
)

func TestParsePoCCurlJSON(t *testing.T) {
	raw := "```json\n" + `{"steps":[{"curl":"curl -i 'http://dvwa/vulnerabilities/exec/' \\\n  -b 'PHPSESSID=real; security=low'","note":"已注入 Cookie","expected":"uid=33"},{"curl":"   "}]}` + "\n```"
	steps, err := parsePoCCurlJSON(raw)
	if err != nil {
		t.Fatalf("parsePoCCurlJSON unexpected error: %v", err)
	}
	if len(steps) != 1 {
		t.Fatalf("expected 1 non-empty step, got %d", len(steps))
	}
	if steps[0].Curl != "curl -i 'http://dvwa/vulnerabilities/exec/' -b 'PHPSESSID=real; security=low'" {
		t.Fatalf("unexpected curl: %q", steps[0].Curl)
	}
	if steps[0].Note != "已注入 Cookie" || steps[0].Expected != "uid=33" {
		t.Fatalf("unexpected metadata: %+v", steps[0])
	}

	// PHP $_GET inside single quotes must remain permitted.
	phpRaw := `{"steps":[{"curl":"curl -i -X POST 'http://dvwa/vulnerabilities/upload/' -F 'uploaded=@-;filename=cmd.php' <<< '<?php system($_GET[\"cmd\"]); ?>'"}]}`
	phpSteps, err := parsePoCCurlJSON(phpRaw)
	if err != nil || len(phpSteps) != 1 {
		t.Fatalf("expected PHP payload to pass, got steps=%v err=%v", phpSteps, err)
	}

	// Shell $1 / $N / $TOKEN placeholders must be rejected.
	if _, err := parsePoCCurlJSON(`{"steps":[{"curl":"curl -i -b \"PHPSESSID=$1\" 'http://dvwa/'"}]}`); err == nil {
		t.Fatal("expected error when $1 placeholder is emitted")
	}
	if _, err := parsePoCCurlJSON(`{"steps":[{"curl":"curl -i -b \"PHPSESSID=$N\" 'http://dvwa/'"}]}`); err == nil {
		t.Fatal("expected error when $N placeholder is emitted")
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
