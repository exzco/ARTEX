package server

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

func TestGuardSettingsAndRateLimitAPI(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	dir := t.TempDir()
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })

	m := &Manager{
		dir:         dir,
		pg:          pg,
		assets:      pg.Assets(),
		traffic:     tr,
		tasks:       map[string]*Task{},
		interceptor: intercept.New(pg),
		trafficOn:   true,
		rateLimit:   traffic.DefaultRateLimitConfig(),
	}
	tr.SetRateLimitConfig(m.rateLimit)

	s := &Server{m: m, engine: NewEngine(m), jwtKey: []byte("guard-settings-test-key")}
	h := s.Handler()
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	reqJSON := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Preserve existing DB settings after test.
	prevRL, hadRL, _ := pg.GetSetting(settingRateLimitConfig)
	t.Cleanup(func() {
		if hadRL {
			_ = pg.SetSetting(settingRateLimitConfig, prevRL)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, settingRateLimitConfig)
		}
	})

	// Attempting to disable traffic_capture still keeps mandatory capture true.
	rec := reqJSON("PUT", "/api/settings", map[string]any{
		"traffic_capture": false,
		"rate_limit": map[string]any{
			"enabled":          true,
			"default_qps":      12.5,
			"default_burst":    25,
			"max_concurrency":  8,
			"queue_timeout_ms": 5000,
			"max_queue_depth":  32,
		},
	})
	if rec.Code != 200 {
		t.Fatalf("PUT /api/settings: %d %s", rec.Code, rec.Body.String())
	}
	var settings map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &settings); err != nil {
		t.Fatal(err)
	}
	if capOn, _ := settings["traffic_capture"].(bool); !capOn {
		t.Fatalf("expected mandatory traffic_capture=true, got %v", settings["traffic_capture"])
	}
	if got := tr.GetRateLimitConfig(); got.DefaultQPS != 12.5 || got.MaxConcurrency != 8 {
		t.Fatalf("traffic limiter did not update live: %+v", got)
	}

	// Task creation & PATCH /api/tasks/{id}/rate-limit persistence.
	created, err := m.CreateTaskWithOptions("guard-test", "verify rate limit", db.TaskCreateOptions{
		RateLimitQPS:         3.5,
		RateLimitBurst:       7,
		RateLimitConcurrency: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		idNum, _ := strconv.ParseInt(created.ID, 10, 64)
		_, _ = pg.DeleteTaskCascade(idNum, false, false, false)
	})

	patchRec := reqJSON("PATCH", "/api/tasks/"+created.ID+"/rate-limit", map[string]any{
		"rate_limit_qps":         9.0,
		"rate_limit_burst":       18,
		"rate_limit_concurrency": 4,
	})
	if patchRec.Code != 200 {
		t.Fatalf("PATCH rate-limit: %d %s", patchRec.Code, patchRec.Body.String())
	}
	var dto TaskDTO
	if err := json.Unmarshal(patchRec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.RateLimitQPS != 9.0 || dto.RateLimitBurst != 18 || dto.RateLimitConcurrency != 4 {
		t.Fatalf("unexpected task DTO rate limits: %+v", dto)
	}
}
