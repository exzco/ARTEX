package traffic

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

// TaskRateLimit overrides the global proxy egress limits for a single task.
// Zero values inherit the global default.
type TaskRateLimit struct {
	QPS            float64 `json:"qps"`
	Burst          int     `json:"burst"`
	MaxConcurrency int     `json:"max_concurrency"`
}

// RateLimitConfig configures proxy-layer egress throttling keyed by (task, target host).
type RateLimitConfig struct {
	Enabled          bool                     `json:"enabled"`
	DefaultQPS       float64                  `json:"default_qps"`
	DefaultBurst     int                      `json:"default_burst"`
	MaxConcurrency   int                      `json:"max_concurrency"`
	QueueTimeoutMs   int                      `json:"queue_timeout_ms"`
	MaxQueueDepth    int                      `json:"max_queue_depth"`
	PerTaskOverrides map[string]TaskRateLimit `json:"per_task_overrides,omitempty"`
}

// DefaultRateLimitConfig returns safe enterprise defaults for proxy egress pacing.
func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		Enabled:          true,
		DefaultQPS:       20,
		DefaultBurst:     40,
		MaxConcurrency:   20,
		QueueTimeoutMs:   3000,
		MaxQueueDepth:    64,
		PerTaskOverrides: map[string]TaskRateLimit{},
	}
}

func normalizeRateLimitConfig(cfg RateLimitConfig) RateLimitConfig {
	if cfg.QueueTimeoutMs <= 0 {
		cfg.QueueTimeoutMs = 3000
	}
	if cfg.MaxQueueDepth <= 0 {
		cfg.MaxQueueDepth = 64
	}
	if cfg.DefaultQPS > 0 && cfg.DefaultBurst <= 0 {
		cfg.DefaultBurst = max(1, int(math.Ceil(cfg.DefaultQPS*2)))
	}
	if cfg.PerTaskOverrides == nil {
		cfg.PerTaskOverrides = map[string]TaskRateLimit{}
	} else {
		copied := make(map[string]TaskRateLimit, len(cfg.PerTaskOverrides))
		for k, v := range cfg.PerTaskOverrides {
			if tk := strings.TrimSpace(k); tk != "" {
				copied[tk] = v
			}
		}
		cfg.PerTaskOverrides = copied
	}
	return cfg
}

// rateBucket tracks token-bucket pacing and active concurrency for one (task, host) key.
type rateBucket struct {
	mu       sync.Mutex
	tokens   float64
	lastFill time.Time
	queued   int
	inFlight int
	waitCh   chan struct{} // closed and replaced whenever an in-flight slot frees
}

type rateLimiter struct {
	mu      sync.RWMutex
	cfg     RateLimitConfig
	buckets map[string]*rateBucket
}

func newRateLimiter(cfg RateLimitConfig) *rateLimiter {
	return &rateLimiter{
		cfg:     normalizeRateLimitConfig(cfg),
		buckets: make(map[string]*rateBucket),
	}
}

func (r *rateLimiter) UpdateConfig(cfg RateLimitConfig) {
	r.mu.Lock()
	r.cfg = normalizeRateLimitConfig(cfg)
	r.mu.Unlock()
}

func (r *rateLimiter) Config() RateLimitConfig {
	r.mu.RLock()
	cfg := r.cfg
	r.mu.RUnlock()
	if cfg.PerTaskOverrides != nil {
		cp := make(map[string]TaskRateLimit, len(cfg.PerTaskOverrides))
		for k, v := range cfg.PerTaskOverrides {
			cp[k] = v
		}
		cfg.PerTaskOverrides = cp
	}
	return cfg
}

func (r *rateLimiter) SetTaskOverride(taskID string, ov *TaskRateLimit) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return
	}
	r.mu.Lock()
	if r.cfg.PerTaskOverrides == nil {
		r.cfg.PerTaskOverrides = map[string]TaskRateLimit{}
	}
	if ov == nil || (ov.QPS <= 0 && ov.Burst <= 0 && ov.MaxConcurrency <= 0) {
		delete(r.cfg.PerTaskOverrides, taskID)
	} else {
		r.cfg.PerTaskOverrides[taskID] = *ov
	}
	r.mu.Unlock()
}

func (r *rateLimiter) effectiveLimits(taskID string) (enabled bool, qps float64, burst int, maxConc int, queueTimeout time.Duration, maxQueue int) {
	r.mu.RLock()
	cfg := r.cfg
	var ov TaskRateLimit
	var hasOv bool
	if taskID != "" && cfg.PerTaskOverrides != nil {
		ov, hasOv = cfg.PerTaskOverrides[taskID]
	}
	r.mu.RUnlock()
	if !cfg.Enabled {
		return false, 0, 0, 0, 0, 0
	}
	qps = cfg.DefaultQPS
	burst = cfg.DefaultBurst
	maxConc = cfg.MaxConcurrency
	if hasOv {
		if ov.QPS > 0 {
			qps = ov.QPS
			if ov.Burst <= 0 {
				burst = max(1, int(math.Ceil(qps*2)))
			}
		}
		if ov.Burst > 0 {
			burst = ov.Burst
		}
		if ov.MaxConcurrency > 0 {
			maxConc = ov.MaxConcurrency
		}
	}
	if qps > 0 && burst <= 0 {
		burst = max(1, int(math.Ceil(qps*2)))
	}
	return true, qps, burst, maxConc, time.Duration(cfg.QueueTimeoutMs) * time.Millisecond, cfg.MaxQueueDepth
}

func (r *rateLimiter) bucketFor(key string, burst int) *rateBucket {
	r.mu.RLock()
	b := r.buckets[key]
	r.mu.RUnlock()
	if b != nil {
		return b
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if b = r.buckets[key]; b != nil {
		return b
	}
	b = &rateBucket{
		tokens:   float64(max(1, burst)),
		lastFill: time.Now(),
		waitCh:   make(chan struct{}),
	}
	r.buckets[key] = b
	return b
}

func bucketKey(host string, attr Attribution) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		host = "_unknown"
	}
	scope := "global"
	if attr.TaskID != "" {
		scope = "task:" + attr.TaskID
	} else if attr.ConvID > 0 {
		scope = fmt.Sprintf("conv:%d", attr.ConvID)
	} else if attr.AgentRole != "" {
		scope = "role:" + attr.AgentRole
	}
	return scope + "|" + host
}

// Acquire enforces both QPS token-bucket pacing and max in-flight concurrency
// for (task, target host). Mild bursts wait smoothly in queue up to queueTimeout;
// full queues or timed-out requests fail with a descriptive limit reason so the
// proxy can emit an explicit ARTEX 429. Callers must invoke release() when done.
func (r *rateLimiter) Acquire(host string, attr Attribution, stopCh <-chan struct{}) (release func(), reason string) {
	enabled, qps, burst, maxConc, timeout, maxQueue := r.effectiveLimits(attr.TaskID)
	if !enabled || (qps <= 0 && maxConc <= 0) {
		return func() {}, ""
	}
	b := r.bucketFor(bucketKey(host, attr), burst)
	deadline := time.Now().Add(timeout)

	b.mu.Lock()
	if b.queued >= maxQueue {
		b.mu.Unlock()
		return nil, fmt.Sprintf("等待队列已满（上限 %d）", maxQueue)
	}
	b.queued++
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.queued--
		b.mu.Unlock()
	}()

	// Phase 1: QPS token-bucket reservation (smooth queuing).
	if qps > 0 {
		waitDur, ok := reserveToken(b, qps, burst, deadline)
		if !ok {
			return nil, fmt.Sprintf("超过速率限制（%.2f req/s），排队预算 %s 不足", qps, timeout)
		}
		if waitDur > 0 {
			timer := time.NewTimer(waitDur)
			select {
			case <-timer.C:
			case <-stopCh:
				timer.Stop()
				return nil, "代理正在关闭"
			}
		}
	}

	// Phase 2: per-(task, host) concurrency slot acquisition.
	if maxConc <= 0 {
		return func() {}, ""
	}
	for {
		b.mu.Lock()
		if b.inFlight < maxConc {
			b.inFlight++
			b.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					b.mu.Lock()
					if b.inFlight > 0 {
						b.inFlight--
					}
					close(b.waitCh)
					b.waitCh = make(chan struct{})
					b.mu.Unlock()
				})
			}, ""
		}
		waitCh := b.waitCh
		b.mu.Unlock()

		rem := time.Until(deadline)
		if rem <= 0 {
			return nil, fmt.Sprintf("并发请求数已达上限（%d），排队超时", maxConc)
		}
		timer := time.NewTimer(rem)
		select {
		case <-waitCh:
			timer.Stop()
		case <-timer.C:
			return nil, fmt.Sprintf("并发请求数已达上限（%d），排队超时", maxConc)
		case <-stopCh:
			timer.Stop()
			return nil, "代理正在关闭"
		}
	}
}

func reserveToken(b *rateBucket, qps float64, burst int, deadline time.Time) (time.Duration, bool) {
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.lastFill.IsZero() {
		b.lastFill = now
		b.tokens = float64(max(1, burst))
	}
	if elapsed := now.Sub(b.lastFill).Seconds(); elapsed > 0 {
		b.tokens = min(float64(max(1, burst)), b.tokens+elapsed*qps)
		b.lastFill = now
	}
	if b.tokens >= 1 {
		b.tokens -= 1
		return 0, true
	}
	need := 1 - b.tokens
	wait := time.Duration(need / qps * float64(time.Second))
	if now.Add(wait).After(deadline) {
		return 0, false
	}
	// Reserve future token cleanly so concurrent callers stagger across slots.
	b.tokens -= 1
	return wait, true
}
