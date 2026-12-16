package traffic

import (
	"bytes"
	"context"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const matchPreviewLimit = 8192

// FindingMatchQuery supplies task, intent, asset, and PoC clues to locate
// captured HTTP exchanges when a finding has no explicit traffic bindings yet.
type FindingMatchQuery struct {
	TaskID    string
	IntentID  int64
	AssetURLs []string
	Evidence  string
	Summary   string
	Limit     int
}

// MatchedExchange represents one captured exchange auto-correlated to a finding,
// including bounded UTF-8 previews of its real HTTP request and response.
type MatchedExchange struct {
	ID          string `json:"traffic_id"`
	TS          int64  `json:"captured_at"`
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	ReqHead     string `json:"req_head"`
	ReqBody     string `json:"req_body"`
	ReqTrunc    bool   `json:"req_truncated"`
	ReqBinary   bool   `json:"req_binary"`
	ReqLen      int64  `json:"req_len"`
	RespHead    string `json:"resp_head"`
	RespBody    string `json:"resp_body"`
	RespTrunc   bool   `json:"resp_truncated"`
	RespBinary  bool   `json:"resp_binary"`
	RespLen     int64  `json:"resp_len"`
	Score       int    `json:"score"`
	MatchReason string `json:"match_reason,omitempty"`
}

var (
	reMatchURL  = regexp.MustCompile(`https?://[^\s"'<>()]+`)
	reMatchPath = regexp.MustCompile(`(?:^|\s)(/[a-zA-Z0-9_.\-/%?=&:+~]+)`)
	reQueryKV   = regexp.MustCompile(`\b([a-zA-Z_][a-zA-Z0-9_]{0,20}=[^\s;"'<>]{2,80})`)
)

func isStaticNoiseURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	p := strings.ToLower(u.Path)
	for _, ext := range []string{".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".woff", ".woff2", ".map"} {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

func pathMatchesBoundary(targetPath, prefix string) bool {
	if targetPath == "" || prefix == "" || prefix == "/" {
		return false
	}
	if targetPath == prefix {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(targetPath, prefix)
	}
	return strings.HasPrefix(targetPath, prefix+"/")
}

func extractMatchSignals(q FindingMatchQuery) (exactURLs []string, pathPrefixes []string, hostSet map[string]bool, payloadTokens []string, methods map[string]bool) {
	hostSet = map[string]bool{}
	methods = map[string]bool{}
	seenURL := map[string]bool{}
	seenPath := map[string]bool{}
	seenTok := map[string]bool{}

	addURL := func(raw string, fromEvidence bool) {
		raw = strings.TrimRight(strings.TrimSpace(raw), ".,;)")
		if raw == "" {
			return
		}
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			hostSet[strings.ToLower(u.Hostname())] = true
			if fromEvidence && !seenURL[raw] {
				seenURL[raw] = true
				exactURLs = append(exactURLs, raw)
			}
			p := u.Path
			if p != "" && p != "/" && !seenPath[p] {
				seenPath[p] = true
				pathPrefixes = append(pathPrefixes, p)
			}
			if u.RawQuery != "" {
				if dec, err := url.QueryUnescape(u.RawQuery); err == nil && len(dec) >= 4 && !seenTok[strings.ToLower(dec)] {
					seenTok[strings.ToLower(dec)] = true
					payloadTokens = append(payloadTokens, strings.ToLower(dec))
				}
			}
			return
		}
		if strings.HasPrefix(raw, "/") {
			base := strings.SplitN(raw, "?", 2)[0]
			if len(base) > 1 && !seenPath[base] {
				seenPath[base] = true
				pathPrefixes = append(pathPrefixes, base)
			}
		} else if !strings.Contains(raw, " ") {
			hostSet[strings.ToLower(hostOnly(raw))] = true
		}
	}

	for _, a := range q.AssetURLs {
		a = strings.TrimSpace(a)
		// Strip optional leading HTTP method prefix like "GET http://..."
		if idx := strings.Index(a, " http"); idx > 0 {
			a = strings.TrimSpace(a[idx+1:])
		}
		addURL(a, false)
	}

	combined := q.Evidence + "\n" + q.Summary
	for _, m := range reMatchURL.FindAllString(combined, 16) {
		addURL(m, true)
	}
	for _, sub := range reMatchPath.FindAllStringSubmatch(q.Evidence, 16) {
		if len(sub) > 1 && !strings.HasPrefix(sub[1], "/var/") && !strings.HasPrefix(sub[1], "/app/") && !strings.HasPrefix(sub[1], "/etc/") && !strings.HasPrefix(sub[1], "/tmp/") {
			addURL(sub[1], false)
		}
	}
	for _, m := range []string{"GET", "POST", "PUT", "DELETE", "PATCH"} {
		if strings.Contains(q.Evidence, m+" ") {
			methods[m] = true
		}
	}

	// Extract distinguishing query/payload/output tokens so sub-findings sharing
	// the same endpoint (e.g., LFI vs RFI on /vulnerabilities/fi/) separate cleanly.
	for _, kv := range reQueryKV.FindAllString(q.Evidence, 24) {
		low := strings.ToLower(kv)
		if dec, err := url.QueryUnescape(low); err == nil {
			low = dec
		}
		if len(low) >= 4 && !strings.HasPrefix(low, "security=") && !strings.HasPrefix(low, "phpsessid=") && !seenTok[low] {
			seenTok[low] = true
			payloadTokens = append(payloadTokens, low)
		}
	}
	for _, probe := range []string{
		"union", "sleep(", "substring(", "benchmark(", "waitfor", "data://", "php://filter",
		"etc/passwd", "alert(", "<script", "uid=33", "www-data", "rfi_ok", ".php",
	} {
		if strings.Contains(strings.ToLower(combined), probe) && !seenTok[probe] {
			seenTok[probe] = true
			payloadTokens = append(payloadTokens, probe)
		}
	}

	sort.Slice(pathPrefixes, func(i, j int) bool { return len(pathPrefixes[i]) > len(pathPrefixes[j]) })
	return exactURLs, pathPrefixes, hostSet, payloadTokens, methods
}

// MatchForFinding finds the most relevant captured HTTP exchanges for a finding
// in the same task when explicit traffic bindings are absent.
func (t *Traffic) MatchForFinding(ctx context.Context, q FindingMatchQuery) ([]MatchedExchange, error) {
	if t == nil || t.db == nil || strings.TrimSpace(q.TaskID) == "" {
		return nil, nil
	}
	limit := q.Limit
	if limit <= 0 || limit > 10 {
		limit = 5
	}
	rows, err := t.db.QueryContext(ctx, `SELECT id, ts, host, method, url, status, content_type, req_len, resp_len, intent_id, policy_action
		FROM exchanges
		WHERE task_id = ? AND status > 0 AND policy_action != 'rate_limited'
		ORDER BY ts DESC LIMIT 800`, strings.TrimSpace(q.TaskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type candidate struct {
		id, host, method, url, ct, policy string
		ts, intentID                      int64
		status                            int
		reqLen, respLen                   int64
		score                             int
		reasons                           []string
	}
	exactURLs, pathPrefixes, hostSet, payloadTokens, methods := extractMatchSignals(q)
	var cands []candidate

	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.ts, &c.host, &c.method, &c.url, &c.status, &c.ct, &c.reqLen, &c.respLen, &c.intentID, &c.policy); err != nil {
			return nil, err
		}
		if isStaticNoiseURL(c.url) {
			continue
		}
		score := 0
		var reasons []string

		for _, u := range exactURLs {
			if strings.EqualFold(c.url, u) {
				score += 300
				reasons = append(reasons, "PoC URL 精确命中")
				break
			}
		}

		var uPath string
		if parsed, err := url.Parse(c.url); err == nil {
			uPath = parsed.Path
		}
		for _, p := range pathPrefixes {
			if pathMatchesBoundary(uPath, p) {
				bonus := min(len(p), 80)
				score += 200 + bonus
				reasons = append(reasons, "资产路径 "+p)
				break
			}
		}
		if hostSet[strings.ToLower(hostOnly(c.host))] {
			score += 30
		}
		if q.IntentID > 0 && c.intentID == q.IntentID {
			score += 120
			reasons = append(reasons, "同探索意图抓包")
		}
		if methods[strings.ToUpper(c.method)] {
			score += 60
		}

		decodedURL := strings.ToLower(c.url)
		if d, err := url.QueryUnescape(decodedURL); err == nil {
			decodedURL = d
		}
		tokHits := 0
		for _, tok := range payloadTokens {
			if strings.Contains(decodedURL, tok) {
				tokHits++
				if tokHits <= 3 {
					score += 90
				}
			}
		}
		if tokHits > 0 {
			reasons = append(reasons, "Payload 特征命中")
		}
		if c.policy == "recorded" {
			score += 20
		}
		if score >= 140 {
			c.score = score
			c.reasons = reasons
			cands = append(cands, c)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		return nil, nil
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].ts > cands[j].ts
	})

	// Take top 25 candidates to also inspect request/response bodies for POST/output matches.
	if len(cands) > 25 {
		cands = cands[:25]
	}
	bodies := make(map[string]MatchedExchange, len(cands))
	for _, c := range cands {
		_ = t.ReadEvidence(ctx, []string{c.id}, func(ex EvidenceExchange) error {
			reqBody, reqTrunc, reqBin := readMatchPreview(ex.Request, ex.ReqLen)
			respBody, respTrunc, respBin := readMatchPreview(ex.Response, ex.RespLen)
			bodies[ex.ID] = MatchedExchange{
				ID:          ex.ID,
				TS:          ex.TS,
				Method:      ex.Method,
				URL:         ex.URL,
				Status:      ex.Status,
				ContentType: ex.ContentType,
				ReqHead:     ex.ReqHead,
				ReqBody:     reqBody,
				ReqTrunc:    reqTrunc,
				ReqBinary:   reqBin,
				ReqLen:      ex.ReqLen,
				RespHead:    ex.RespHead,
				RespBody:    respBody,
				RespTrunc:   respTrunc,
				RespBinary:  respBin,
				RespLen:     ex.RespLen,
			}
			return nil
		})
	}

	for i := range cands {
		m, ok := bodies[cands[i].id]
		if !ok {
			continue
		}
		bodySearch := buildBodySearchText(m.ReqBody, m.RespBody)
		extra := 0
		for _, tok := range payloadTokens {
			if strings.Contains(bodySearch, tok) {
				extra++
				if extra <= 3 {
					cands[i].score += 90
				}
			}
		}
		if extra > 0 {
			cands[i].reasons = append(cands[i].reasons, "请求/响应正文命中特征")
		}
	}

	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].score != cands[j].score {
			return cands[i].score > cands[j].score
		}
		return cands[i].ts > cands[j].ts
	})

	type dedupKey struct {
		method, url string
		status      int
	}
	seen := map[dedupKey]bool{}
	out := make([]MatchedExchange, 0, limit)
	for _, c := range cands {
		if c.score < 200 {
			continue
		}
		dk := dedupKey{c.method, c.url, c.status}
		if seen[dk] {
			continue
		}
		seen[dk] = true
		m, ok := bodies[c.id]
		if !ok {
			continue
		}
		m.Score = c.score
		m.MatchReason = strings.Join(dedupStrings(c.reasons), " · ")
		out = append(out, m)
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

// buildBodySearchText normalizes request and response bodies separately so a
// literal '%' (such as "100%") in an HTML response never aborts URL-decoding of
// form-encoded parameters in the request body.
func buildBodySearchText(reqBody, respBody string) string {
	var parts []string
	for _, raw := range []string{reqBody, respBody} {
		low := strings.ToLower(raw)
		if low == "" {
			continue
		}
		parts = append(parts, low)
		if dec := looseQueryUnescape(low); dec != "" && dec != low {
			parts = append(parts, dec)
		}
	}
	return strings.Join(parts, "\n")
}

func looseQueryUnescape(s string) string {
	if dec, err := url.QueryUnescape(s); err == nil {
		return dec
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '+':
			out.WriteByte(' ')
		case '%':
			if i+2 < len(s) {
				if hi, ok1 := hexVal(s[i+1]); ok1 {
					if lo, ok2 := hexVal(s[i+2]); ok2 {
						out.WriteByte(hi<<4 | lo)
						i += 2
						continue
					}
				}
			}
			out.WriteByte('%')
		default:
			out.WriteByte(s[i])
		}
	}
	return out.String()
}

func hexVal(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func readMatchPreview(r io.Reader, total int64) (content string, truncated bool, binary bool) {
	if r == nil {
		return "", false, false
	}
	raw, err := io.ReadAll(io.LimitReader(r, matchPreviewLimit))
	if err != nil {
		return "", false, false
	}
	truncated = int64(len(raw)) < total
	if truncated && len(raw) >= utf8.UTFMax {
		start := len(raw) - 1
		for start > 0 && raw[start]&0xc0 == 0x80 {
			start--
		}
		if !utf8.FullRune(raw[start:]) {
			raw = raw[:start]
		}
	}
	binary = bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw)
	if binary {
		return "[二进制正文；请固定为正式证据后下载查看]", truncated, true
	}
	return string(raw), truncated, false
}
