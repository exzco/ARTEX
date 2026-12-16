package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

const pocCurlSystemPrompt = `你是一名资深 Web 安全与渗透测试工程师。你的任务是根据给定漏洞的 PoC 验证原语、资产信息和真实抓取的 HTTP 请求上下文，将每一条验证原语转换为**可在 Linux/macOS Bash 终端直接复制执行复现的 curl 指令**。

严格遵守以下规则：
1. **忠实保真 Payload 与目标**：必须保留原始 URL、端点路径、参数名和攻击载荷（包括 %27、%3B、+、quotes 等编码细节），严禁篡改、简化或凭空捏造不存在的接口或参数。
2. **用真实抓包补全上下文**：如果提供了「真实抓取请求」，请优先从真实请求的请求头（如真实的 Cookie、Authorization、Content-Type、X-*）和请求体（如表单附加字段）中提取真实值，用于替换 PoC 原语中的 <valid>、<admin session> 等占位符或补全 POST 表单。若未抓包且原语带有占位符，则保留占位符并在 note 中提示用户替换。
3. **路径与省略语法补全**：
   - 将 /vulnerabilities/... 等相对路径拼接为资产中的完整 http(s)://... URL；
   - 将 .../ 等承接前文的省略路径按上下文端点补全；
   - 将 id=1' AND SLEEP(3)-- - 等参数简写原语结合漏洞端点补全为完整 curl 请求。
4. **POSIX Shell 单引号安全转义与文件上传**：
   - 所有 URL、Cookie、Header、请求体参数一律使用单引号包裹（内部单引号写成 '\''），确保 ;、$、()、引号等不被 Bash 解释执行；
   - Query 已含百分号编码（如 %27、%3B）时保留原串不要二次编码；Query 含未编码空格或单引号时，使用 curl -i -G '<base_url>' --data-urlencode '<k>=<v>'；POST 表单用 --data-raw，JSON 自动附带 -H 'Content-Type: application/json'；
   - 若为 multipart 文件上传且给出了文件内容（如 uploaded=@shell.php (<?php ... ?>)），输出：printf '%s' '<内容>' > '<文件名>' && curl -i -X POST '<url>' ... -F '<field>=@<文件名>'。
5. **输出格式约束**：只输出严格的 JSON 对象，不要包含任何额外的解释文本，结构如下：
{"steps":[{"curl":"完整可执行的 curl 命令（以 curl 或 printf ... && curl 开头）","note":"可选的简短中文说明（如已从抓包补全 Cookie，或省略时省略此字段）","expected":"可选的预期响应特征"}]}`

type pocCurlTrafficSample struct {
	Source  string `json:"source"`
	Method  string `json:"method"`
	URL     string `json:"url"`
	Status  int    `json:"status"`
	ReqHead string `json:"req_head,omitempty"`
	ReqBody string `json:"req_body,omitempty"`
}

type pocCurlPromptInput struct {
	VulnClass string                 `json:"vulnclass"`
	Name      string                 `json:"name,omitempty"`
	Severity  string                 `json:"severity"`
	Summary   string                 `json:"summary,omitempty"`
	Evidence  string                 `json:"evidence"`
	Assets    []string               `json:"assets,omitempty"`
	Traffic   []pocCurlTrafficSample `json:"traffic_samples,omitempty"`
}

type pocCurlResponse struct {
	Steps       []db.FindingPoCCurlStep `json:"steps"`
	Model       string                  `json:"model,omitempty"`
	GeneratedAt string                  `json:"generated_at,omitempty"`
	Cached      bool                    `json:"cached"`
}

func (s *Server) resolvePoCCurlProvider() (llm.Provider, string, error) {
	if s.m != nil && s.m.pg != nil {
		if active, err := s.m.pg.ActiveProfile(); err == nil && active != nil {
			if prov, cfg, ok := s.providerForProfile(active.ID); ok && prov != nil {
				return prov, cfg.Model, nil
			}
		}
	}
	s.cfgMu.Lock()
	prov, cfg, ok := s.llmDirect, s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if ok && prov != nil {
		return prov, cfg.Model, nil
	}
	return nil, "", errors.New("未配置可用的默认大模型，请先在「系统设置 → 模型配置」中设置默认模型")
}

func boundedUTF8Text(b []byte, limit int) string {
	if len(b) == 0 {
		return ""
	}
	truncated := len(b) > limit
	if truncated {
		b = b[:limit]
	}
	for len(b) > 0 && !utf8.Valid(b) {
		b = b[:len(b)-1]
	}
	for _, c := range b {
		if c == 0 {
			return "[binary body omitted]"
		}
	}
	s := string(b)
	if truncated {
		s += "\n...[truncated]"
	}
	return s
}

func (s *Server) collectFindingPoCCurlSamples(ctx context.Context, f *db.DBFinding, assetMap map[int64]*db.Asset) []pocCurlTrafficSample {
	const maxSamples = 3
	const maxHeadChars = 1536
	const maxBodyBytes = 2048

	var samples []pocCurlTrafficSample
	if bound, err := s.m.pg.GetFindingTraffic(ctx, f.ID); err == nil && bound != nil && len(bound.Bindings) > 0 {
		es := s.evidenceStore()
		for _, b := range bound.Bindings {
			if len(samples) >= maxSamples {
				break
			}
			var body string
			if es != nil && b.Snapshot.ReqLen > 0 {
				if fp, _, oerr := es.OpenBody(b.Snapshot, "request"); oerr == nil && fp != nil {
					raw, _ := io.ReadAll(io.LimitReader(fp, maxBodyBytes+1))
					_ = fp.Close()
					body = boundedUTF8Text(raw, maxBodyBytes)
				}
			}
			samples = append(samples, pocCurlTrafficSample{
				Source:  "bound:" + b.Role,
				Method:  b.Snapshot.Method,
				URL:     b.Snapshot.URL,
				Status:  b.Snapshot.Status,
				ReqHead: boundedUTF8Text([]byte(b.Snapshot.ReqHead), maxHeadChars),
				ReqBody: body,
			})
		}
		return samples
	}

	matched := s.autoMatchTrafficForFinding(ctx, f, assetMap)
	for _, m := range matched {
		if len(samples) >= maxSamples {
			break
		}
		reqBody := m.ReqBody
		if m.ReqBinary {
			reqBody = "[binary body omitted]"
		} else if len(reqBody) > maxBodyBytes {
			reqBody = boundedUTF8Text([]byte(reqBody), maxBodyBytes)
		}
		samples = append(samples, pocCurlTrafficSample{
			Source:  "auto_matched",
			Method:  m.Method,
			URL:     m.URL,
			Status:  m.Status,
			ReqHead: boundedUTF8Text([]byte(m.ReqHead), maxHeadChars),
			ReqBody: reqBody,
		})
	}
	return samples
}

func parsePoCCurlJSON(raw string) ([]db.FindingPoCCurlStep, error) {
	cleaned := strings.TrimSpace(raw)
	if strings.HasPrefix(cleaned, "```") {
		if nl := strings.IndexByte(cleaned, '\n'); nl >= 0 {
			cleaned = cleaned[nl+1:]
		}
		if end := strings.LastIndex(cleaned, "```"); end >= 0 {
			cleaned = cleaned[:end]
		}
		cleaned = strings.TrimSpace(cleaned)
	}
	start := strings.IndexByte(cleaned, '{')
	end := strings.LastIndexByte(cleaned, '}')
	if start < 0 || end <= start {
		return nil, errors.New("模型未返回有效 JSON 格式")
	}
	cleaned = cleaned[start : end+1]

	var parsed struct {
		Steps []db.FindingPoCCurlStep `json:"steps"`
	}
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		return nil, fmt.Errorf("解析模型输出失败: %w", err)
	}
	var valid []db.FindingPoCCurlStep
	for _, st := range parsed.Steps {
		cmd := strings.TrimSpace(st.Curl)
		if cmd == "" {
			continue
		}
		valid = append(valid, db.FindingPoCCurlStep{
			Curl:     cmd,
			Note:     strings.TrimSpace(st.Note),
			Expected: strings.TrimSpace(st.Expected),
		})
	}
	if len(valid) == 0 {
		return nil, errors.New("模型未能提取出可复现的 curl 指令")
	}
	return valid, nil
}

func (s *Server) inferPoCCurlWithLLM(ctx context.Context, prov llm.Provider, model string, input pocCurlPromptInput) (*db.FindingPoCCurl, error) {
	payload, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{pocCurlSystemPrompt},
		Messages:    []llm.Message{llm.UserText(string(payload))},
		MaxTokens:   2048,
		Temperature: &temp,
		Thinking:    "disabled",
	}
	ctx = llmrec.WithWorker(ctx, "poc_curl")
	var sb strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			return nil, err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	steps, err := parsePoCCurlJSON(sb.String())
	if err != nil {
		return nil, err
	}
	return &db.FindingPoCCurl{
		Steps:       steps,
		Model:       model,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (s *Server) generateFindingPoCCurl(w http.ResponseWriter, r *http.Request) {
	id, ok := s.findingTrafficAccess(w, r, true)
	if !ok {
		return
	}
	var reqBody struct {
		Refresh bool `json:"refresh"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&reqBody)
	}

	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	if !reqBody.Refresh && f.PoCCurl != nil && len(f.PoCCurl.Steps) > 0 {
		writeJSON(w, 200, pocCurlResponse{
			Steps:       f.PoCCurl.Steps,
			Model:       f.PoCCurl.Model,
			GeneratedAt: f.PoCCurl.GeneratedAt,
			Cached:      true,
		})
		return
	}
	if strings.TrimSpace(f.Evidence) == "" {
		writeErr(w, 422, "当前漏洞暂无 PoC 验证原语")
		return
	}

	prov, modelName, err := s.resolvePoCCurlProvider()
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}

	assetMap := s.resolveAssetIDs(f.AssetIDs)
	var assetURLs []string
	for _, aid := range f.AssetIDs {
		a := assetMap[aid]
		if a == nil {
			continue
		}
		if label := assetLabel(a); label != "" {
			assetURLs = append(assetURLs, label)
		}
	}
	samples := s.collectFindingPoCCurlSamples(r.Context(), f, assetMap)

	inferCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	res, err := s.inferPoCCurlWithLLM(inferCtx, prov, modelName, pocCurlPromptInput{
		VulnClass: f.VulnClass,
		Name:      f.Name,
		Severity:  f.Severity,
		Summary:   f.Summary,
		Evidence:  f.Evidence,
		Assets:    assetURLs,
		Traffic:   samples,
	})
	if err != nil {
		writeErr(w, 502, "AI 推理 cURL 失败: "+err.Error())
		return
	}

	if err := s.m.pg.SaveFindingPoCCurl(id, res); err != nil {
		writeErr(w, 500, "保存推理结果失败: "+err.Error())
		return
	}

	writeJSON(w, 200, pocCurlResponse{
		Steps:       res.Steps,
		Model:       res.Model,
		GeneratedAt: res.GeneratedAt,
		Cached:      false,
	})
}
