package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/llm"
)

const pocCurlSystemPrompt = `你是一名资深 Web 安全与渗透测试工程师。你的任务是根据给定漏洞的 PoC 验证原语、资产信息和真实抓取的 HTTP 请求上下文，将每一条验证原语转换为**可在 Bash 终端直接复制执行复现的单行 curl 指令**。

严格遵守以下规则：
1. **每步一条单行 curl 指令**：每条 steps[i].curl 必须是完整的单行命令，以 curl 开头。**严禁使用换行符或反斜杠 \ 续行，严禁使用 && 拼接多个命令，严禁使用 $1、$2、$N、$TOKEN、$SESSION、$COOKIE 等任何 Shell 变量。**
2. **直接填入真实值，不做脱敏**：直接从「真实抓取请求」（req_head / req_body）或 PoC 上下文中提取完整的真实 Cookie（例如完整的 PHPSESSID=...; security=low）、Authorization、Token、文件名和 Payload 填入 curl 命令中，**绝对不要打码、不要脱敏、不要替换为占位符**。
3. **忠实保真 Payload 与目标**：必须保留原始 URL、端点路径、参数名和攻击载荷（包括 %27、%3B、+、引号等编码细节），严禁篡改、简化或凭空捏造不存在的接口或参数；将 /vulnerabilities/... 等相对路径补全为完整 http(s)://... URL；将 .../ 省略路径按上下文补全。
4. **POSIX Shell 单引号转义与文件上传单行写法**：
   - 所有 URL、Cookie、Header、请求体参数一律使用单引号包裹（内部单引号写成 '\''），确保 ;、()、引号等不被 Bash 解析（PHP 内容里的 $_GET 等仅允许出现在单引号内）；
   - Query 已含百分号编码（如 %27、%3B）时保留原串不要二次编码；Query 含未编码空格或单引号时，使用 curl -i -G '<base_url>' --data-urlencode '<k>=<v>'；POST 表单用 --data-raw，JSON 自动附带 -H 'Content-Type: application/json'；
   - 若为 multipart 文件上传（例如 uploaded=@iv14_cmd.php (<?php ... ?>)），必须写为单行：curl -i -X POST '<url>' ... -F '<field>=@-;filename=<文件名>;type=application/x-php' <<< '<文件内容>'（如抓包里有其他表单字段如 Upload=Upload 一并加上）。
5. **输出格式约束**：只输出严格的 JSON 对象，不要包含任何额外的解释文本，结构如下：
{"steps":[{"curl":"单行完整可执行的 curl 命令","note":"可选的简短中文说明","expected":"可选的预期响应特征"}]}`

const findingAIReportSystemPrompt = `你是一名资深渗透测试报告撰写专家。请根据给定漏洞的元信息、资产端点、PoC 验证原语以及真实抓取的 HTTP 请求/响应样本，撰写一份结构清晰、基于真实证据、可直接纳入客户交付报告的中文 **详细分析报告（Markdown）**。

报告必须严格按以下结构撰写，重点突出**正常行为与异常行为对比**、**利用方式**和**潜在风险**：

## 正常与异常行为对比
- **正常情况**：说明在合法输入、正常请求条件下，目标接口预期的业务逻辑、状态码与正常响应特征（仅依据上下文或对照流量说明）。
- **异常情况**：说明在构造恶意参数/异常输入条件下，目标系统表现出的非预期行为（如回显系统命令结果、文件源码泄露、数据库异常回显、状态码/耗时异常等）。
- **核心差异**：一句到两句话总结正常与异常响应的关键判断依据。

## 漏洞利用方式
- 简明列出受影响接口、关键参数、前置条件（如 Cookie/权限要求）及可复现的攻击利用链条，不要做脱敏打码。

## 潜在风险与影响范围
- 结合业务说明最坏危害后果（如服务器权限被接管、数据库敏感凭据泄露、任意文件读取、内网横向探测等）及受影响的资产范围。

## 根因分析与修复建议
- 简明指出代码/配置根因，并给出可直接落地的修复与加固方案。

纪律：严禁编造未出现的 URL、参数、CVE 或响应片段；语言精炼直接。直接输出 Markdown 正文，不要包外层代码围栏。`

var reShellVarPlaceholder = regexp.MustCompile(`(?:\$\d+\b|\$\{\d+\}|\$N\b|\$\{N\}|\$(?:COOKIE|SESSION|TOKEN|HOST|URL|TARGET)\b|\$\{(?:COOKIE|SESSION|TOKEN|HOST|URL|TARGET)\})`)

type pocCurlTrafficSample struct {
	Source   string `json:"source"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Status   int    `json:"status"`
	ReqHead  string `json:"req_head,omitempty"`
	ReqBody  string `json:"req_body,omitempty"`
	RespHead string `json:"resp_head,omitempty"`
	RespBody string `json:"resp_body,omitempty"`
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

type findingAIReportResponse struct {
	Report      string `json:"report"`
	Model       string `json:"model,omitempty"`
	GeneratedAt string `json:"generated_at,omitempty"`
	Cached      bool   `json:"cached"`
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

func (s *Server) collectFindingPoCCurlSamples(ctx context.Context, f *db.DBFinding, assetMap map[int64]*db.Asset, includeResp bool) []pocCurlTrafficSample {
	const maxSamples = 5
	const maxHeadChars = 2048
	const maxBodyBytes = 3072

	var samples []pocCurlTrafficSample
	if bound, err := s.m.pg.GetFindingTraffic(ctx, f.ID); err == nil && bound != nil && len(bound.Bindings) > 0 {
		es := s.evidenceStore()
		for _, b := range bound.Bindings {
			if len(samples) >= maxSamples {
				break
			}
			var reqBody, respBody string
			if es != nil && b.Snapshot.ReqLen > 0 {
				if fp, _, oerr := es.OpenBody(b.Snapshot, "request"); oerr == nil && fp != nil {
					raw, _ := io.ReadAll(io.LimitReader(fp, maxBodyBytes+1))
					_ = fp.Close()
					reqBody = boundedUTF8Text(raw, maxBodyBytes)
				}
			}
			if includeResp && es != nil && b.Snapshot.RespLen > 0 {
				if fp, _, oerr := es.OpenBody(b.Snapshot, "response"); oerr == nil && fp != nil {
					raw, _ := io.ReadAll(io.LimitReader(fp, maxBodyBytes+1))
					_ = fp.Close()
					respBody = boundedUTF8Text(raw, maxBodyBytes)
				}
			}
			sample := pocCurlTrafficSample{
				Source:  "bound:" + b.Role,
				Method:  b.Snapshot.Method,
				URL:     b.Snapshot.URL,
				Status:  b.Snapshot.Status,
				ReqHead: boundedUTF8Text([]byte(b.Snapshot.ReqHead), maxHeadChars),
				ReqBody: reqBody,
			}
			if includeResp {
				sample.RespHead = boundedUTF8Text([]byte(b.Snapshot.RespHead), maxHeadChars)
				sample.RespBody = respBody
			}
			samples = append(samples, sample)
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
		sample := pocCurlTrafficSample{
			Source:  "auto_matched",
			Method:  m.Method,
			URL:     m.URL,
			Status:  m.Status,
			ReqHead: boundedUTF8Text([]byte(m.ReqHead), maxHeadChars),
			ReqBody: reqBody,
		}
		if includeResp {
			sample.RespHead = boundedUTF8Text([]byte(m.RespHead), maxHeadChars)
			if m.RespBinary {
				sample.RespBody = "[binary body omitted]"
			} else if len(m.RespBody) > maxBodyBytes {
				sample.RespBody = boundedUTF8Text([]byte(m.RespBody), maxBodyBytes)
			} else {
				sample.RespBody = m.RespBody
			}
		}
		samples = append(samples, sample)
	}
	return samples
}

func normalizeSingleLineCurl(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	// Collapse explicit shell line continuations and stray newlines into a single space.
	s = regexp.MustCompile(`\s*\\\n\s*`).ReplaceAllString(s, " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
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
		cmd := normalizeSingleLineCurl(st.Curl)
		if cmd == "" {
			continue
		}
		if reShellVarPlaceholder.MatchString(cmd) {
			return nil, fmt.Errorf("生成指令包含占位变量（%s），请重试获取真实值指令", reShellVarPlaceholder.FindString(cmd))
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

func (s *Server) buildFindingPromptInput(ctx context.Context, f *db.DBFinding, includeResp bool) pocCurlPromptInput {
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
	samples := s.collectFindingPoCCurlSamples(ctx, f, assetMap, includeResp)
	return pocCurlPromptInput{
		VulnClass: f.VulnClass,
		Name:      f.Name,
		Severity:  f.Severity,
		Summary:   f.Summary,
		Evidence:  f.Evidence,
		Assets:    assetURLs,
		Traffic:   samples,
	}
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

func (s *Server) inferAIReportWithLLM(ctx context.Context, prov llm.Provider, input pocCurlPromptInput) (string, error) {
	payload, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	temp := 0.2
	req := llm.CompletionRequest{
		System:      []string{findingAIReportSystemPrompt},
		Messages:    []llm.Message{llm.UserText(string(payload))},
		MaxTokens:   3072,
		Temperature: &temp,
		Thinking:    "disabled",
	}
	ctx = llmrec.WithWorker(ctx, "report_ai")
	var sb strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	report := strings.TrimSpace(sb.String())
	if strings.HasPrefix(report, "```") {
		if nl := strings.IndexByte(report, '\n'); nl >= 0 {
			report = report[nl+1:]
		}
		if end := strings.LastIndex(report, "```"); end >= 0 {
			report = report[:end]
		}
		report = strings.TrimSpace(report)
	}
	if report == "" {
		return "", errors.New("模型未生成分析报告正文")
	}
	return report, nil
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

	input := s.buildFindingPromptInput(r.Context(), f, false)
	inferCtx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	res, err := s.inferPoCCurlWithLLM(inferCtx, prov, modelName, input)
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

func (s *Server) generateFindingAIReport(w http.ResponseWriter, r *http.Request) {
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
	if !reqBody.Refresh && strings.TrimSpace(f.Report) != "" {
		writeJSON(w, 200, findingAIReportResponse{
			Report: f.Report,
			Cached: true,
		})
		return
	}

	prov, modelName, err := s.resolvePoCCurlProvider()
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}

	input := s.buildFindingPromptInput(r.Context(), f, true)
	inferCtx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	report, err := s.inferAIReportWithLLM(inferCtx, prov, input)
	if err != nil {
		writeErr(w, 502, "AI 生成详细分析报告失败: "+err.Error())
		return
	}

	if err := s.m.pg.SaveFindingAIReport(id, report); err != nil {
		writeErr(w, 500, "保存分析报告失败: "+err.Error())
		return
	}

	writeJSON(w, 200, findingAIReportResponse{
		Report:      report,
		Model:       modelName,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Cached:      false,
	})
}
