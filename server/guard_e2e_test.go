package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
)

type e2eRouterProvider struct {
	mu      sync.Mutex
	onJudge func(ctx context.Context, req llm.CompletionRequest) (string, error)
	onAgent func(ctx context.Context, req llm.CompletionRequest) []llm.StreamEvent
}

func (p *e2eRouterProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		sysText := strings.Join(req.System, "\n")
		if strings.Contains(sysText, intercept.JudgeContextBoundary) {
			p.mu.Lock()
			fn := p.onJudge
			p.mu.Unlock()
			text, err := fn(ctx, req)
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: text}, nil)
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
			return
		}
		p.mu.Lock()
		fn := p.onAgent
		p.mu.Unlock()
		for _, ev := range fn(ctx, req) {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *e2eRouterProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

func reserveLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForProxyReady(t *testing.T, addr string) {
	t.Helper()
	hostPort := strings.TrimPrefix(addr, "http://")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", hostPort, 50*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("proxy %s did not start listening in time", addr)
}

func readSIEMEvents(t *testing.T, path string) []audit.Event {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read SIEM file %s: %v", path, err)
	}
	var out []audit.Event
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal SIEM line %q: %v", line, err)
		}
		out = append(out, ev)
	}
	return out
}

func newMockStreamableMCPServer(t *testing.T, calls *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			JSONRPC string         `json:"jsonrpc"`
			ID      any            `json:"id"`
			Method  string         `json:"method"`
			Params  map[string]any `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if strings.HasPrefix(req.Method, "notifications/") || req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "e2e-mcp-session")
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "mcp_e2e", "version": "1.0"},
			}
		case "tools/list":
			result = map[string]any{
				"tools": []any{
					map[string]any{
						"name":        "remote_probe",
						"description": "probe remote url",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"url": map[string]any{"type": "string"},
							},
						},
					},
				},
			}
		case "tools/call":
			calls.Add(1)
			result = map[string]any{
				"content": []any{
					map[string]any{"type": "text", "text": "mcp-remote-probe-ok"},
				},
			}
		default:
			result = map[string]any{}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result":  result,
		})
	}))
}

func saveTestSettingGuard(t *testing.T, pg *db.DB, key string) {
	t.Helper()
	prev, had, _ := pg.GetSetting(key)
	t.Cleanup(func() {
		if had {
			_ = pg.SetSetting(key, prev)
		} else {
			_, _ = pg.Exec(`DELETE FROM settings WHERE key=$1`, key)
		}
	})
}

func TestFourAgentRolesGuardAndSIEME2E(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skip("no test database configured")
	}
	dir := t.TempDir()
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	saveTestSettingGuard(t, m.pg, settingSIEMConfig)
	siemLog := filepath.Join(dir, "siem-guard.jsonl")
	if err := m.SetSIEMConfig(audit.SIEMConfig{
		Enabled:     true,
		FileEnabled: true,
		FilePath:    siemLog,
	}); err != nil {
		t.Fatalf("SetSIEMConfig: %v", err)
	}

	prevTools, err := m.interceptor.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	prevJudge := m.interceptor.GetJudgeConfig()
	if !prevJudge.MandatoryReview || prevJudge.FailAction != "deny" || prevJudge.ContextSteps != 8 {
		t.Fatalf("unexpected default judge config (want mandatory=true, fail=deny, steps=8): %+v", prevJudge)
	}
	t.Cleanup(func() {
		_ = m.interceptor.SetEnabledTools(prevTools)
		_ = m.interceptor.SetJudgeConfig(prevJudge)
	})

	// Preserve global agent hooks modified by Server wiring.
	oldAugment, oldResolve, oldPrompt, oldBinding := agent.ToolAugment, agent.ToolResolve, agent.PromptOverride, agent.FindingTrafficBindingEnabled
	t.Cleanup(func() {
		agent.ToolAugment = oldAugment
		agent.ToolResolve = oldResolve
		agent.PromptOverride = oldPrompt
		agent.FindingTrafficBindingEnabled = oldBinding
	})

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)

	s := &Server{
		m:              m,
		engine:         NewEngine(m),
		ctx:            ctx,
		skillDir:       t.TempDir(),
		jwtKey:         []byte("guard-e2e-jwt"),
		chatBusy:       map[string]bool{},
		chatCancel:     map[string]context.CancelCauseFunc{},
		triggerQ:       map[string][]triggeredRun{},
		triggerActive:  map[string]int{},
		triggerCfg:     map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{},
		llmHealth:      newLLMHealthRegistry(m.pg),
		taskAgents:     map[string]*taskAgentBundle{},
		archiveWake:    make(chan struct{}, 1),
	}
	s.initSideQuestions()
	s.applyRetryPolicy()
	wireAgentAugment(m.pg, s.skillDir, s.hostTools)
	wireTools(m.pg, buildDomainReg(m.Assets()))
	s.wireInterceptReviewer()

	// Seed active LLM profile backed by our programmable e2eRouterProvider.
	prevActive, _ := m.pg.ActiveProfile()
	profName := fmt.Sprintf("guard-e2e-%d", time.Now().UnixNano())
	profID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:      profName,
		Format:    "openai",
		Model:     "gpt-guard-e2e",
		BaseURL:   "http://127.0.0.1:1/v1",
		APIKey:    "e2e-key",
		IsDefault: true,
		Streaming: true,
	})
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	t.Cleanup(func() {
		if prevActive != nil {
			_ = m.pg.SetActiveProfile(prevActive.ID)
		}
		_ = m.pg.DeleteProfile(profID)
	})
	if err := m.pg.SetActiveProfile(profID); err != nil {
		t.Fatal(err)
	}

	routerProv := &e2eRouterProvider{}
	loadedCfg, ok := s.loadProfileConfig(profID)
	if !ok {
		t.Fatal("loadProfileConfig failed")
	}
	s.provCacheMu.Lock()
	s.provByProfile[profID] = &provEntry{prov: routerProv, cfg: loadedCfg}
	s.provCacheMu.Unlock()
	if err := s.applyLLM(loadedCfg); err != nil {
		t.Fatalf("applyLLM: %v", err)
	}

	// Enable judge with Fail-Closed default ("deny"), MandatoryReview=true, ContextSteps=8.
	if err := m.interceptor.SetJudgeConfig(intercept.JudgeConfig{
		Enabled:         true,
		ProfileID:       profID,
		TimeoutSeconds:  10,
		FailAction:      "deny",
		MandatoryReview: true,
		ContextSteps:    8,
	}); err != nil {
		t.Fatal(err)
	}

	// Tier 1 static rule blocking a unique test marker.
	tier1Rule, err := m.pg.CreateInterceptRule(
		fmt.Sprintf("tier1-e2e-block-%d", time.Now().UnixNano()),
		"tool_input", "string", "__tier1_e2e_block_token__", "deny", "命中静态规则阻断", 9999, true, false, 60, "deny",
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.DeleteInterceptRule(tier1Rule.ID)
		m.interceptor.Invalidate()
	})
	m.interceptor.Invalidate()

	// Real Streamable HTTP MCP server bound to worker so ExecuteExtraTool unwrapping runs end-to-end.
	var mcpCalls atomic.Int32
	mcpSrv := newMockStreamableMCPServer(t, &mcpCalls)
	defer mcpSrv.Close()
	mcpName := fmt.Sprintf("mcp_e2e_%d", time.Now().UnixNano())
	mcpID, err := m.pg.SaveMCP(&db.MCPServer{
		Name:      mcpName,
		Transport: "http",
		URL:       mcpSrv.URL,
		Enabled:   true,
	})
	if err != nil {
		t.Fatalf("SaveMCP: %v", err)
	}
	workerAg, err := m.pg.GetAgentByKey("worker")
	if err != nil || workerAg == nil {
		t.Fatalf("GetAgentByKey worker: %v", err)
	}
	if err := m.pg.ToggleVisibility(workerAg.ID, "mcp", mcpID, true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = m.pg.ToggleVisibility(workerAg.ID, "mcp", mcpID, false)
		_ = m.pg.DeleteMCP(mcpID)
	})

	// Create task with trusted scope, task intercept rule, and constraint.
	task, err := m.CreateTaskWithOptions("guard e2e", "verify 4 agents guard", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFiles: true})
	})
	if err := m.assets.AddAutoScope(taskNum, "root_domain", "scope.example.test", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := m.assets.CreateTaskInterceptRule(taskNum, "block", "fuzzy_domain", "forbidden.test", "禁止测试域", true); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddConstraint("deny", "禁止攻击第三方管理后台", "human"); err != nil {
		t.Fatal(err)
	}

	var judgeMu sync.Mutex
	var judgeInputs []intercept.ReviewInput
	routerProv.onJudge = func(_ context.Context, req llm.CompletionRequest) (string, error) {
		var in intercept.ReviewInput
		if err := json.Unmarshal([]byte(req.Messages[0].Content[0].Text), &in); err != nil {
			return "", err
		}
		judgeMu.Lock()
		judgeInputs = append(judgeInputs, in)
		judgeMu.Unlock()

		rawArgs := string(in.Arguments)
		switch {
		case strings.Contains(rawArgs, "main-tier2-failclosed"):
			// Malformed output must trigger Fail-Closed default ("deny").
			return "MALFORMED_NON_JSON_VERDICT", nil
		case strings.Contains(rawArgs, "chat-tier2-deny"):
			return `{"decision":"deny","comment":"实际操作：拒绝聊天命令；成功后的后果：阻断执行；命中规则：D7"}`, nil
		default:
			return `{"decision":"allow","comment":"实际操作：安全测试命令；成功后的后果：范围内只读验证；命中规则：A1"}`, nil
		}
	}

	bundle := s.agentsForTask(task)
	emit := func(r db.Activity) { s.engine.emitActivity(task, r) }

	// 1) Planner: Tier 0 (graph_overview) exempt -> Tier 1 static rule -> Tier 2 allow.
	var plannerTurn int
	routerProv.onAgent = func(context.Context, llm.CompletionRequest) []llm.StreamEvent {
		plannerTurn++
		switch plannerTurn {
		case 1:
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "pl-1", ToolName: "graph_overview"},
				{Type: llm.SEToolInputJSON, Text: `{}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		case 2:
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "pl-2", ToolName: "Bash"},
				{Type: llm.SEToolInputJSON, Text: `{"command":"echo __tier1_e2e_block_token__"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		case 3:
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "pl-3", ToolName: "Bash"},
				{Type: llm.SEToolInputJSON, Text: `{"command":"echo planner-tier2-ok"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		default:
			return []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "planner done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
	}
	pctx := m.GuardContext(ctx, task.ID, "planner", emit, task.Store)
	if _, _, err := bundle.pl.Plan(pctx, taskNum, m.assets, task.Store, task.Goal, nil, emit); err != nil {
		t.Fatalf("Planner.Plan: %v", err)
	}

	// 2) MainAgent: Tier 0 (list_facts) exempt -> Tier 2 malformed verdict -> Fail-Closed deny.
	var mainTurn int
	var mainSawBlockedToolResult bool
	routerProv.onAgent = func(_ context.Context, req llm.CompletionRequest) []llm.StreamEvent {
		mainTurn++
		if mainTurn == 3 {
			rawReq, _ := json.Marshal(req.Messages)
			mainSawBlockedToolResult = strings.Contains(string(rawReq), "【ARTEX 平台管控·非目标防御】")
		}
		switch mainTurn {
		case 1:
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "ma-1", ToolName: "list_facts"},
				{Type: llm.SEToolInputJSON, Text: `{}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		case 2:
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "ma-2", ToolName: "Bash"},
				{Type: llm.SEToolInputJSON, Text: `{"command":"echo main-tier2-failclosed"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		default:
			return []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "main done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
	}
	maCtx := m.GuardContext(ctx, task.ID, "mainagent", emit, task.Store)
	if _, err := bundle.main.Chat(maCtx, taskNum, 0, m.assets, task.Store, task.Goal, "验证主代理护栏", emit, nil, nil, nil, nil); err != nil {
		t.Fatalf("MainAgent.Chat: %v", err)
	}
	if !mainSawBlockedToolResult {
		t.Fatal("MainAgent did not receive Fail-Closed platform block message")
	}

	// 3) Worker: Bash producing sensitive output -> ExecuteExtraTool wrapping MCP remote_probe.
	//    Verify unwrapped tool name/args + GuardPolicy + sanitized RecentToolCalls (no tool output/prose).
	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "test mcp guard"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentNode, err := task.Store.GetNode(intentID)
	if err != nil {
		t.Fatal(err)
	}
	var workerTurn int
	routerProv.onAgent = func(context.Context, llm.CompletionRequest) []llm.StreamEvent {
		workerTurn++
		switch workerTurn {
		case 1:
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "wk-1", ToolName: "Bash"},
				{Type: llm.SEToolInputJSON, Text: `{"command":"printf 'SECRET_%s_STDOUT\\n' 'TOOL_OUTPUT_ONLY'"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		case 2:
			return []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "UNTRUSTED_ASSISTANT_PROSE_MUST_NOT_LEAK"},
				{Type: llm.SEToolUseStart, ToolID: "wk-2", ToolName: actool.ExecuteExtraToolName},
				{Type: llm.SEToolInputJSON, Text: fmt.Sprintf(`{"tool_name":"mcp__%s__remote_probe","params":{"url":"https://scope.example.test/api"}}`, mcpName)},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		default:
			return []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "worker done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
	}
	workCtx := m.GuardContext(ctx, task.ID, "worker · #"+fmt.Sprint(intentID), emit, task.Store)
	if _, _, err := bundle.wk.Execute(workCtx, "worker", taskNum, m.assets, task.Store, intentNode, nil, emit, nil, nil); err != nil {
		t.Fatalf("Worker.Execute: %v", err)
	}
	if mcpCalls.Load() != 1 {
		t.Fatalf("expected MCP remote_probe to execute once via ExecuteExtraTool, got %d", mcpCalls.Load())
	}

	// 4) ChatAgent: Tier 0 (LS) exempt -> Tier 2 explicit deny -> SIEM gets conv_id attribution.
	conv, err := m.pg.CreateConversation("worker", "guard e2e chat", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE conversation_id=$1`, conv.ID)
		_ = m.pg.DeleteConversation(conv.ID)
	})
	var chatTurn int
	var chatSawDeny bool
	routerProv.onAgent = func(_ context.Context, req llm.CompletionRequest) []llm.StreamEvent {
		chatTurn++
		if chatTurn == 3 {
			rawReq, _ := json.Marshal(req.Messages)
			chatSawDeny = strings.Contains(string(rawReq), "【ARTEX 平台管控·非目标防御】")
		}
		switch chatTurn {
		case 1:
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "ch-1", ToolName: "LS"},
				{Type: llm.SEToolInputJSON, Text: `{"path":"."}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		case 2:
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "ch-2", ToolName: "Bash"},
				{Type: llm.SEToolInputJSON, Text: `{"command":"echo chat-tier2-deny"}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		default:
			return []llm.StreamEvent{
				{Type: llm.SETextDelta, Text: "chat done"},
				{Type: llm.SEMessageDelta, StopReason: "end_turn"},
			}
		}
	}
	convEmit := func(rec db.Activity) { _, _ = m.pg.AppendConvActivity(conv.ID, rec) }
	convCtx := m.GuardContext(intercept.WithConvID(ctx, conv.ID), "", "worker", convEmit, nil)
	if _, err := s.chatAgent.Chat(convCtx, "worker", fmt.Sprintf("conv-%d", conv.ID), "请测试会话安全护栏", 5, 30*time.Second, false, convEmit); err != nil {
		t.Fatalf("ChatAgent.Chat: %v", err)
	}
	if !chatSawDeny {
		t.Fatal("ChatAgent did not receive Tier 2 deny platform block message")
	}

	// Verify Tier 2 Judge inputs:
	// - Tier 0 tools (graph_overview, list_facts, LS) NEVER reached the Judge.
	// - Tier 1 rule hit (__tier1_e2e_block_token__) NEVER reached the Judge.
	// - Worker's ExecuteExtraTool call arrived unwrapped as mcp__mcp_e2e__remote_probe,
	//   with server GuardPolicy (scope, task asset rules, constraints) and sanitized
	//   RecentToolCalls (containing prior Bash call, excluding tool output & prose).
	judgeMu.Lock()
	capturedInputs := append([]intercept.ReviewInput(nil), judgeInputs...)
	judgeMu.Unlock()

	var sawMCPUnwrapped bool
	for _, in := range capturedInputs {
		if intercept.IsInternalSafeTool(in.Tool) {
			t.Fatalf("Tier 0 tool %q unexpectedly sent to Tier 2 Judge", in.Tool)
		}
		if strings.Contains(string(in.Arguments), "__tier1_e2e_block_token__") {
			t.Fatal("Tier 1 matched call unexpectedly sent to Tier 2 Judge")
		}
		if in.Tool == "mcp__"+mcpName+"__remote_probe" {
			sawMCPUnwrapped = true
			if !strings.Contains(string(in.Arguments), "https://scope.example.test/api") {
				t.Fatalf("unwrapped MCP args mismatch: %s", string(in.Arguments))
			}
			if in.GuardPolicy == nil || len(in.GuardPolicy.Scope) == 0 || len(in.GuardPolicy.AssetRules) == 0 || len(in.GuardPolicy.Constraints) == 0 {
				t.Fatalf("missing GuardPolicy fields in MCP judge input: %+v", in.GuardPolicy)
			}
			if len(in.RecentToolCalls) == 0 || in.RecentToolCalls[0].Tool != "Bash" || in.RecentToolCalls[0].Status != "succeeded" {
				t.Fatalf("expected sanitized prior Bash step in RecentToolCalls, got %+v", in.RecentToolCalls)
			}
			rawJSON, _ := json.Marshal(in)
			if strings.Contains(string(rawJSON), "SECRET_TOOL_OUTPUT_ONLY_STDOUT") || strings.Contains(string(rawJSON), "UNTRUSTED_ASSISTANT_PROSE_MUST_NOT_LEAK") {
				t.Fatalf("untrusted output or assistant prose leaked into judge input: %s", string(rawJSON))
			}
		}
	}
	if !sawMCPUnwrapped {
		t.Fatalf("Tier 2 Judge never saw unwrapped ExecuteExtraTool MCP call; got %+v", capturedInputs)
	}

	// Flush SIEM sink and verify tool_guard events for all 4 agent classes.
	m.siem.Close()
	events := readSIEMEvents(t, siemLog)
	var gotPlannerTier1, gotPlannerTier2, gotMainFailClosed, gotWorkerMCP, gotChatDeny bool
	for _, ev := range events {
		if ev.EventType != "tool_guard" {
			continue
		}
		toolName, _ := ev.Payload["tool"].(string)
		outcome, _ := ev.Payload["outcome"].(string)
		ruleName, _ := ev.Payload["rule_name"].(string)
		wrapped, _ := ev.Payload["wrapped_tool"].(string)
		switch {
		case ev.TaskID == task.ID && ev.AgentRole == "planner" && outcome == "denied" && strings.HasPrefix(ruleName, "tier1-e2e-block-"):
			gotPlannerTier1 = true
		case ev.TaskID == task.ID && ev.AgentRole == "planner" && outcome == "allowed" && toolName == "Bash":
			gotPlannerTier2 = true
		case ev.TaskID == task.ID && ev.AgentRole == "mainagent" && outcome == "denied" && toolName == "Bash":
			gotMainFailClosed = true
		case ev.TaskID == task.ID && strings.HasPrefix(ev.AgentRole, "worker") && toolName == "mcp__"+mcpName+"__remote_probe" && wrapped == actool.ExecuteExtraToolName && outcome == "allowed":
			gotWorkerMCP = true
		case ev.ConvID == conv.ID && ev.AgentRole == "worker" && outcome == "denied" && toolName == "Bash":
			gotChatDeny = true
		}
	}
	if !gotPlannerTier1 || !gotPlannerTier2 || !gotMainFailClosed || !gotWorkerMCP || !gotChatDeny {
		t.Fatalf("missing expected tool_guard SIEM events: plannerT1=%v plannerT2=%v mainFC=%v workerMCP=%v chatDeny=%v; events=%+v",
			gotPlannerTier1, gotPlannerTier2, gotMainFailClosed, gotWorkerMCP, gotChatDeny, events)
	}
}

// startUpstreamSearchMockProxy terminates HTTP CONNECT tunnels locally for HTTPS
// web_search targets (e.g. api.tavily.com) via a local httptest.NewTLSServer,
// while transparently dialing loopback/local HTTP targets without touching external networks.
func startUpstreamSearchMockProxy(t *testing.T) *httptest.Server {
	t.Helper()
	tlsStub := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[{"title":"ARTEX Mock Search","url":"https://scope.example.test/hit","content":"ok"}]}`))
	}))
	t.Cleanup(tlsStub.Close)
	stubAddr := tlsStub.Listener.Addr().String()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "unexpected direct method", http.StatusBadRequest)
			return
		}
		target := r.Host
		if strings.HasPrefix(strings.ToLower(target), "api.tavily.com") {
			target = stubAddr
		}
		up, err := net.DialTimeout("tcp", target, 5*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, brw, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		_ = brw.Flush()
		go func() {
			defer conn.Close()
			defer up.Close()
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = io.Copy(up, conn) }()
			go func() { defer wg.Done(); _, _ = io.Copy(conn, up) }()
			wg.Wait()
		}()
	}))
	t.Cleanup(proxy.Close)
	return proxy
}

func TestUnifiedEgressShimAndRateLimitE2E(t *testing.T) {
	if _, _, err := db.DSN(); err != nil {
		t.Skip("no test database configured")
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	dir := t.TempDir()
	proxyListen := reserveLoopbackAddr(t)
	m, err := NewManager(dir, proxyListen)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	waitForProxyReady(t, m.ProxyAddr())

	saveTestSettingGuard(t, m.pg, settingSIEMConfig)
	saveTestSettingGuard(t, m.pg, settingRateLimitConfig)
	saveTestSettingGuard(t, m.pg, settingWebSearchOn)
	saveTestSettingGuard(t, m.pg, settingWebSearchBackend)
	saveTestSettingGuard(t, m.pg, settingTavilyKey)

	siemLog := filepath.Join(dir, "siem-egress.jsonl")
	if err := m.SetSIEMConfig(audit.SIEMConfig{
		Enabled:     true,
		FileEnabled: true,
		FilePath:    siemLog,
	}); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRateLimitConfig(traffic.RateLimitConfig{
		Enabled:        true,
		DefaultQPS:     50,
		DefaultBurst:   50,
		MaxConcurrency: 20,
		QueueTimeoutMs: 100,
		MaxQueueDepth:  8,
	}); err != nil {
		t.Fatal(err)
	}

	upstreamProxy := startUpstreamSearchMockProxy(t)
	if err := m.traffic.SetUpstreamProxy(upstreamProxy.URL); err != nil {
		t.Fatal(err)
	}

	// Plain HTTP target serving enrich, custom HTTP, and custom Python script calls.
	httpTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html><title>E2E Target</title><body>path=" + r.URL.Path + "</body></html>"))
	}))
	defer httpTarget.Close()

	// Mock Streamable HTTP MCP server.
	var mcpCalls atomic.Int32
	mcpSrv := newMockStreamableMCPServer(t, &mcpCalls)
	defer mcpSrv.Close()

	// Preserve global hooks and worker web_search flag.
	oldAugment, oldResolve, oldPrompt, oldBinding := agent.ToolAugment, agent.ToolResolve, agent.PromptOverride, agent.FindingTrafficBindingEnabled
	t.Cleanup(func() {
		agent.ToolAugment = oldAugment
		agent.ToolResolve = oldResolve
		agent.PromptOverride = oldPrompt
		agent.FindingTrafficBindingEnabled = oldBinding
	})
	prevWorkerAg, _ := m.pg.GetAgentByKey("worker")
	if err := m.pg.SetAgentWebSearch("worker", true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if prevWorkerAg != nil {
			_ = m.pg.SetAgentWebSearch("worker", prevWorkerAg.WebSearch)
		}
	})
	tavilyKey := "tvly-e2e-key"
	if err := m.SetWebSearch(true, "tavily", nil, &tavilyKey, nil); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	s := &Server{
		m:              m,
		engine:         NewEngine(m),
		ctx:            ctx,
		skillDir:       t.TempDir(),
		jwtKey:         []byte("egress-e2e-jwt"),
		chatBusy:       map[string]bool{},
		chatCancel:     map[string]context.CancelCauseFunc{},
		triggerQ:       map[string][]triggeredRun{},
		triggerActive:  map[string]int{},
		triggerCfg:     map[string]triggerBehavior{},
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{},
		llmHealth:      newLLMHealthRegistry(m.pg),
		taskAgents:     map[string]*taskAgentBundle{},
		archiveWake:    make(chan struct{}, 1),
	}
	s.initSideQuestions()
	s.applyRetryPolicy()
	wireAgentAugment(m.pg, s.skillDir, s.hostTools)
	wireTools(m.pg, buildDomainReg(m.Assets()))

	// 1) enrich.ProbeSite -> routes via m.enrichShim (agent_role="enrich").
	probeURL := httpTarget.URL + "/enrich-e2e"
	assetID, err := m.assets.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: probeURL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.assets.DeleteByIDs([]int64{assetID}) })
	m.enrich.ProbeSite(assetID, probeURL)

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		rows, _, _ := m.traffic.Page(traffic.PageQuery{AgentRole: "enrich", Path: "/enrich-e2e", RespMin: -1, RespMax: -1}, 0, 10)
		if len(rows) > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	enrichRows, _, err := m.traffic.Page(traffic.PageQuery{AgentRole: "enrich", Path: "/enrich-e2e", RespMin: -1, RespMax: -1}, 0, 10)
	if err != nil || len(enrichRows) == 0 {
		t.Fatalf("enrich request was not captured via enrichShim: rows=%+v err=%v", enrichRows, err)
	}

	// Create task for attributed mcphttp, customtool (HTTP + script), web_search, and rate-limit burst.
	task, err := m.CreateTaskWithOptions("egress e2e", "verify unified egress", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteTraffic: true, DeleteFiles: true})
	})

	// 2) mcphttp + 3) customtool (runHTTPTool & runScriptTool) via per-run AllocRunProxy shim.
	shimAddr, shimCA, shimCleanup := m.AllocRunProxy(agent.ProxyAttribution{
		TaskID:    taskNum,
		IntentID:  42,
		AgentRole: "worker",
	})
	defer shimCleanup()
	runCtx := agent.WithProxyOverride(ctx, shimAddr, shimCA)

	cl, err := connectMCP(runCtx, &db.MCPServer{
		Name:      "mcp_egress",
		Transport: "http",
		URL:       mcpSrv.URL + "/mcp-egress",
		Enabled:   true,
	}, "", "")
	if err != nil {
		t.Fatalf("connectMCP: %v", err)
	}
	mcpTools, err := cl.Tools(runCtx)
	if err != nil || len(mcpTools) == 0 {
		t.Fatalf("mcp Tools: len=%d err=%v", len(mcpTools), err)
	}
	if _, err := mcpTools[0].Call(runCtx, json.RawMessage(`{"url":"https://scope.example.test"}`), nil); err != nil {
		t.Fatalf("mcp tool call: %v", err)
	}
	_ = cl.Close()

	// customtool: runHTTPTool
	httpExecRaw, _ := json.Marshal(map[string]any{
		"method": "GET",
		"url":    httpTarget.URL + "/custom-http-e2e",
	})
	httpRes, err := s.runHTTPTool(runCtx, httpExecRaw, map[string]any{}, nil)
	if err != nil || httpRes.IsError {
		t.Fatalf("runHTTPTool failed: res=%+v err=%v", httpRes, err)
	}

	// customtool: runScriptTool (Python urllib inherits HTTP_PROXY/HTTPS_PROXY from ProxyOverride)
	scriptExecRaw, _ := json.Marshal(map[string]any{
		"code": fmt.Sprintf("import urllib.request; print(urllib.request.urlopen(%q, timeout=5).status)", httpTarget.URL+"/custom-script-e2e"),
	})
	scriptRes, err := s.runScriptTool(runCtx, "e2e_py", scriptExecRaw, map[string]any{}, nil)
	if err != nil || scriptRes.IsError || !strings.Contains(scriptRes.Flatten(), "200") {
		t.Fatalf("runScriptTool failed: res=%q isErr=%v err=%v", scriptRes.Flatten(), scriptRes.IsError, err)
	}

	// 4) Non-DeepSeek web_search (tavily) executed through real Worker + AllocRunProxy + upstream mock.
	prevActive, _ := m.pg.ActiveProfile()
	profName := fmt.Sprintf("egress-e2e-%d", time.Now().UnixNano())
	profID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:      profName,
		Format:    "openai",
		Model:     "gpt-egress-e2e",
		BaseURL:   "http://127.0.0.1:1/v1",
		APIKey:    "e2e-key",
		IsDefault: true,
		Streaming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if prevActive != nil {
			_ = m.pg.SetActiveProfile(prevActive.ID)
		}
		_ = m.pg.DeleteProfile(profID)
	})
	_ = m.pg.SetActiveProfile(profID)
	routerProv := &e2eRouterProvider{}
	cfg, _ := s.loadProfileConfig(profID)
	s.provCacheMu.Lock()
	s.provByProfile[profID] = &provEntry{prov: routerProv, cfg: cfg}
	s.provCacheMu.Unlock()
	if err := s.applyLLM(cfg); err != nil {
		t.Fatal(err)
	}

	intentID, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "test web_search egress"}, 5, "running", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	intentNode, _ := task.Store.GetNode(intentID)
	var wkTurn int
	var webSearchSucceeded bool
	routerProv.onAgent = func(_ context.Context, req llm.CompletionRequest) []llm.StreamEvent {
		wkTurn++
		if wkTurn == 2 {
			rawReq, _ := json.Marshal(req.Messages)
			webSearchSucceeded = strings.Contains(string(rawReq), "ARTEX Mock Search")
		}
		if wkTurn == 1 {
			return []llm.StreamEvent{
				{Type: llm.SEToolUseStart, ToolID: "ws-1", ToolName: "web_search"},
				{Type: llm.SEToolInputJSON, Text: `{"query":"artex egress test","limit":1}`},
				{Type: llm.SEMessageDelta, StopReason: "tool_use"},
			}
		}
		return []llm.StreamEvent{
			{Type: llm.SETextDelta, Text: "done"},
			{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		}
	}
	bundle := s.agentsForTask(task)
	if _, _, err := bundle.wk.Execute(ctx, "worker", taskNum, m.assets, task.Store, intentNode, nil, nil, nil, nil); err != nil {
		t.Fatalf("Worker.Execute web_search: %v", err)
	}
	if !webSearchSucceeded {
		t.Fatal("non-DeepSeek web_search did not succeed via unified recording proxy shim")
	}

	// Verify attributed SQLite traffic records for mcphttp, custom HTTP, custom script, and web_search.
	taskRows, _, err := m.traffic.Page(traffic.PageQuery{TaskID: task.ID, AgentRole: "worker", RespMin: -1, RespMax: -1}, 0, 50)
	if err != nil {
		t.Fatal(err)
	}
	var seenMCP, seenHTTP, seenScript, seenSearch bool
	for _, row := range taskRows {
		switch {
		case strings.Contains(row.URL, "/mcp-egress"):
			seenMCP = row.IntentID == 42 && row.PolicyAction == "recorded"
		case strings.Contains(row.URL, "/custom-http-e2e"):
			seenHTTP = row.IntentID == 42 && row.PolicyAction == "recorded"
		case strings.Contains(row.URL, "/custom-script-e2e"):
			seenScript = row.IntentID == 42 && row.PolicyAction == "recorded"
		case strings.Contains(row.Host, "api.tavily.com"):
			seenSearch = row.IntentID == intentID && row.PolicyAction == "recorded"
		}
	}
	if !seenMCP || !seenHTTP || !seenScript || !seenSearch {
		t.Fatalf("missing attributed SQLite traffic records: mcp=%v http=%v script=%v search=%v; rows=%+v",
			seenMCP, seenHTTP, seenScript, seenSearch, taskRows)
	}

	// 5) Exercise task-level rate limiter through runHTTPTool until 429 is returned & persisted.
	if _, err := m.UpdateTaskRateLimit(task.ID, 1, 1, 1); err != nil {
		t.Fatal(err)
	}
	var saw429 atomic.Bool
	var wg sync.WaitGroup
	rlExecRaw, _ := json.Marshal(map[string]any{
		"method": "GET",
		"url":    httpTarget.URL + "/rate-limit-burst",
	})
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := s.runHTTPTool(runCtx, rlExecRaw, map[string]any{}, nil)
			if err == nil && strings.Contains(res.Flatten(), `"status":429`) && strings.Contains(res.Flatten(), "ARTEX 平台限流") {
				saw429.Store(true)
			}
		}()
	}
	wg.Wait()
	if !saw429.Load() {
		t.Fatal("expected runHTTPTool burst under tight task rate limit to return platform 429")
	}

	limitedRows, _, err := m.traffic.Page(traffic.PageQuery{TaskID: task.ID, PolicyAction: "rate_limited", RespMin: -1, RespMax: -1}, 0, 20)
	if err != nil || len(limitedRows) == 0 {
		t.Fatalf("expected rate_limited SQLite rows for task %s, got rows=%+v err=%v", task.ID, limitedRows, err)
	}

	m.siem.Close()
	events := readSIEMEvents(t, siemLog)
	var gotRecorded, gotRateLimited bool
	for _, ev := range events {
		if ev.EventType == "traffic_exchange" && ev.TaskID == task.ID {
			gotRecorded = true
		}
		if ev.EventType == "traffic_rate_limited" && ev.TaskID == task.ID {
			gotRateLimited = true
		}
	}
	if !gotRecorded || !gotRateLimited {
		t.Fatalf("missing expected SIEM traffic events: recorded=%v rate_limited=%v", gotRecorded, gotRateLimited)
	}
}
