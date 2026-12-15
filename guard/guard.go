// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/audit"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/hook"
	actool "github.com/Autumn-27/norma/tool"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	siem        atomic.Pointer[audit.Sink]
}

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

// SetAuditSink attaches an asynchronous SIEM audit sink to record tool-guardrail
// verdicts cleanly. Safe to call concurrently.
func (g *Guard) SetAuditSink(s *audit.Sink) {
	if g == nil {
		return
	}
	g.siem.Store(s)
}

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{attrib: map[string]int{}, interceptor: ic}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

type executeExtraInput struct {
	ToolName string          `json:"tool_name"`
	Params   json.RawMessage `json:"params"`
}

func unwrapToolCall(toolName string, raw json.RawMessage) (evalTool string, evalInput []byte, cmdSummary string) {
	evalTool = toolName
	evalInput = raw
	if toolName == actool.ExecuteExtraToolName {
		var wrap executeExtraInput
		if json.Unmarshal(raw, &wrap) == nil && strings.TrimSpace(wrap.ToolName) != "" {
			evalTool = strings.TrimSpace(wrap.ToolName)
			if len(bytes.TrimSpace(wrap.Params)) > 0 && string(bytes.TrimSpace(wrap.Params)) != "null" {
				evalInput = wrap.Params
			} else {
				evalInput = []byte(`{}`)
			}
		}
	}
	switch evalTool {
	case "Bash", "shell_open":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(evalInput, &in)
		cmdSummary = in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(evalInput, &in)
		cmdSummary = in.Text
	case "WebFetch":
		var in struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(evalInput, &in)
		cmdSummary = in.URL
	case "web_search":
		var in struct {
			Query string `json:"query"`
		}
		_ = json.Unmarshal(evalInput, &in)
		cmdSummary = in.Query
	default:
		if len(evalInput) > 0 && evalTool != toolName {
			s := string(bytes.TrimSpace(evalInput))
			if len(s) > 200 {
				s = s[:200] + "…"
			}
			cmdSummary = evalTool + " " + s
		}
	}
	return evalTool, evalInput, cmdSummary
}

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	// Unwrap ExecuteExtraTool (deferred MCP / custom tools) so both audit logs and
	// security guardrails evaluate the actual inner tool + params, while Trace
	// correlation keeps the outer event coordinates.
	evalTool, evalInput, cmd := unwrapToolCall(ev.ToolName, ev.Input)
	g.record(evalTool, "allow", "", cmd)
	return g.applyIntercept(ctx, ev.ToolName, ev.Input, evalTool, evalInput)
}

// applyIntercept evaluates Tier 0/1/2 intercept rules and the small-model judge.
func (g *Guard) applyIntercept(ctx context.Context, rawTool string, rawInput []byte, evalTool string, evalInput []byte) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(evalTool) {
		return hook.Result{}
	}
	// Correlate against the outer SDK tool call event (e.g. ExecuteExtraTool or Bash).
	ctx = intercept.WithCall(ctx, rawTool, rawInput)
	dec, matched := g.interceptor.Match(evalTool, evalInput)
	if !matched {
		// Tier 2: small-model guardrail evaluation when no static Tier 1 rule matched.
		d, judged := g.interceptor.Judge(ctx, evalTool, evalInput)
		if !judged {
			return hook.Result{}
		}
		dec = d
	}
	switch dec.Action {
	case "deny":
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, evalTool, evalInput, "denied")
		g.emitGuardSIEM(ctx, evalTool, rawTool, dec, "denied")
		return g.block(evalTool, systemBlockMessage(dec.Message), "")
	case "allow":
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, evalTool, evalInput, "allowed")
		g.emitGuardSIEM(ctx, evalTool, rawTool, dec, "allowed")
		return hook.Result{}
	case "ask":
		if ctx.Err() != nil {
			g.emitGuardSIEM(ctx, evalTool, rawTool, dec, "denied")
			return g.block(evalTool, systemBlockMessage("工作已取消，平台安全管控阻止执行"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, evalTool, evalInput) {
			g.emitGuardSIEM(ctx, evalTool, rawTool, dec, "denied")
			return g.block(evalTool, systemBlockMessage("人工审批未通过（用户拒绝或审批超时）"), "")
		}
		g.emitGuardSIEM(ctx, evalTool, rawTool, dec, "allowed")
		return hook.Result{}
	}
	return hook.Result{}
}

func (g *Guard) emitGuardSIEM(ctx context.Context, evalTool, rawTool string, dec intercept.Decision, outcome string) {
	s := g.siem.Load()
	if s == nil {
		return
	}
	taskID, agentLabel := intercept.TaskInfoFromContext(ctx)
	payload := map[string]any{
		"tool":           evalTool,
		"action":         dec.Action,
		"outcome":        outcome,
		"reason":         dec.Message,
		"rule_name":      dec.RuleName,
		"rule_id":        dec.RuleID,
		"model_fallback": dec.ModelFallback,
		"profile_id":     dec.ProfileID,
	}
	if rawTool != "" && rawTool != evalTool {
		payload["wrapped_tool"] = rawTool
	}
	s.Emit(audit.Event{
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		EventType: "tool_guard",
		TaskID:    taskID,
		AgentRole: agentLabel,
		ConvID:    intercept.ConvIDFromContext(ctx),
		Payload:   payload,
	})
}

// systemBlockMessage frames an intercept block as an ARTEX platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【ARTEX 平台管控·非目标防御】此调用被平台拦截。" +
		"原因：" + reason + "。此操作被禁止。"
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

func isPlatformGuardOutput(b []byte) bool {
	return bytes.Contains(b, []byte("【ARTEX 平台限流】")) ||
		bytes.Contains(b, []byte("【ARTEX 平台管控")) ||
		bytes.Contains(b, []byte("X-Artex-Guard: ratelimit"))
}

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF, while never blaming the target for ARTEX platform
// rate limits or safety-guard blocks.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	if ev.ToolName != "Bash" && ev.ToolName != "WebFetch" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case isPlatformGuardOutput(ev.Result):
		// Platform rate limit / governance block is not target WAF/blocking.
		if ev.IsError {
			class = "error"
		}
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
