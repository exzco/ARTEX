package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

const reviewTextLimit = 4000

const BackgroundUserMessage = "user_message"

// ReviewBackground is explicitly bound from the current human message. Generated
// Worker summaries are not accepted. Background cannot override review policy.
type ReviewBackground struct {
	Source    string `json:"source"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ReviewInput contains only the current call, explicitly selected background,
// and optional server-owned guardrail policy + sanitized trajectory.
// Full execution history and call correlation belong to the separate audit record.
type ReviewInput struct {
	Version         int               `json:"version"`
	WorkingDir      string            `json:"working_directory,omitempty"`
	Background      *ReviewBackground `json:"background,omitempty"`
	GuardPolicy     *GuardPolicy      `json:"guard_policy,omitempty"`
	RecentToolCalls []RecentToolCall  `json:"recent_tool_calls,omitempty"`
	Tool            string            `json:"tool_name"`
	Arguments       json.RawMessage   `json:"arguments"`
}

// GuardPolicy holds server-trusted authorization scope, asset intercept rules,
// and operator/task constraints injected at runtime for the security guardrail judge.
type GuardPolicy struct {
	Scope       []string `json:"scope,omitempty"`
	AssetRules  []string `json:"asset_rules,omitempty"`
	Constraints []string `json:"constraints,omitempty"`
}

// RecentToolCall is a sanitized summary of a prior tool invocation (tool name,
// bounded args preview, execution status — never HTTP/tool response bodies or prose).
type RecentToolCall struct {
	Tool        string `json:"tool"`
	ArgsPreview string `json:"args_preview,omitempty"`
	Status      string `json:"status,omitempty"`
}

// GuardPolicyProvider supplies trusted server-side scope/rules/constraints per call.
type GuardPolicyProvider func() GuardPolicy

type reviewContextKey struct{}
type guardPolicyKey struct{}
type reviewEnvironment struct {
	workingDir string
	background ReviewBackground
}

// WithGuardPolicy attaches a trusted server-side policy provider to ctx.
// Only server runtime wires this; unannotated unit contexts keep Version-4
// minimal ReviewInput envelopes unchanged.
func WithGuardPolicy(ctx context.Context, fn GuardPolicyProvider) context.Context {
	if fn == nil {
		return ctx
	}
	return context.WithValue(ctx, guardPolicyKey{}, fn)
}

// WithReviewContext explicitly binds the permitted background for one run. Never
// fall back to the raw turn transcript: it may contain the full scheduler prompt.
// This is application wiring, not a model-callable tool.
func WithReviewContext(ctx context.Context, workingDir string, background ReviewBackground) context.Context {
	return context.WithValue(ctx, reviewContextKey{}, reviewEnvironment{workingDir, background})
}

// WithReviewWorkingDirectory preserves only explicitly selected background.
// Chat runs can be human-initiated or scheduled, so the Agent must not infer
// message provenance from the text it receives.
func WithReviewWorkingDirectory(ctx context.Context, workingDir string) context.Context {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	env.workingDir = workingDir
	return context.WithValue(ctx, reviewContextKey{}, env)
}

func BuildReviewInput(ctx context.Context, tool string, arguments json.RawMessage) (ReviewInput, error) {
	if !json.Valid(arguments) {
		return ReviewInput{}, fmt.Errorf("工具参数不是有效 JSON")
	}
	in := ReviewInput{Version: 4, Tool: tool, Arguments: append(json.RawMessage(nil), arguments...)}
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		in.WorkingDir = env.workingDir
		background := env.background
		if background.Source == BackgroundUserMessage && strings.TrimSpace(background.Text) != "" {
			var cut bool
			background.Text, cut = bounded(background.Text, reviewTextLimit)
			background.Truncated = background.Truncated || cut
			in.Background = &background
		}
	}
	return in, nil
}

// BuildReviewInputForJudge constructs the ReviewInput handed to the small-model
// judge, attaching trusted GuardPolicy and bounded sanitized tool trajectory when
// server runtime attached WithGuardPolicy on ctx.
func BuildReviewInputForJudge(ctx context.Context, tool string, arguments json.RawMessage, contextSteps int) (ReviewInput, error) {
	in, err := BuildReviewInput(ctx, tool, arguments)
	if err != nil {
		return in, err
	}
	if fn, ok := ctx.Value(guardPolicyKey{}).(GuardPolicyProvider); ok && fn != nil {
		gp := fn()
		if len(gp.Scope) > 0 || len(gp.AssetRules) > 0 || len(gp.Constraints) > 0 {
			in.GuardPolicy = &gp
		}
		if contextSteps > 0 {
			in.RecentToolCalls = recentToolCalls(ctx, contextSteps)
		}
	}
	return in, nil
}
