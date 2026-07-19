package hook

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/ndstab/hardno-engine/internal/heuristic"
	"github.com/ndstab/hardno-engine/internal/policy"
	"github.com/ndstab/hardno-engine/internal/trace"
)

const defaultMaxInputBytes int64 = 1 << 20
const externalContentWindow = 5 * time.Minute

type Options struct {
	Home          string
	ProjectDir    string
	MaxInputBytes int64
}

func Run(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer, opts Options) int {
	maxInput := opts.MaxInputBytes
	if maxInput <= 0 {
		maxInput = defaultMaxInputBytes
	}
	data, err := io.ReadAll(io.LimitReader(stdin, maxInput+1))
	if err != nil {
		return failClosed(stdout, stderr, fmt.Sprintf("could not read hook input: %v", err))
	}
	if int64(len(data)) > maxInput {
		return failClosed(stdout, stderr, fmt.Sprintf("input exceeds %d bytes", maxInput))
	}
	if err := ctx.Err(); err != nil {
		return failClosed(stdout, stderr, fmt.Sprintf("hook evaluation canceled: %v", err))
	}

	var input Input
	if err := json.Unmarshal(data, &input); err != nil {
		return failClosed(stdout, stderr, fmt.Sprintf("invalid hook JSON: %v", err))
	}
	if input.SessionID == "" {
		return failClosed(stdout, stderr, "session_id is required")
	}
	if input.CWD == "" {
		return failClosed(stdout, stderr, "cwd is required")
	}

	event, supported, err := Normalize(input)
	if err != nil {
		return failClosed(stdout, stderr, err.Error())
	}
	if !supported {
		return writeResponse(stdout, stderr, Response{})
	}
	projectDir := opts.ProjectDir
	if projectDir == "" {
		projectDir = input.CWD
	}
	event.ProjectDir = projectDir

	store, err := trace.Open(opts.Home)
	if err != nil {
		return failClosed(stdout, stderr, fmt.Sprintf("could not open trace store: %v", err))
	}
	if event.Domain != "" {
		seen, err := store.HasDomain(event.Domain)
		if err != nil {
			store.Close()
			return failClosed(stdout, stderr, fmt.Sprintf("could not query domain history: %v", err))
		}
		event.NewDomain = !seen
	}
	heuristicContext := heuristic.Context{}
	if event.ActionType == "exec" {
		domain, found, err := store.RecentExternalDomain(input.SessionID, time.Now().UTC().Add(-externalContentWindow))
		if err != nil {
			store.Close()
			return failClosed(stdout, stderr, fmt.Sprintf("could not query recent external content: %v", err))
		}
		if found {
			heuristicContext.RecentExternalDomain = domain
		}
	}

	engine, err := policy.Load(projectDir, opts.Home)
	if err != nil {
		store.Close()
		return failClosed(stdout, stderr, fmt.Sprintf("could not load policy: %v", err))
	}
	decision := engine.Evaluate(event)
	originalRuleID := decision.RuleID
	if originalRuleID != "" {
		allowed, err := store.SessionAllows(input.SessionID, originalRuleID)
		if err != nil {
			store.Close()
			return failClosed(stdout, stderr, fmt.Sprintf("could not query session exception: %v", err))
		}
		if allowed {
			decision = policy.Decision{
				Action:   policy.Allow,
				RuleID:   "session.allow." + originalRuleID,
				RuleName: "Session exception",
				Reason:   "the user allowed this rule for the current session",
				Layer:    "session",
			}
		}
	}
	signals := heuristic.AnalyzeWithContext(event, heuristicContext)
	decision = heuristic.ApplyHookDecision(decision, signals)
	receipt := makeTraceEvent(input, event, decision, originalRuleID, signals)
	if err := store.Append(&receipt); err != nil {
		store.Close()
		return failClosed(stdout, stderr, fmt.Sprintf("could not record trace receipt: %v", err))
	}
	if err := store.Close(); err != nil {
		return failClosed(stdout, stderr, fmt.Sprintf("could not close trace store: %v", err))
	}

	if decision.Action == policy.Allow && decision.RuleID == "" {
		return writeResponse(stdout, stderr, Response{})
	}
	return writeResponse(stdout, stderr, decisionResponse(decision, receipt.ID))
}

func makeTraceEvent(input Input, event policy.Event, decision policy.Decision, originalRuleID string, signals []trace.Signal) trace.Event {
	return trace.Event{
		SessionID:      input.SessionID,
		Source:         "hook",
		Agent:          "compatibility-hook",
		ActionType:     event.ActionType,
		Argv:           event.Argv,
		Path:           event.Path,
		Domain:         event.Domain,
		Decision:       string(decision.Action),
		RuleID:         decision.RuleID,
		OriginalRuleID: originalRuleID,
		RuleName:       decision.RuleName,
		Reason:         decision.Reason,
		PolicyLayer:    decision.Layer,
		Signals:        signals,
		WorkingDir:     event.WorkingDir,
	}
}

func decisionResponse(decision policy.Decision, receiptID string) Response {
	verb := "requires approval for"
	if decision.Action == policy.Deny {
		verb = "blocked"
	} else if decision.Action == policy.Allow {
		verb = "allowed"
	}
	reason := strings.TrimSpace(decision.Reason)
	if reason == "" {
		reason = decision.RuleName
	}
	return Response{HookSpecificOutput: &SpecificOutput{
		HookEventName:            "PreToolUse",
		PermissionDecision:       string(decision.Action),
		PermissionDecisionReason: fmt.Sprintf("hardno %s %s: %s (receipt %s)", verb, decision.RuleID, reason, receiptID[:8]),
	}}
}

func failClosed(stdout, stderr io.Writer, reason string) int {
	fmt.Fprintf(stderr, "hardno hook: %s\n", reason)
	response := Response{HookSpecificOutput: &SpecificOutput{
		HookEventName:            "PreToolUse",
		PermissionDecision:       "ask",
		PermissionDecisionReason: "hardno could not verify this action: " + reason,
	}}
	return writeResponse(stdout, stderr, response)
}

func writeResponse(stdout, stderr io.Writer, response Response) int {
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		fmt.Fprintf(stderr, "hardno hook: encode response: %v\n", err)
	}
	return 0
}
