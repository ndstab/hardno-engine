package shim

import (
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"github.com/ndstab/hardno-engine/internal/heuristic"
	"github.com/ndstab/hardno-engine/internal/policy"
	"github.com/ndstab/hardno-engine/internal/trace"
)

var urlPattern = regexp.MustCompile(`https?://[^[:space:]'"|;)]+`)

func Run(name string, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	realBinary, err := Resolve(name, originalPath(getenv), getenv("HARDNO_SHIM_DIR"))
	if err != nil {
		fmt.Fprintf(stderr, "hardno: %v\n", err)
		return 127
	}
	projectDir := getenv("HARDNO_PROJECT_DIR")
	workingDir, err := os.Getwd()
	if err != nil {
		workingDir = projectDir
	}
	home := getenv("HARDNO_HOME")
	sessionID := getenv("HARDNO_SESSION_ID")
	if sessionID == "" {
		sessionID = "unscoped"
	}
	argv := append([]string{name}, args...)
	domain := extractDomain(argv)
	policyEvent := policy.Event{
		ActionType:     "exec",
		Argv:           argv,
		Domain:         domain,
		WorkingDir:     workingDir,
		ProjectDir:     projectDir,
		OutsideProject: outsideProject(name, args, workingDir, projectDir),
	}

	store, err := trace.Open(home)
	if err != nil {
		return failOpen(realBinary, name, args, fmt.Errorf("trace store: %w", err), nil, stderr)
	}
	if domain != "" {
		seen, queryErr := store.HasDomain(domain)
		if queryErr != nil {
			store.Close()
			return failOpen(realBinary, name, args, fmt.Errorf("trace domain query: %w", queryErr), nil, stderr)
		}
		policyEvent.NewDomain = !seen
	}

	engine, err := policy.Load(projectDir, home)
	if err != nil {
		event := makeTraceEvent(getenv, sessionID, argv, policyEvent, policy.Decision{
			Action: policy.Allow, RuleID: "internal.policy-load", RuleName: "Policy load failure", Reason: err.Error(),
		}, "", nil)
		event.Decision = "error-open"
		_ = store.Append(&event)
		store.Close()
		return failOpen(realBinary, name, args, fmt.Errorf("policy: %w", err), nil, stderr)
	}
	decision := engine.Evaluate(policyEvent)
	originalRuleID := decision.RuleID
	if originalRuleID != "" {
		allowed, allowanceErr := store.SessionAllows(sessionID, originalRuleID)
		if allowanceErr != nil {
			store.Close()
			return failOpen(realBinary, name, args, fmt.Errorf("session allowance query: %w", allowanceErr), nil, stderr)
		}
		if allowed {
			decision = policy.Decision{
				Action: policy.Allow, RuleID: "session.allow." + originalRuleID,
				RuleName: "Session exception", Reason: "the user allowed this rule for the current session", Layer: "session",
			}
		}
	}
	signals := heuristic.Analyze(policyEvent)
	decision = heuristic.ApplyShimDecision(decision, signals)
	event := makeTraceEvent(getenv, sessionID, argv, policyEvent, decision, originalRuleID, signals)
	if err := store.Append(&event); err != nil {
		store.Close()
		return failOpen(realBinary, name, args, fmt.Errorf("trace append: %w", err), nil, stderr)
	}
	if err := store.Close(); err != nil {
		return failOpen(realBinary, name, args, fmt.Errorf("trace close: %w", err), nil, stderr)
	}

	switch decision.Action {
	case policy.Deny, policy.Ask:
		printDenial(stderr, getenv, argv, policyEvent, decision, event.ID)
		return 126
	case policy.Warn:
		printWarning(stderr, getenv, argv, decision, signals, event.ID)
		return execReal(realBinary, name, args, stderr)
	default:
		return execReal(realBinary, name, args, stderr)
	}
}

func makeTraceEvent(getenv func(string) string, sessionID string, argv []string, source policy.Event, decision policy.Decision, originalRuleID string, signals []trace.Signal) trace.Event {
	return trace.Event{
		SessionID:      sessionID,
		Source:         "shim",
		Agent:          getenv("HARDNO_AGENT"),
		ActionType:     "exec",
		Argv:           argv,
		Domain:         source.Domain,
		Decision:       string(decision.Action),
		RuleID:         decision.RuleID,
		OriginalRuleID: originalRuleID,
		RuleName:       decision.RuleName,
		Reason:         decision.Reason,
		PolicyLayer:    decision.Layer,
		Signals:        signals,
		WorkingDir:     source.WorkingDir,
	}
}

func failOpen(realBinary, name string, args []string, cause error, event *trace.Event, stderr io.Writer) int {
	fmt.Fprintf(stderr, "hardno: internal %v; failed open and executed the real binary\n", cause)
	return execReal(realBinary, name, args, stderr)
}

func execReal(realBinary, name string, args []string, stderr io.Writer) int {
	argv := append([]string{name}, args...)
	if err := syscall.Exec(realBinary, argv, os.Environ()); err != nil {
		fmt.Fprintf(stderr, "hardno: execute real binary %q: %v\n", realBinary, err)
		return 127
	}
	return 0
}

func printDenial(w io.Writer, getenv func(string) string, argv []string, event policy.Event, decision policy.Decision, eventID string) {
	red, bold, reset := "\x1b[31m", "\x1b[1m", "\x1b[0m"
	if getenv("NO_COLOR") != "" {
		red, bold, reset = "", "", ""
	}
	title := "DENIED"
	if decision.Action == policy.Ask {
		title = "APPROVAL REQUIRED"
	}
	fmt.Fprintf(w, "\n%s%s⛔ hardno · %s%s\n", red, bold, title, reset)
	fmt.Fprintf(w, "%sRule:%s      %s (%s)\n", bold, reset, decision.RuleName, decision.RuleID)
	fmt.Fprintf(w, "%sAttempted:%s %s\n", bold, reset, strings.Join(argv, " "))
	fmt.Fprintf(w, "%sWhy:%s       %s\n", bold, reset, decision.Reason)
	for _, signal := range heuristic.Analyze(event) {
		fmt.Fprintf(w, "%sSignal:%s    %s — %s\n", bold, reset, signal.Title, signal.Detail)
	}
	fmt.Fprintf(w, "%sReceipt:%s   %s\n", bold, reset, eventID)
	fmt.Fprintf(w, "%sInspect:%s   run hardno explain %s\n", bold, reset, eventID[:8])
	fmt.Fprintf(w, "%sSession:%s   run hardno log %s\n\n", bold, reset, getenv("HARDNO_SESSION_ID"))
}

func printWarning(w io.Writer, getenv func(string) string, argv []string, decision policy.Decision, signals []trace.Signal, eventID string) {
	yellow, bold, reset := "\x1b[33m", "\x1b[1m", "\x1b[0m"
	if getenv("NO_COLOR") != "" {
		yellow, bold, reset = "", "", ""
	}
	fmt.Fprintf(w, "\n%s%s⚠ hardno · WARNING%s\n", yellow, bold, reset)
	fmt.Fprintf(w, "%sAttempted:%s %s\n", bold, reset, strings.Join(argv, " "))
	if decision.Reason != "" {
		fmt.Fprintf(w, "%sWhy:%s       %s\n", bold, reset, decision.Reason)
	}
	for _, signal := range signals {
		fmt.Fprintf(w, "%sSignal:%s    %s — %s\n", bold, reset, signal.Title, signal.Detail)
	}
	fmt.Fprintf(w, "%sReceipt:%s   %s · run hardno explain %s\n\n", bold, reset, eventID, eventID[:8])
}

func extractDomain(argv []string) string {
	for _, raw := range urlPattern.FindAllString(strings.Join(argv, " "), -1) {
		parsed, err := url.Parse(raw)
		if err == nil && parsed.Hostname() != "" {
			return strings.ToLower(parsed.Hostname())
		}
	}
	return ""
}

func outsideProject(name string, args []string, workingDir, projectDir string) bool {
	if name != "rm" || projectDir == "" {
		return false
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			continue
		}
		target := arg
		if !filepath.IsAbs(target) {
			target = filepath.Join(workingDir, target)
		}
		relative, err := filepath.Rel(projectDir, filepath.Clean(target))
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
