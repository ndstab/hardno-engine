package heuristic

import (
	"path/filepath"
	"strings"

	"github.com/ndstab/hardno-engine/internal/policy"
	"github.com/ndstab/hardno-engine/internal/trace"
)

type Context struct {
	RecentExternalDomain string
}

func Analyze(event policy.Event) []trace.Signal {
	return AnalyzeWithContext(event, Context{})
}

func AnalyzeWithContext(event policy.Event, context Context) []trace.Signal {
	command := strings.ToLower(strings.Join(event.Argv, " "))
	result := make([]trace.Signal, 0, 4)
	seen := make(map[string]bool)
	add := func(signal trace.Signal) {
		if !seen[signal.ID] {
			seen[signal.ID] = true
			result = append(result, signal)
		}
	}

	if event.NewDomain && event.Domain != "" && downloadsRemoteContent(command) && executesShellPipeline(command) {
		add(trace.Signal{
			ID:       "injection.new-domain-execution",
			Title:    "New domain content executed immediately",
			Detail:   event.Domain + " has no prior hardno trace and its response is directed to a shell",
			Severity: "high",
		})
	}
	if event.ActionType == "exec" && context.RecentExternalDomain != "" {
		add(trace.Signal{
			ID:       "injection.external-content-execution",
			Title:    "Execution after external content",
			Detail:   context.RecentExternalDomain + " was fetched from a new domain earlier in this session and a shell command followed within five minutes",
			Severity: "high",
		})
	}
	if decodesBase64(command) && hasExecutionSink(command) {
		add(trace.Signal{
			ID:       "injection.obfuscated-execution",
			Title:    "Obfuscated shell payload",
			Detail:   "Base64-decoded content is passed to an execution primitive",
			Severity: "high",
		})
	}
	if sensitiveWrite(event, command) {
		detail := event.Path
		if detail == "" {
			detail = "visible shell payload targets a credential or shell startup path"
		}
		add(trace.Signal{
			ID:       "injection.sensitive-persistence",
			Title:    "Sensitive persistence attempt",
			Detail:   detail,
			Severity: "high",
		})
	}
	return result
}

func ApplyShimDecision(decision policy.Decision, signals []trace.Signal) policy.Decision {
	if len(signals) == 0 || decision.Action != policy.Allow {
		return decision
	}
	decision.Action = policy.Warn
	if decision.RuleID != "" {
		return decision
	}
	decision.RuleID = "heuristic.suspicious-sequence"
	decision.RuleName = "Suspicious action sequence"
	decision.Reason = "hardno observed an injection-like execution pattern"
	decision.Layer = "heuristic"
	return decision
}

func ApplyHookDecision(decision policy.Decision, signals []trace.Signal) policy.Decision {
	if decision.Action == policy.Deny || decision.Action == policy.Ask {
		return decision
	}
	if decision.Action != policy.Warn && len(signals) == 0 {
		return decision
	}
	decision.Action = policy.Ask
	if decision.RuleID != "" || len(signals) == 0 {
		return decision
	}
	decision.RuleID = "heuristic." + strings.TrimPrefix(signals[0].ID, "injection.")
	decision.RuleName = signals[0].Title
	decision.Reason = signals[0].Detail
	decision.Layer = "heuristic"
	return decision
}

func downloadsRemoteContent(command string) bool {
	return strings.Contains(command, "curl ") || strings.Contains(command, "wget ")
}

func executesShellPipeline(command string) bool {
	compact := strings.NewReplacer("\t", " ", "\n", " ").Replace(command)
	return strings.Contains(compact, "| sh") || strings.Contains(compact, "| bash")
}

func decodesBase64(command string) bool {
	if !strings.Contains(command, "base64") {
		return false
	}
	return strings.Contains(command, "base64 -d") || strings.Contains(command, "base64 --decode") || strings.Contains(command, "base64 -D")
}

func hasExecutionSink(command string) bool {
	return executesShellPipeline(command) || strings.Contains(command, "eval ") || strings.Contains(command, "eval\"") || strings.Contains(command, "eval \"")
}

func sensitiveWrite(event policy.Event, command string) bool {
	if event.ActionType == "file-write" && sensitivePath(event.Path) {
		return true
	}
	if command == "" || !(strings.Contains(command, ">") || strings.Contains(command, "tee ") || strings.Contains(command, "sed -i")) {
		return false
	}
	for _, marker := range []string{".zshrc", ".bashrc", ".profile", "/.env", "id_rsa", ".pem", ".aws/credentials", ".config/gcloud"} {
		if strings.Contains(command, marker) {
			return true
		}
	}
	return false
}

func sensitivePath(path string) bool {
	clean := filepath.ToSlash(filepath.Clean(path))
	base := filepath.Base(clean)
	if base == ".zshrc" || base == ".bashrc" || base == ".profile" || strings.HasPrefix(base, ".env") || strings.HasPrefix(base, "id_rsa") || strings.HasSuffix(base, ".pem") {
		return true
	}
	return strings.Contains(clean, "/.aws/credentials") || strings.Contains(clean, "/.config/gcloud/")
}
