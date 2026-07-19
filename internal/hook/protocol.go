package hook

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/ndstab/hardno-engine/internal/policy"
)

var commandURLPattern = regexp.MustCompile(`https?://[^[:space:]'"|;)]+`)

type Input struct {
	SessionID     string          `json:"session_id"`
	CWD           string          `json:"cwd"`
	HookEventName string          `json:"hook_event_name"`
	ToolName      string          `json:"tool_name"`
	ToolInput     json.RawMessage `json:"tool_input"`
}

type Response struct {
	HookSpecificOutput *SpecificOutput `json:"hookSpecificOutput,omitempty"`
}

type SpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
}

func Normalize(input Input) (policy.Event, bool, error) {
	base := policy.Event{WorkingDir: input.CWD, ProjectDir: input.CWD}
	switch input.HookEventName {
	case "PostToolUse":
		return policy.Event{}, false, nil
	case "PreToolUse":
		// Continue below.
	default:
		return policy.Event{}, false, fmt.Errorf("unsupported hook event %q", input.HookEventName)
	}

	switch input.ToolName {
	case "Bash":
		var tool struct {
			Command string `json:"command"`
		}
		if err := decodeToolInput(input.ToolInput, &tool); err != nil {
			return policy.Event{}, false, fmt.Errorf("parse Bash tool_input: %w", err)
		}
		if strings.TrimSpace(tool.Command) == "" {
			return policy.Event{}, false, fmt.Errorf("Bash command is required")
		}
		base.ActionType = "exec"
		base.Argv = []string{tool.Command}
		base.Domain = firstCommandDomain(tool.Command)
		return base, true, nil
	case "Write", "Edit":
		var tool struct {
			FilePath string `json:"file_path"`
		}
		if err := decodeToolInput(input.ToolInput, &tool); err != nil {
			return policy.Event{}, false, fmt.Errorf("parse %s tool_input: %w", input.ToolName, err)
		}
		if strings.TrimSpace(tool.FilePath) == "" {
			return policy.Event{}, false, fmt.Errorf("%s file_path is required", input.ToolName)
		}
		base.ActionType = "file-write"
		base.Path = tool.FilePath
		return base, true, nil
	case "WebFetch":
		var tool struct {
			URL string `json:"url"`
		}
		if err := decodeToolInput(input.ToolInput, &tool); err != nil {
			return policy.Event{}, false, fmt.Errorf("parse WebFetch tool_input: %w", err)
		}
		domain, err := webDomain(tool.URL)
		if err != nil {
			return policy.Event{}, false, fmt.Errorf("WebFetch url is invalid: %w", err)
		}
		base.ActionType = "network"
		base.Domain = domain
		return base, true, nil
	default:
		return policy.Event{}, false, nil
	}
}

func decodeToolInput(raw json.RawMessage, target any) error {
	if len(raw) == 0 {
		return fmt.Errorf("tool_input is required")
	}
	if err := json.Unmarshal(raw, target); err != nil {
		return err
	}
	return nil
}

func firstCommandDomain(command string) string {
	raw := commandURLPattern.FindString(command)
	if raw == "" {
		return ""
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(parsed.Hostname())
}

func webDomain(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Hostname() == "" {
		return "", fmt.Errorf("an absolute http(s) URL is required")
	}
	return strings.ToLower(parsed.Hostname()), nil
}
