package trace

import "time"

type Signal struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

type Event struct {
	ID             string    `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	SessionID      string    `json:"session_id"`
	Source         string    `json:"source"`
	Agent          string    `json:"agent,omitempty"`
	ActionType     string    `json:"action_type"`
	Argv           []string  `json:"argv,omitempty"`
	Path           string    `json:"path,omitempty"`
	Domain         string    `json:"domain,omitempty"`
	Decision       string    `json:"decision"`
	RuleID         string    `json:"rule_id,omitempty"`
	OriginalRuleID string    `json:"original_rule_id,omitempty"`
	RuleName       string    `json:"rule_name,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	PolicyLayer    string    `json:"policy_layer,omitempty"`
	Signals        []Signal  `json:"signals,omitempty"`
	WorkingDir     string    `json:"working_directory"`
}
