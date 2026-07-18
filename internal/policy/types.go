package policy

type Action string

const (
	Allow Action = "allow"
	Deny  Action = "deny"
	Ask   Action = "ask"
	Warn  Action = "warn"
)

type Matcher struct {
	Command        string `yaml:"command,omitempty"`
	Path           string `yaml:"path,omitempty"`
	Domain         string `yaml:"domain,omitempty"`
	OutsideProject *bool  `yaml:"outside_project,omitempty"`
	NewDomain      *bool  `yaml:"new_domain,omitempty"`
}

type Rule struct {
	ID     string  `yaml:"id"`
	Name   string  `yaml:"name,omitempty"`
	Reason string  `yaml:"reason,omitempty"`
	Action Action  `yaml:"action"`
	Match  Matcher `yaml:"match"`
}

type Layer struct {
	Name  string
	Rules []Rule
}

type Event struct {
	ActionType     string
	Argv           []string
	Path           string
	Domain         string
	WorkingDir     string
	ProjectDir     string
	Branch         string
	OutsideProject bool
	NewDomain      bool
}

type Decision struct {
	Action   Action
	RuleID   string
	RuleName string
	Reason   string
	Layer    string
}
