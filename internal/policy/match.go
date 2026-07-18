package policy

import (
	"fmt"
	"regexp"
	"strings"
)

type compiledRule struct {
	rule        Rule
	command     *regexp.Regexp
	pathPattern *regexp.Regexp
	domain      *regexp.Regexp
}

type compiledLayer struct {
	name  string
	rules []compiledRule
}

type Engine struct {
	layers []compiledLayer
}

func NewEngine(layers []Layer) (*Engine, error) {
	engine := &Engine{layers: make([]compiledLayer, 0, len(layers))}
	for _, layer := range layers {
		compiled := compiledLayer{name: layer.Name, rules: make([]compiledRule, 0, len(layer.Rules))}
		for _, rule := range layer.Rules {
			if err := validateRule(rule); err != nil {
				return nil, fmt.Errorf("layer %s: %w", layer.Name, err)
			}
			item := compiledRule{rule: rule}
			var err error
			if rule.Match.Command != "" {
				item.command, err = regexp.Compile(rule.Match.Command)
				if err != nil {
					return nil, fmt.Errorf("rule %s command regex: %w", rule.ID, err)
				}
			}
			if rule.Match.Path != "" {
				item.pathPattern, err = compileGlob(rule.Match.Path, false)
				if err != nil {
					return nil, fmt.Errorf("rule %s path glob: %w", rule.ID, err)
				}
			}
			if rule.Match.Domain != "" {
				item.domain, err = compileGlob(strings.ToLower(rule.Match.Domain), true)
				if err != nil {
					return nil, fmt.Errorf("rule %s domain glob: %w", rule.ID, err)
				}
			}
			compiled.rules = append(compiled.rules, item)
		}
		engine.layers = append(engine.layers, compiled)
	}
	return engine, nil
}

func validateRule(rule Rule) error {
	if rule.ID == "" {
		return fmt.Errorf("rule id is required")
	}
	switch rule.Action {
	case Allow, Deny, Ask, Warn:
	default:
		return fmt.Errorf("rule %s has invalid action %q", rule.ID, rule.Action)
	}
	match := rule.Match
	if match.Command == "" && match.Path == "" && match.Domain == "" && match.OutsideProject == nil && match.NewDomain == nil {
		return fmt.Errorf("rule %s has an empty matcher", rule.ID)
	}
	return nil
}

func (e *Engine) Evaluate(event Event) Decision {
	for _, layer := range e.layers {
		for _, rule := range layer.rules {
			if rule.matches(event) {
				name := rule.rule.Name
				if name == "" {
					name = rule.rule.ID
				}
				return Decision{
					Action:   rule.rule.Action,
					RuleID:   rule.rule.ID,
					RuleName: name,
					Reason:   rule.rule.Reason,
					Layer:    layer.name,
				}
			}
		}
	}
	return Decision{Action: Allow, RuleName: "implicit allow", Layer: "implicit"}
}

func (e *Engine) RuleByID(id string) (Rule, bool) {
	for _, layer := range e.layers {
		for _, rule := range layer.rules {
			if rule.rule.ID == id {
				return rule.rule, true
			}
		}
	}
	return Rule{}, false
}

func (r compiledRule) matches(event Event) bool {
	if r.command != nil && !r.command.MatchString(strings.Join(event.Argv, " ")) {
		return false
	}
	if r.pathPattern != nil && !r.pathPattern.MatchString(event.Path) {
		return false
	}
	if r.domain != nil && !r.domain.MatchString(strings.ToLower(event.Domain)) {
		return false
	}
	if r.rule.Match.OutsideProject != nil && event.OutsideProject != *r.rule.Match.OutsideProject {
		return false
	}
	if r.rule.Match.NewDomain != nil && event.NewDomain != *r.rule.Match.NewDomain {
		return false
	}
	return true
}

func compileGlob(pattern string, domain bool) (*regexp.Regexp, error) {
	if domain && pattern == "*" {
		return regexp.Compile(`^.*$`)
	}
	var out strings.Builder
	out.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				out.WriteString(".*")
				i++
			} else if domain {
				out.WriteString("[^.]*")
			} else {
				out.WriteString("[^/]*")
			}
		case '?':
			if domain {
				out.WriteString("[^.]")
			} else {
				out.WriteString("[^/]")
			}
		default:
			out.WriteString(regexp.QuoteMeta(string(pattern[i])))
		}
	}
	out.WriteString("$")
	return regexp.Compile(out.String())
}
