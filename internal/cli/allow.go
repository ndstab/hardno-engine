package cli

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/ndstab/hardno-engine/internal/policy"
	"github.com/ndstab/hardno-engine/internal/trace"
)

func runAllow(args []string, streams Streams, getenv func(string) string) int {
	if len(args) < 2 {
		fmt.Fprintln(streams.Stderr, "hardno: allow requires one scope: --session, --project, or --global")
		return 2
	}
	ruleID, scope := args[0], args[1]
	if scope != "--project" && scope != "--global" && scope != "--session" {
		fmt.Fprintf(streams.Stderr, "hardno: unknown scope %q; use --session, --project, or --global\n", scope)
		return 2
	}
	if (scope != "--session" && len(args) != 2) || (scope == "--session" && len(args) > 3) {
		fmt.Fprintln(streams.Stderr, "hardno: allow accepts one scope; only --session may be followed by a session ID")
		return 2
	}

	home := hardnoHome(getenv)
	project := projectDir(getenv)
	engine, err := policy.Load(project, home)
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: load policy: %v\n", err)
		return 1
	}
	original, found := engine.RuleByID(ruleID)
	if !found {
		fmt.Fprintf(streams.Stderr, "hardno: unknown rule %q; copy the rule ID from hardno log or hardno explain\n", ruleID)
		return 2
	}

	if scope == "--session" {
		sessionID := ""
		if len(args) == 3 {
			sessionID = args[2]
		}
		return allowSession(streams, home, sessionID, ruleID)
	}

	generated := original
	generated.ID = "allow." + original.ID
	generated.Name = "Allow: " + original.Name
	generated.Reason = fmt.Sprintf("explicit %s exception for %s", scopeName(scope), original.ID)
	generated.Action = policy.Allow
	filename := filepath.Join(project, ".hardno.yaml")
	if scope == "--global" {
		filename = filepath.Join(home, "policy.yaml")
	}
	if err := policy.PrependRule(filename, generated); err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: write %s exception: %v\n", scopeName(scope), err)
		return 1
	}
	fmt.Fprintf(streams.Stdout, "Allowed %s for this %s.\n", ruleID, scopeName(scope))
	fmt.Fprintf(streams.Stdout, "Rule:   %s\n", generated.ID)
	fmt.Fprintf(streams.Stdout, "Policy: %s\n", filename)
	return 0
}

func allowSession(streams Streams, home, sessionID, ruleID string) int {
	store, err := trace.Open(home)
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: open trace store: %v\n", err)
		return 1
	}
	defer store.Close()
	if sessionID == "" {
		sessionID, err = store.LatestSession()
		if errors.Is(err, trace.ErrNoSessions) {
			fmt.Fprintln(streams.Stderr, "hardno: no session exists yet; start one with hardno wrap -- <agent>")
			return 1
		}
		if err != nil {
			fmt.Fprintf(streams.Stderr, "hardno: find latest session: %v\n", err)
			return 1
		}
	} else {
		events, err := store.List(sessionID, 1)
		if err != nil {
			fmt.Fprintf(streams.Stderr, "hardno: find session: %v\n", err)
			return 1
		}
		if len(events) == 0 {
			fmt.Fprintf(streams.Stderr, "hardno: session not found: %s\n", sessionID)
			return 1
		}
	}
	if err := store.AllowSession(sessionID, ruleID); err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: record session exception: %v\n", err)
		return 1
	}
	fmt.Fprintf(streams.Stdout, "Allowed %s for session %s.\n", ruleID, sessionID)
	fmt.Fprintln(streams.Stdout, "No policy file was changed.")
	return 0
}

func scopeName(scope string) string {
	if scope == "--global" {
		return "global"
	}
	return "project"
}
