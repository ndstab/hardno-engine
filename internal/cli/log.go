package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ndstab/hardno-engine/internal/trace"
)

func runLog(streams Streams, getenv func(string) string, sessionID string) int {
	store, err := trace.Open(hardnoHome(getenv))
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: open trace store: %v\n", err)
		return 1
	}
	defer store.Close()
	if sessionID == "" {
		sessionID, err = store.LatestSession()
		if errors.Is(err, trace.ErrNoSessions) {
			fmt.Fprintln(streams.Stdout, "No hardno sessions yet. Start one with: hardno wrap -- <agent>")
			return 0
		}
		if err != nil {
			fmt.Fprintf(streams.Stderr, "hardno: find latest session: %v\n", err)
			return 1
		}
	}
	events, err := store.List(sessionID, 1000)
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: query session: %v\n", err)
		return 1
	}
	fmt.Fprintf(streams.Stdout, "Session %s · %d policy decisions\n", sessionID, len(events))
	if len(events) == 0 {
		fmt.Fprintln(streams.Stdout, "No policy decisions found for this session.")
		return 0
	}
	for i := len(events) - 1; i >= 0; i-- {
		event := events[i]
		decision := displayDecision(event.Decision)
		command := event.Path
		if len(event.Argv) > 0 {
			command = strings.Join(event.Argv, " ")
		}
		fmt.Fprintf(streams.Stdout, "%s  %-10s %-17s  %s\n", event.Timestamp.Local().Format("15:04:05"), event.ID[:8], decision, command)
		if event.RuleID != "" {
			fmt.Fprintf(streams.Stdout, "                   ↳ %s · %s\n", event.RuleID, event.RuleName)
		}
		if event.RuleID != "" || len(event.Signals) > 0 {
			signalText := ""
			if len(event.Signals) == 1 {
				signalText = "1 signal · "
			} else if len(event.Signals) > 1 {
				signalText = fmt.Sprintf("%d signals · ", len(event.Signals))
			}
			fmt.Fprintf(streams.Stdout, "                   ↳ %shardno explain %s\n", signalText, event.ID[:8])
		}
	}
	return 0
}

func displayDecision(decision string) string {
	switch decision {
	case "ask":
		return "APPROVAL REQUIRED"
	case "deny":
		return "DENY"
	case "warn":
		return "WARN"
	case "allow":
		return "ALLOW"
	default:
		return strings.ToUpper(decision)
	}
}
