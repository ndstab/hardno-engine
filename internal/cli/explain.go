package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/ndstab/hardno-engine/internal/trace"
)

func runExplain(streams Streams, getenv func(string) string, receipt string) int {
	store, err := trace.Open(hardnoHome(getenv))
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: open trace store: %v\n", err)
		return 1
	}
	defer store.Close()

	event, err := store.FindEvent(receipt)
	switch {
	case errors.Is(err, trace.ErrEventNotFound):
		fmt.Fprintf(streams.Stderr, "hardno: receipt not found: %s\n", receipt)
		return 1
	case errors.Is(err, trace.ErrAmbiguousEvent):
		fmt.Fprintf(streams.Stderr, "hardno: receipt prefix is ambiguous: %s (provide more characters)\n", receipt)
		return 1
	case err != nil:
		fmt.Fprintf(streams.Stderr, "hardno: find receipt: %v\n", err)
		return 1
	}

	command := event.Path
	if len(event.Argv) > 0 {
		command = strings.Join(event.Argv, " ")
	}
	fmt.Fprintf(streams.Stdout, "Receipt %s\n", event.ID)
	fmt.Fprintf(streams.Stdout, "Decision:  %s\n", displayDecision(event.Decision))
	fmt.Fprintf(streams.Stdout, "Command:   %s\n", command)
	if event.PolicyLayer != "" {
		fmt.Fprintf(streams.Stdout, "Layer:     %s\n", event.PolicyLayer)
	}
	if event.RuleID != "" {
		fmt.Fprintf(streams.Stdout, "Rule:      %s", event.RuleID)
		if event.RuleName != "" {
			fmt.Fprintf(streams.Stdout, " · %s", event.RuleName)
		}
		fmt.Fprintln(streams.Stdout)
	}
	if event.OriginalRuleID != "" && event.OriginalRuleID != event.RuleID {
		fmt.Fprintf(streams.Stdout, "Protected: %s\n", event.OriginalRuleID)
	}
	if event.Reason != "" {
		fmt.Fprintf(streams.Stdout, "Why:       %s\n", event.Reason)
	}
	if len(event.Signals) > 0 {
		fmt.Fprintln(streams.Stdout, "Signals:")
		for _, signal := range event.Signals {
			fmt.Fprintf(streams.Stdout, "  [%s] %s (%s)\n", strings.ToUpper(signal.Severity), signal.Title, signal.ID)
			if signal.Detail != "" {
				fmt.Fprintf(streams.Stdout, "         %s\n", signal.Detail)
			}
		}
	}
	fmt.Fprintf(streams.Stdout, "Session:   %s\n", event.SessionID)
	fmt.Fprintf(streams.Stdout, "Recorded:  %s by %s\n", event.Timestamp.Local().Format("2006-01-02 15:04:05 MST"), event.Source)
	return 0
}
