package cli

import (
	"context"
	"fmt"

	"github.com/ndstab/hardno-engine/internal/hook"
)

const compatibilityProtocol = "hardno-claude-v1"

func runHook(args []string, streams Streams, getenv func(string) string) int {
	if len(args) != 0 && !(len(args) == 2 && args[0] == "--protocol" && args[1] == compatibilityProtocol) {
		fmt.Fprintln(streams.Stderr, "hardno hook: expected no arguments or --protocol hardno-claude-v1")
		return 2
	}
	return hook.Run(context.Background(), streams.Stdin, streams.Stdout, streams.Stderr, hook.Options{
		Home:       hardnoHome(getenv),
		ProjectDir: projectDir(getenv),
	})
}
