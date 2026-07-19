package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/ndstab/hardno-engine/internal/compat"
	"github.com/ndstab/hardno-engine/internal/policy"
	"github.com/ndstab/hardno-engine/internal/trace"
)

func runStatus(streams Streams, getenv func(string) string) int {
	home := hardnoHome(getenv)
	project := projectDir(getenv)
	if _, err := policy.Load(project, home); err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: invalid active policy: %v\n", err)
		return 1
	}
	fmt.Fprintln(streams.Stdout, "hardno status")
	printLayerStatus(streams.Stdout, "project", filepath.Join(project, ".hardno.yaml"))
	printLayerStatus(streams.Stdout, "user", filepath.Join(home, "policy.yaml"))
	fmt.Fprintf(streams.Stdout, "  built-in  active (%d rules)\n", builtinProtectionCount())
	settings := compatibilitySettingsPath(getenv)
	installed, err := compat.Installed(settings)
	if err != nil {
		fmt.Fprintf(streams.Stdout, "  compatibility hooks  invalid (%s)\n", settings)
		fmt.Fprintf(streams.Stderr, "hardno: inspect compatibility hooks: %v\n", err)
		return 1
	}
	state := "absent"
	if installed {
		state = "installed"
	}
	fmt.Fprintf(streams.Stdout, "  compatibility hooks  %s (%s)\n", state, settings)

	store, err := trace.Open(home)
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: open trace store: %v\n", err)
		return 1
	}
	defer store.Close()
	count, err := store.SessionCount()
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: count sessions: %v\n", err)
		return 1
	}
	fmt.Fprintf(streams.Stdout, "Sessions: %d\n", count)
	return 0
}

func printLayerStatus(w interface{ Write([]byte) (int, error) }, name, filename string) {
	_, err := os.Stat(filename)
	if err == nil {
		fmt.Fprintf(w, "  %-9s active (%s)\n", name, filename)
		return
	}
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(w, "  %-9s absent (%s)\n", name, filename)
		return
	}
	fmt.Fprintf(w, "  %-9s unreadable (%s)\n", name, filename)
}

func builtinProtectionCount() int {
	seen := make(map[string]struct{})
	for _, rule := range policy.BuiltinLayer().Rules {
		id := rule.ID
		for _, prefix := range []string{"builtin.credential-write", "builtin.shell-rc-write"} {
			if strings.HasPrefix(id, prefix) {
				id = prefix
			}
		}
		seen[id] = struct{}{}
	}
	return len(seen)
}
