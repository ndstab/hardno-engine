package cli

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ndstab/hardno-engine/internal/compat"
)

func runCompatibilityInstall(streams Streams, getenv func(string) string) int {
	settings := compatibilitySettingsPath(getenv)
	binary, err := os.Executable()
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: resolve executable for compatibility hooks: %v\n", err)
		return 1
	}
	binary, err = filepath.Abs(binary)
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: resolve absolute executable for compatibility hooks: %v\n", err)
		return 1
	}
	changed, err := compat.Install(settings, binary)
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: install compatibility hooks: %v\n", err)
		return 1
	}
	if changed {
		fmt.Fprintf(streams.Stdout, "Installed hardno compatibility hooks in %s.\n", settings)
	} else {
		fmt.Fprintf(streams.Stdout, "hardno compatibility hooks are already installed in %s.\n", settings)
	}
	fmt.Fprintln(streams.Stdout, "No agent, SDK, or model dependency was installed.")
	return 0
}

func runCompatibilityUninstall(streams Streams, getenv func(string) string) int {
	settings := compatibilitySettingsPath(getenv)
	changed, err := compat.Uninstall(settings)
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: uninstall compatibility hooks: %v\n", err)
		return 1
	}
	if changed {
		fmt.Fprintf(streams.Stdout, "Removed hardno compatibility hooks from %s.\n", settings)
	} else {
		fmt.Fprintf(streams.Stdout, "No hardno compatibility hooks were installed in %s.\n", settings)
	}
	fmt.Fprintln(streams.Stdout, "No unrelated settings were changed.")
	return 0
}

func compatibilitySettingsPath(getenv func(string) string) string {
	if filename := getenv("HARDNO_CLAUDE_SETTINGS"); filename != "" {
		return filename
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".claude", "settings.json")
	}
	return filepath.Join(home, ".claude", "settings.json")
}
