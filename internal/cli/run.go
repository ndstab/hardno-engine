package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ndstab/hardno-engine/internal/wrap"
)

type Streams struct {
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

func Run(args []string, streams Streams, getenv func(string) string) int {
	if streams.Stdin == nil {
		streams.Stdin = os.Stdin
	}
	if streams.Stdout == nil {
		streams.Stdout = os.Stdout
	}
	if streams.Stderr == nil {
		streams.Stderr = os.Stderr
	}
	if len(args) == 0 {
		printUsage(streams.Stderr)
		return 2
	}
	switch args[0] {
	case "init":
		if len(args) != 1 {
			printUsage(streams.Stderr)
			return 2
		}
		return runInit(streams, hardnoHome(getenv))
	case "status":
		if len(args) != 1 {
			printUsage(streams.Stderr)
			return 2
		}
		return runStatus(streams, getenv)
	case "log":
		if len(args) > 2 {
			printUsage(streams.Stderr)
			return 2
		}
		sessionID := ""
		if len(args) == 2 {
			sessionID = args[1]
		}
		return runLog(streams, getenv, sessionID)
	case "explain":
		if len(args) != 2 {
			fmt.Fprintln(streams.Stderr, "hardno: explain requires a receipt ID or prefix")
			return 2
		}
		return runExplain(streams, getenv, args[1])
	case "allow":
		return runAllow(args[1:], streams, getenv)
	case "hook":
		return runHook(args[1:], streams, getenv)
	case "install":
		if len(args) != 2 || args[1] != "claude" {
			fmt.Fprintln(streams.Stderr, "hardno install: expected hardno install claude")
			return 2
		}
		return runCompatibilityInstall(streams, getenv)
	case "uninstall":
		if len(args) != 2 || args[1] != "claude" {
			fmt.Fprintln(streams.Stderr, "hardno uninstall: expected hardno uninstall claude")
			return 2
		}
		return runCompatibilityUninstall(streams, getenv)
	case "wrap":
		if len(args) < 3 || args[1] != "--" {
			fmt.Fprintln(streams.Stderr, "hardno: wrap requires: hardno wrap -- <agent command>")
			return 2
		}
		projectDir := projectDir(getenv)
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintf(streams.Stderr, "hardno: resolve own executable: %v\n", err)
			return 1
		}
		return wrap.Run(context.Background(), args[2], args[3:], wrap.Options{
			Home:           hardnoHome(getenv),
			ProjectDir:     projectDir,
			OriginalPath:   getenv("PATH"),
			SelfExecutable: self,
			Stdin:          streams.Stdin,
			Stdout:         streams.Stdout,
			Stderr:         streams.Stderr,
		})
	default:
		printUsage(streams.Stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  hardno init")
	fmt.Fprintln(w, "  hardno status")
	fmt.Fprintln(w, "  hardno log [session]")
	fmt.Fprintln(w, "  hardno explain <receipt>")
	fmt.Fprintln(w, "  hardno allow <rule-id> --session [session] | --project | --global")
	fmt.Fprintln(w, "  hardno hook [--protocol hardno-claude-v1]")
	fmt.Fprintln(w, "  hardno install claude")
	fmt.Fprintln(w, "  hardno uninstall claude")
	fmt.Fprintln(w, "  hardno wrap -- <agent command>")
}

func hardnoHome(getenv func(string) string) string {
	if value := getenv("HARDNO_HOME"); value != "" {
		return value
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".", ".hardno")
	}
	return filepath.Join(home, ".hardno")
}

func projectDir(getenv func(string) string) string {
	if value := getenv("HARDNO_PROJECT_DIR"); value != "" {
		return value
	}
	workingDir, err := os.Getwd()
	if err != nil {
		return "."
	}
	return workingDir
}
