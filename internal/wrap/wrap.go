package wrap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/ndstab/hardno-engine/internal/shim"
)

type Options struct {
	Home           string
	ProjectDir     string
	OriginalPath   string
	SelfExecutable string
	Stdin          io.Reader
	Stdout         io.Writer
	Stderr         io.Writer
}

func Run(ctx context.Context, executable string, args []string, opts Options) int {
	if opts.Stdout == nil {
		opts.Stdout = os.Stdout
	}
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	if opts.Stdin == nil {
		opts.Stdin = os.Stdin
	}
	realAgent, err := resolveAgent(executable, opts.OriginalPath)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hardno: agent executable %q was not found: %v\n", executable, err)
		return 127
	}
	self, err := filepath.Abs(opts.SelfExecutable)
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hardno: resolve own executable: %v\n", err)
		return 1
	}
	shimDir, err := os.MkdirTemp("", "hardno-shims-")
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hardno: create shim directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(shimDir)
	for _, name := range shim.Names() {
		if err := os.Symlink(self, filepath.Join(shimDir, name)); err != nil {
			fmt.Fprintf(opts.Stderr, "hardno: create %s shim: %v\n", name, err)
			return 1
		}
	}
	sessionID, err := randomSessionID()
	if err != nil {
		fmt.Fprintf(opts.Stderr, "hardno: create session id: %v\n", err)
		return 1
	}

	command := exec.CommandContext(ctx, realAgent, args...)
	command.Stdin = opts.Stdin
	command.Stdout = opts.Stdout
	command.Stderr = opts.Stderr
	command.Env = setEnvironment(os.Environ(), map[string]string{
		"PATH":                 shimDir + string(os.PathListSeparator) + opts.OriginalPath,
		"HARDNO_HOME":          opts.Home,
		"HARDNO_PROJECT_DIR":   opts.ProjectDir,
		"HARDNO_ORIGINAL_PATH": opts.OriginalPath,
		"HARDNO_SHIM_DIR":      shimDir,
		"HARDNO_SESSION_ID":    sessionID,
		"HARDNO_AGENT":         filepath.Base(executable),
	})
	if err := command.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return 128 + int(status.Signal())
			}
			return exitErr.ExitCode()
		}
		fmt.Fprintf(opts.Stderr, "hardno: run agent: %v\n", err)
		return 1
	}
	return 0
}

func resolveAgent(name, pathValue string) (string, error) {
	if strings.ContainsRune(name, filepath.Separator) {
		info, err := os.Stat(name)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			return "", fmt.Errorf("not executable")
		}
		return filepath.Abs(name)
	}
	for _, dir := range filepath.SplitList(pathValue) {
		if dir == "" {
			dir = "."
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Stat(candidate)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return filepath.Abs(candidate)
		}
	}
	return "", os.ErrNotExist
}

func randomSessionID() (string, error) {
	value := make([]byte, 16)
	if _, err := rand.Read(value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func setEnvironment(base []string, values map[string]string) []string {
	result := make([]string, 0, len(base)+len(values))
	for _, entry := range base {
		key, _, ok := strings.Cut(entry, "=")
		if _, replace := values[key]; ok && replace {
			continue
		}
		result = append(result, entry)
	}
	for key, value := range values {
		result = append(result, key+"="+value)
	}
	return result
}
