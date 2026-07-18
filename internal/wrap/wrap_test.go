package wrap_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ndstab/hardno-engine/internal/shim"
	"github.com/ndstab/hardno-engine/internal/wrap"
)

func TestRunCreatesIsolatedShimSessionAndCleansUp(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	project := filepath.Join(root, "project")
	home := filepath.Join(root, "home")
	for _, dir := range []string{realDir, project, home} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	agent := filepath.Join(realDir, "agent")
	script := "#!/bin/sh\n" +
		"printf 'SESSION=%s\\n' \"$HARDNO_SESSION_ID\"\n" +
		"printf 'PROJECT=%s\\n' \"$HARDNO_PROJECT_DIR\"\n" +
		"printf 'ORIGINAL=%s\\n' \"$HARDNO_ORIGINAL_PATH\"\n" +
		"printf 'SHIMDIR=%s\\n' \"$HARDNO_SHIM_DIR\"\n" +
		"printf 'PATHFIRST=%s\\n' \"${PATH%%:*}\"\n" +
		"for name in rm git curl wget npm npx pip pipx cargo sh bash; do test -L \"$HARDNO_SHIM_DIR/$name\" || exit 44; done\n"
	if err := os.WriteFile(agent, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(root, "hardno")
	if err := os.WriteFile(self, []byte("binary-placeholder"), 0o700); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := wrap.Run(context.Background(), "agent", nil, wrap.Options{
		Home:           home,
		ProjectDir:     project,
		OriginalPath:   realDir,
		SelfExecutable: self,
		Stdout:         &stdout,
		Stderr:         &stderr,
	})
	if code != 0 {
		t.Fatalf("Run() = %d, stderr=%s", code, stderr.String())
	}
	values := parseOutput(stdout.String())
	if values["SESSION"] == "" {
		t.Fatal("child session ID is empty")
	}
	if values["PROJECT"] != project || values["ORIGINAL"] != realDir {
		t.Fatalf("child environment = %#v", values)
	}
	if values["SHIMDIR"] == "" || values["PATHFIRST"] != values["SHIMDIR"] {
		t.Fatalf("shim path not prepended: %#v", values)
	}
	if _, err := os.Stat(values["SHIMDIR"]); !os.IsNotExist(err) {
		t.Fatalf("shim directory still exists after child exit: %v", err)
	}
	if len(shim.Names()) != 11 {
		t.Fatalf("unexpected shim count: %d", len(shim.Names()))
	}
}

func TestRunPreservesChildExitCode(t *testing.T) {
	root := t.TempDir()
	realDir := filepath.Join(root, "real")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "agent"), []byte("#!/bin/sh\nexit 7\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	self := filepath.Join(root, "hardno")
	if err := os.WriteFile(self, []byte("placeholder"), 0o700); err != nil {
		t.Fatal(err)
	}
	code := wrap.Run(context.Background(), "agent", nil, wrap.Options{
		Home: root, ProjectDir: root, OriginalPath: realDir, SelfExecutable: self,
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	})
	if code != 7 {
		t.Fatalf("Run() = %d, want 7", code)
	}
}

func TestRunReportsMissingAgent(t *testing.T) {
	var stderr bytes.Buffer
	code := wrap.Run(context.Background(), "missing-agent", nil, wrap.Options{
		Home: t.TempDir(), ProjectDir: t.TempDir(), OriginalPath: t.TempDir(), SelfExecutable: os.Args[0],
		Stdout: &bytes.Buffer{}, Stderr: &stderr,
	})
	if code != 127 || !strings.Contains(stderr.String(), "agent executable") {
		t.Fatalf("Run()=%d stderr=%q", code, stderr.String())
	}
}

func parseOutput(output string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if ok {
			values[key] = value
		}
	}
	return values
}
