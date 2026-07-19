package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var hookReceiptPattern = regexp.MustCompile(`receipt ([0-9a-f]{8})`)

func TestHookFixtureSharesPolicyAndTrace(t *testing.T) {
	root := repositoryRoot(t)
	binary := buildHardno(t, root)
	project := t.TempDir()
	home := filepath.Join(t.TempDir(), ".hardno")
	input, err := os.ReadFile(filepath.Join(root, "internal", "hook", "testdata", "pretool_pipe.in.json"))
	if err != nil {
		t.Fatal(err)
	}
	input = bytes.ReplaceAll(input, []byte("$PROJECT"), []byte(project))

	stdout, stderr, code := runWithInput(t, project, input, []string{
		"HARDNO_HOME=" + home,
		"HARDNO_PROJECT_DIR=" + project,
		"NO_COLOR=1",
	}, binary, "hook")
	if code != 0 || stderr != "" {
		t.Fatalf("hardno hook exit=%d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	var response struct {
		HookSpecificOutput struct {
			PermissionDecision       string `json:"permissionDecision"`
			PermissionDecisionReason string `json:"permissionDecisionReason"`
		} `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal([]byte(stdout), &response); err != nil {
		t.Fatalf("decode hook response %q: %v", stdout, err)
	}
	if response.HookSpecificOutput.PermissionDecision != "deny" {
		t.Fatalf("response = %#v", response)
	}
	match := hookReceiptPattern.FindStringSubmatch(response.HookSpecificOutput.PermissionDecisionReason)
	if len(match) != 2 {
		t.Fatalf("receipt missing from response: %#v", response)
	}

	explainOut, explainErr, explainCode := run(t, project, []string{"HARDNO_HOME=" + home, "NO_COLOR=1"}, binary, "explain", match[1])
	if explainCode != 0 {
		t.Fatalf("hardno explain exit=%d stderr=%s", explainCode, explainErr)
	}
	for _, text := range []string{"DENY", "builtin.pipe-to-shell", "Layer:     built-in", "New domain content executed immediately", "by hook"} {
		if !strings.Contains(explainOut, text) {
			t.Errorf("explain missing %q:\n%s", text, explainOut)
		}
	}

	events := readJSONLEvents(t, home)
	if len(events) != 1 || events[0].Source != "hook" || events[0].Decision != "deny" || events[0].RuleID != "builtin.pipe-to-shell" || events[0].PolicyLayer != "built-in" || len(events[0].Signals) != 1 {
		t.Fatalf("events = %#v", events)
	}
}

func runWithInput(t *testing.T, dir string, input []byte, environment []string, name string, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, name, args...)
	command.Dir = dir
	command.Env = append(os.Environ(), environment...)
	command.Stdin = bytes.NewReader(input)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() != nil {
		t.Fatalf("command timed out: %s %s", name, strings.Join(args, " "))
	}
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run %s: %v", name, err)
		}
	}
	return stdout.String(), stderr.String(), code
}
