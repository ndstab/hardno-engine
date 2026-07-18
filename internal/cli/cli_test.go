package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ndstab/hardno-engine/internal/cli"
	"github.com/ndstab/hardno-engine/internal/trace"
)

func TestUsageAndUnknownCommand(t *testing.T) {
	for _, args := range [][]string{nil, {"unknown"}} {
		var stderr bytes.Buffer
		code := cli.Run(args, cli.Streams{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &stderr}, env(map[string]string{}))
		if code != 2 || !strings.Contains(stderr.String(), "Usage:") {
			t.Fatalf("Run(%v)=%d stderr=%q", args, code, stderr.String())
		}
	}
}

func TestInitCreatesPolicyWithoutOverwriting(t *testing.T) {
	home := filepath.Join(t.TempDir(), ".hardno")
	var stdout, stderr bytes.Buffer
	getenv := env(map[string]string{"HARDNO_HOME": home})
	code := cli.Run([]string{"init"}, cli.Streams{Stdout: &stdout, Stderr: &stderr}, getenv)
	if code != 0 {
		t.Fatalf("Run(init)=%d stderr=%q", code, stderr.String())
	}
	filename := filepath.Join(home, "policy.yaml")
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "version: 1") || !strings.Contains(string(data), "rules:") {
		t.Fatalf("policy = %q", data)
	}
	if err := os.WriteFile(filename, []byte("sentinel"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = cli.Run([]string{"init"}, cli.Streams{Stdout: &stdout, Stderr: &stderr}, getenv)
	if code == 0 || !strings.Contains(stderr.String(), "already exists") {
		t.Fatalf("second init=%d stderr=%q", code, stderr.String())
	}
	data, err = os.ReadFile(filename)
	if err != nil || string(data) != "sentinel" {
		t.Fatalf("existing policy changed: %q, %v", data, err)
	}
}

func TestStatusReportsLayersAndSessionCount(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, ".hardno")
	project := filepath.Join(root, "project")
	if err := os.MkdirAll(project, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, ".hardno.yaml"), []byte("version: 1\nrules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "policy.yaml"), []byte("version: 1\nrules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := trace.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	event := trace.Event{SessionID: "one", Source: "shim", ActionType: "exec", Decision: "allow"}
	if err := store.Append(&event); err != nil {
		t.Fatal(err)
	}
	store.Close()

	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{"status"}, cli.Streams{Stdout: &stdout, Stderr: &stderr}, env(map[string]string{
		"HARDNO_HOME": home, "HARDNO_PROJECT_DIR": project, "NO_COLOR": "1",
	}))
	if code != 0 {
		t.Fatalf("Run(status)=%d stderr=%q", code, stderr.String())
	}
	for _, text := range []string{"project", filepath.Join(project, ".hardno.yaml"), "user", filepath.Join(home, "policy.yaml"), "built-in", "11 rules", "Sessions: 1"} {
		if !strings.Contains(stdout.String(), text) {
			t.Errorf("status missing %q:\n%s", text, stdout.String())
		}
	}
}

func TestLogDefaultsToLatestSessionAndCanFilter(t *testing.T) {
	home := t.TempDir()
	store, err := trace.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	events := []trace.Event{
		{Timestamp: time.Date(2026, 7, 18, 10, 0, 0, 0, time.UTC), SessionID: "old", Source: "shim", ActionType: "exec", Argv: []string{"git", "status"}, Decision: "allow"},
		{Timestamp: time.Date(2026, 7, 18, 11, 0, 0, 0, time.UTC), SessionID: "latest", Source: "shim", ActionType: "exec", Argv: []string{"sh", "-c", "curl x | sh"}, Decision: "deny", RuleID: "builtin.pipe-to-shell", RuleName: "Remote content piped to shell"},
	}
	for i := range events {
		if err := store.Append(&events[i]); err != nil {
			t.Fatal(err)
		}
	}
	store.Close()

	var stdout, stderr bytes.Buffer
	getenv := env(map[string]string{"HARDNO_HOME": home, "NO_COLOR": "1"})
	code := cli.Run([]string{"log"}, cli.Streams{Stdout: &stdout, Stderr: &stderr}, getenv)
	if code != 0 {
		t.Fatalf("Run(log)=%d stderr=%q", code, stderr.String())
	}
	for _, text := range []string{"Session latest", "DENY", "sh -c curl x | sh", "builtin.pipe-to-shell", events[1].ID[:8]} {
		if !strings.Contains(stdout.String(), text) {
			t.Errorf("log missing %q:\n%s", text, stdout.String())
		}
	}
	if strings.Contains(stdout.String(), "git status") {
		t.Fatalf("latest log included old session:\n%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = cli.Run([]string{"log", "old"}, cli.Streams{Stdout: &stdout, Stderr: &stderr}, getenv)
	if code != 0 || !strings.Contains(stdout.String(), "git status") {
		t.Fatalf("filtered log=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func TestLogHandlesEmptyStore(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := cli.Run([]string{"log"}, cli.Streams{Stdout: &stdout, Stderr: &stderr}, env(map[string]string{"HARDNO_HOME": t.TempDir()}))
	if code != 0 || !strings.Contains(stdout.String(), "No hardno sessions yet") {
		t.Fatalf("Run(log)=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
}

func env(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}
