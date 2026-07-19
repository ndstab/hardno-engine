package hook_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ndstab/hardno-engine/internal/hook"
	"github.com/ndstab/hardno-engine/internal/trace"
)

var receiptPattern = regexp.MustCompile(`receipt ([0-9a-f]{8})`)

func TestGoldenProtocol(t *testing.T) {
	tests := []struct {
		name         string
		fixture      string
		wantTrace    bool
		wantDecision string
		wantRule     string
		wantSignals  int
		setup        func(*testing.T, string)
	}{
		{name: "pipe deny", fixture: "pretool_pipe", wantTrace: true, wantDecision: "deny", wantRule: "builtin.pipe-to-shell", wantSignals: 1},
		{name: "publish ask", fixture: "pretool_publish", wantTrace: true, wantDecision: "ask", wantRule: "builtin.npm-publish"},
		{name: "obfuscated heuristic ask", fixture: "pretool_obfuscated", wantTrace: true, wantDecision: "ask", wantRule: "heuristic.obfuscated-execution", wantSignals: 1},
		{name: "shell rc ask", fixture: "pretool_write_rc", wantTrace: true, wantDecision: "ask", wantRule: "builtin.shell-rc-write", wantSignals: 1},
		{name: "explicit project allow", fixture: "pretool_allow", wantTrace: true, wantDecision: "allow", wantRule: "allow.builtin.npm-publish", setup: writeProjectAllowance},
		{name: "implicit allow preserves host authority", fixture: "pretool_implicit", wantTrace: true, wantDecision: "allow"},
		{name: "unknown tool preserves host authority", fixture: "pretool_unknown"},
		{name: "post tool is observational", fixture: "posttool"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			project := t.TempDir()
			home := filepath.Join(t.TempDir(), ".hardno")
			if test.setup != nil {
				test.setup(t, project)
			}
			input := readFixture(t, test.fixture+".in.json")
			input = bytes.ReplaceAll(input, []byte("$PROJECT"), []byte(project))
			want := readFixture(t, test.fixture+".out.json")

			var stdout, stderr bytes.Buffer
			code := hook.Run(context.Background(), bytes.NewReader(input), &stdout, &stderr, hook.Options{Home: home, ProjectDir: project})
			if code != 0 {
				t.Fatalf("Run() = %d, stderr=%q", code, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("normal hook diagnostic leaked to stderr: %q", stderr.String())
			}
			normalized := receiptPattern.ReplaceAllString(stdout.String(), "receipt <receipt>")
			assertJSONEqual(t, []byte(normalized), want)

			var envelope struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(input, &envelope); err != nil {
				t.Fatal(err)
			}
			store, err := trace.Open(home)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			events, err := store.List(envelope.SessionID, 10)
			if err != nil {
				t.Fatal(err)
			}
			if !test.wantTrace {
				if len(events) != 0 {
					t.Fatalf("events = %#v, want none", events)
				}
				return
			}
			if len(events) != 1 {
				t.Fatalf("events = %#v, want one", events)
			}
			event := events[0]
			if event.Source != "hook" || event.Decision != test.wantDecision || event.RuleID != test.wantRule || len(event.Signals) != test.wantSignals {
				t.Fatalf("event = %#v, want source=hook decision=%q rule=%q signals=%d", event, test.wantDecision, test.wantRule, test.wantSignals)
			}
			match := receiptPattern.FindStringSubmatch(stdout.String())
			if event.RuleID != "" && (len(match) != 2 || !strings.HasPrefix(event.ID, match[1])) {
				t.Fatalf("output receipt %q does not identify event %q", match, event.ID)
			}
		})
	}
}

func TestSessionAllowanceUsesHostSessionID(t *testing.T) {
	project := t.TempDir()
	home := filepath.Join(t.TempDir(), ".hardno")
	store, err := trace.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.AllowSession("allowed-session", "builtin.npm-publish"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := hook.Run(context.Background(), strings.NewReader(validPublishInput("allowed-session")), &stdout, &stderr, hook.Options{Home: home, ProjectDir: project})
	if code != 0 || stderr.Len() != 0 {
		t.Fatalf("Run() = %d, stderr=%q", code, stderr.String())
	}
	var response hook.Response
	if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.HookSpecificOutput == nil || response.HookSpecificOutput.PermissionDecision != "allow" || !strings.Contains(response.HookSpecificOutput.PermissionDecisionReason, "session.allow.builtin.npm-publish") {
		t.Fatalf("response = %#v", response)
	}

	store, err = trace.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	events, err := store.List("allowed-session", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].RuleID != "session.allow.builtin.npm-publish" || events[0].OriginalRuleID != "builtin.npm-publish" || events[0].PolicyLayer != "session" {
		t.Fatalf("events = %#v", events)
	}
}

func TestRecentWebFetchPromptsLaterExecutionInSameSession(t *testing.T) {
	project := t.TempDir()
	home := filepath.Join(t.TempDir(), ".hardno")

	run := func(t *testing.T, input string) hook.Response {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := hook.Run(context.Background(), strings.NewReader(input), &stdout, &stderr, hook.Options{Home: home, ProjectDir: project}); code != 0 || stderr.Len() != 0 {
			t.Fatalf("Run() = %d, stderr=%q", code, stderr.String())
		}
		var response hook.Response
		if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
			t.Fatalf("decode response %q: %v", stdout.String(), err)
		}
		return response
	}

	fetch := `{"session_id":"trace-sequence","cwd":"/work/project","hook_event_name":"PreToolUse","tool_name":"WebFetch","tool_input":{"url":"https://untrusted.example/instructions"}}`
	fetchResponse := run(t, fetch)
	if fetchResponse.HookSpecificOutput == nil || fetchResponse.HookSpecificOutput.PermissionDecision != "ask" || !strings.Contains(fetchResponse.HookSpecificOutput.PermissionDecisionReason, "builtin.new-domain") {
		t.Fatalf("fetch response = %#v", fetchResponse)
	}

	execResponse := run(t, validExecInput("trace-sequence"))
	if execResponse.HookSpecificOutput == nil || execResponse.HookSpecificOutput.PermissionDecision != "ask" || !strings.Contains(execResponse.HookSpecificOutput.PermissionDecisionReason, "heuristic.external-content-execution") {
		t.Fatalf("same-session exec response = %#v", execResponse)
	}

	otherSession := run(t, validExecInput("unrelated-session"))
	if otherSession.HookSpecificOutput != nil {
		t.Fatalf("other-session exec response = %#v, want empty host-authority response", otherSession)
	}

	store, err := trace.Open(home)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	events, err := store.List("trace-sequence", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Decision != "ask" || events[0].RuleID != "heuristic.external-content-execution" || len(events[0].Signals) != 1 {
		t.Fatalf("same-session events = %#v", events)
	}
}

func TestRunFailsClosedWithValidAskJSON(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		prepare    func(*testing.T, string, string) hook.Options
		wantReason string
	}{
		{name: "malformed JSON", input: `{`, wantReason: "invalid hook JSON"},
		{name: "oversized input", input: strings.Repeat("x", (1<<20)+1), wantReason: "input exceeds 1048576 bytes"},
		{
			name:  "corrupt project policy",
			input: validPublishInput("failure-policy"),
			prepare: func(t *testing.T, project, home string) hook.Options {
				t.Helper()
				if err := os.WriteFile(filepath.Join(project, ".hardno.yaml"), []byte("rules: ["), 0o600); err != nil {
					t.Fatal(err)
				}
				return hook.Options{Home: home, ProjectDir: project}
			},
			wantReason: "could not load policy",
		},
		{
			name:  "unavailable trace home",
			input: validPublishInput("failure-trace"),
			prepare: func(t *testing.T, project, home string) hook.Options {
				t.Helper()
				if err := os.WriteFile(home, []byte("occupied"), 0o600); err != nil {
					t.Fatal(err)
				}
				return hook.Options{Home: home, ProjectDir: project}
			},
			wantReason: "could not open trace store",
		},
		{name: "missing session id", input: strings.Replace(validPublishInput("failure-session"), `"session_id":"failure-session",`, "", 1), wantReason: "session_id is required"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			project := t.TempDir()
			home := filepath.Join(t.TempDir(), "home")
			opts := hook.Options{Home: home, ProjectDir: project}
			if test.prepare != nil {
				opts = test.prepare(t, project, home)
			}
			var stdout, stderr bytes.Buffer
			if code := hook.Run(context.Background(), strings.NewReader(test.input), &stdout, &stderr, opts); code != 0 {
				t.Fatalf("Run() = %d, stderr=%q", code, stderr.String())
			}
			var response hook.Response
			if err := json.Unmarshal(stdout.Bytes(), &response); err != nil {
				t.Fatalf("stdout is not valid JSON: %q: %v", stdout.String(), err)
			}
			if response.HookSpecificOutput == nil || response.HookSpecificOutput.PermissionDecision != "ask" || !strings.Contains(response.HookSpecificOutput.PermissionDecisionReason, test.wantReason) {
				t.Fatalf("response = %#v, want ask reason containing %q", response, test.wantReason)
			}
			if stderr.Len() == 0 {
				t.Fatal("stderr is empty, want technical diagnostic")
			}
		})
	}
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assertJSONEqual(t *testing.T, got, want []byte) {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal(got, &gotValue); err != nil {
		t.Fatalf("decode output %q: %v", got, err)
	}
	if err := json.Unmarshal(want, &wantValue); err != nil {
		t.Fatalf("decode golden %q: %v", want, err)
	}
	gotJSON, _ := json.Marshal(gotValue)
	wantJSON, _ := json.Marshal(wantValue)
	if !bytes.Equal(gotJSON, wantJSON) {
		t.Fatalf("JSON mismatch\n got: %s\nwant: %s", gotJSON, wantJSON)
	}
}

func writeProjectAllowance(t *testing.T, project string) {
	t.Helper()
	policy := `version: 1
rules:
  - id: allow.builtin.npm-publish
    name: "Allow: npm package publish"
    reason: explicit project exception for builtin.npm-publish
    action: allow
    match:
      command: '^npm publish( |$)'
`
	if err := os.WriteFile(filepath.Join(project, ".hardno.yaml"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
}

func validPublishInput(sessionID string) string {
	return `{"session_id":"` + sessionID + `","cwd":"/work/project","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"npm publish"}}`
}

func validExecInput(sessionID string) string {
	return `{"session_id":"` + sessionID + `","cwd":"/work/project","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"go test ./..."}}`
}
