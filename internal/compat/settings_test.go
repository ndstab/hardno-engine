package compat_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/ndstab/hardno-engine/internal/compat"
)

func TestInstallCreatesSecureCanonicalHooksAndIsIdempotent(t *testing.T) {
	filename := filepath.Join(t.TempDir(), ".claude", "settings.json")
	changed, err := compat.Install(filename, "/opt/hardno")
	if err != nil || !changed {
		t.Fatalf("Install() = %v, %v", changed, err)
	}
	installed, err := compat.Installed(filename)
	if err != nil || !installed {
		t.Fatalf("Installed() = %v, %v", installed, err)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if countOwned(t, data) != 2 || !strings.Contains(string(data), `"command": "/opt/hardno"`) {
		t.Fatalf("settings do not contain two canonical handlers:\n%s", data)
	}
	info, err := os.Stat(filename)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("settings mode = %o, want 600", info.Mode().Perm())
	}

	changed, err = compat.Install(filename, "/opt/hardno")
	if err != nil || changed {
		t.Fatalf("second Install() = %v, %v; want unchanged", changed, err)
	}
	again, err := os.ReadFile(filename)
	if err != nil || string(again) != string(data) {
		t.Fatalf("idempotent install changed bytes: %v\nfirst: %s\nagain: %s", err, data, again)
	}
}

func TestInstallMergesSettingsAndReplacesOwnedBinaryPath(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "settings.json")
	original := `{
  "theme": "dark",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {"type":"command","command":"/usr/local/bin/other","args":["check"]},
          {"type":"command","command":"/old/hardno","args":["hook","--protocol","hardno-claude-v1"]},
          {"type":"prompt","command":"not-owned","args":["hook","--protocol","hardno-claude-v1"]}
        ]
      }
    ],
    "SessionStart": [
      {"matcher":"startup","hooks":[{"type":"command","command":"/keep/session","args":[]}]}
    ]
  }
}`
	if err := os.WriteFile(filename, []byte(original), 0o644); err != nil {
		t.Fatal(err)
	}
	changed, err := compat.Install(filename, "/new/hardno")
	if err != nil || !changed {
		t.Fatalf("Install() = %v, %v", changed, err)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"theme": "dark"`, `/usr/local/bin/other`, `"type": "prompt"`, `/keep/session`, `/new/hardno`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("merged settings missing %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "/old/hardno") || countOwned(t, data) != 2 {
		t.Fatalf("owned handlers were not replaced exactly once per event:\n%s", data)
	}
}

func TestUninstallRemovesOnlyOwnedHandlersAndIsIdempotent(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "settings.json")
	if _, err := compat.Install(filename, "/opt/hardno"); err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	hooks := root["hooks"].(map[string]any)
	hooks["SessionStart"] = []any{map[string]any{
		"matcher": "startup",
		"hooks":   []any{map[string]any{"type": "command", "command": "/keep/session", "args": []any{}}},
	}}
	withUnrelated, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, withUnrelated, 0o600); err != nil {
		t.Fatal(err)
	}

	changed, err := compat.Uninstall(filename)
	if err != nil || !changed {
		t.Fatalf("Uninstall() = %v, %v", changed, err)
	}
	data, err = os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if countOwned(t, data) != 0 || !strings.Contains(string(data), "/keep/session") {
		t.Fatalf("uninstall removed unrelated settings or retained owned hooks:\n%s", data)
	}
	installed, err := compat.Installed(filename)
	if err != nil || installed {
		t.Fatalf("Installed() = %v, %v after uninstall", installed, err)
	}

	changed, err = compat.Uninstall(filename)
	if err != nil || changed {
		t.Fatalf("second Uninstall() = %v, %v; want unchanged", changed, err)
	}
}

func TestSettingsOperationsRefuseMalformedJSONWithoutMutation(t *testing.T) {
	for _, operation := range []struct {
		name string
		run  func(string) error
	}{
		{name: "install", run: func(filename string) error { _, err := compat.Install(filename, "/opt/hardno"); return err }},
		{name: "uninstall", run: func(filename string) error { _, err := compat.Uninstall(filename); return err }},
		{name: "installed", run: func(filename string) error { _, err := compat.Installed(filename); return err }},
	} {
		t.Run(operation.name, func(t *testing.T) {
			filename := filepath.Join(t.TempDir(), "settings.json")
			original := []byte(`{"hooks": [`)
			if err := os.WriteFile(filename, original, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := operation.run(filename); err == nil {
				t.Fatal("operation error = nil, want malformed JSON error")
			}
			data, err := os.ReadFile(filename)
			if err != nil || !reflect.DeepEqual(data, original) {
				t.Fatalf("malformed settings changed: %q, %v", data, err)
			}
		})
	}
}

func TestUninstallAbsentSettingsDoesNotCreateFile(t *testing.T) {
	filename := filepath.Join(t.TempDir(), ".claude", "settings.json")
	changed, err := compat.Uninstall(filename)
	if err != nil || changed {
		t.Fatalf("Uninstall() = %v, %v", changed, err)
	}
	if _, err := os.Stat(filename); !os.IsNotExist(err) {
		t.Fatalf("absent settings were created: %v", err)
	}
	installed, err := compat.Installed(filename)
	if err != nil || installed {
		t.Fatalf("Installed() = %v, %v", installed, err)
	}
}

func TestInstalledRequiresBothCompatibilityEvents(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "settings.json")
	if _, err := compat.Install(filename, "/opt/hardno"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	delete(root["hooks"].(map[string]any), "PostToolUse")
	partial, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, partial, 0o600); err != nil {
		t.Fatal(err)
	}
	installed, err := compat.Installed(filename)
	if err != nil {
		t.Fatal(err)
	}
	if installed {
		t.Fatal("Installed() = true for partial compatibility hook setup")
	}
}

func countOwned(t *testing.T, data []byte) int {
	t.Helper()
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	count := 0
	hooks, _ := root["hooks"].(map[string]any)
	for _, groupsValue := range hooks {
		groups, _ := groupsValue.([]any)
		for _, groupValue := range groups {
			group, _ := groupValue.(map[string]any)
			handlers, _ := group["hooks"].([]any)
			for _, handlerValue := range handlers {
				handler, _ := handlerValue.(map[string]any)
				if handler["type"] != "command" {
					continue
				}
				args, _ := handler["args"].([]any)
				if reflect.DeepEqual(args, []any{"hook", "--protocol", "hardno-claude-v1"}) {
					count++
				}
			}
		}
	}
	return count
}
