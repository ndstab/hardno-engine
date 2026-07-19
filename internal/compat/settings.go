package compat

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
)

const ProtocolMarker = "hardno-claude-v1"

var ownedArgs = []any{"hook", "--protocol", ProtocolMarker}

func Install(filename, binary string) (bool, error) {
	if filename == "" {
		return false, errors.New("settings filename is required")
	}
	if binary == "" {
		return false, errors.New("hardno binary path is required")
	}
	root, present, mode, err := readSettings(filename)
	if err != nil {
		return false, err
	}
	before, err := encodeSettings(root)
	if err != nil {
		return false, err
	}
	if _, err := removeOwned(root); err != nil {
		return false, err
	}
	hooks, err := ensureHooks(root)
	if err != nil {
		return false, err
	}
	for _, event := range []string{"PreToolUse", "PostToolUse"} {
		groups, err := eventGroups(hooks, event)
		if err != nil {
			return false, err
		}
		hooks[event] = append(groups, canonicalGroup(binary))
	}
	after, err := encodeSettings(root)
	if err != nil {
		return false, err
	}
	if present && bytes.Equal(before, after) && mode == 0o600 {
		return false, nil
	}
	if err := writeAtomic(filename, after); err != nil {
		return false, err
	}
	return true, nil
}

func Uninstall(filename string) (bool, error) {
	root, present, _, err := readSettings(filename)
	if err != nil {
		return false, err
	}
	if !present {
		return false, nil
	}
	changed, err := removeOwned(root)
	if err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}
	data, err := encodeSettings(root)
	if err != nil {
		return false, err
	}
	if err := writeAtomic(filename, data); err != nil {
		return false, err
	}
	return true, nil
}

func Installed(filename string) (bool, error) {
	root, present, _, err := readSettings(filename)
	if err != nil || !present {
		return false, err
	}
	hooksValue, ok := root["hooks"]
	if !ok {
		return false, nil
	}
	hooks, ok := hooksValue.(map[string]any)
	if !ok {
		return false, errors.New("settings hooks must be an object")
	}
	found := map[string]bool{"PreToolUse": false, "PostToolUse": false}
	for event := range hooks {
		groups, err := eventGroups(hooks, event)
		if err != nil {
			return false, err
		}
		for _, groupValue := range groups {
			group, ok := groupValue.(map[string]any)
			if !ok {
				return false, fmt.Errorf("settings hooks.%s entries must be objects", event)
			}
			handlersValue, ok := group["hooks"]
			if !ok {
				continue
			}
			handlers, ok := handlersValue.([]any)
			if !ok {
				return false, fmt.Errorf("settings hooks.%s group hooks must be an array", event)
			}
			for _, handlerValue := range handlers {
				handler, ok := handlerValue.(map[string]any)
				if !ok {
					return false, fmt.Errorf("settings hooks.%s handlers must be objects", event)
				}
				if isOwned(handler) {
					if _, expected := found[event]; expected {
						found[event] = true
					}
				}
			}
		}
	}
	return found["PreToolUse"] && found["PostToolUse"], nil
}

func readSettings(filename string) (map[string]any, bool, os.FileMode, error) {
	data, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]any), false, 0, nil
	}
	if err != nil {
		return nil, false, 0, fmt.Errorf("read compatibility settings %s: %w", filename, err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var root map[string]any
	if err := decoder.Decode(&root); err != nil {
		return nil, false, 0, fmt.Errorf("parse compatibility settings %s: %w", filename, err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			err = errors.New("multiple JSON values")
		}
		return nil, false, 0, fmt.Errorf("parse compatibility settings %s: %w", filename, err)
	}
	if root == nil {
		return nil, false, 0, fmt.Errorf("parse compatibility settings %s: top-level value must be an object", filename)
	}
	info, err := os.Stat(filename)
	if err != nil {
		return nil, false, 0, fmt.Errorf("stat compatibility settings %s: %w", filename, err)
	}
	return root, true, info.Mode().Perm(), nil
}

func ensureHooks(root map[string]any) (map[string]any, error) {
	value, ok := root["hooks"]
	if !ok {
		hooks := make(map[string]any)
		root["hooks"] = hooks
		return hooks, nil
	}
	hooks, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("settings hooks must be an object")
	}
	return hooks, nil
}

func eventGroups(hooks map[string]any, event string) ([]any, error) {
	value, ok := hooks[event]
	if !ok {
		return []any{}, nil
	}
	groups, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("settings hooks.%s must be an array", event)
	}
	return groups, nil
}

func removeOwned(root map[string]any) (bool, error) {
	value, ok := root["hooks"]
	if !ok {
		return false, nil
	}
	hooks, ok := value.(map[string]any)
	if !ok {
		return false, errors.New("settings hooks must be an object")
	}
	changed := false
	for event := range hooks {
		groups, err := eventGroups(hooks, event)
		if err != nil {
			return false, err
		}
		keptGroups := make([]any, 0, len(groups))
		for _, groupValue := range groups {
			group, ok := groupValue.(map[string]any)
			if !ok {
				return false, fmt.Errorf("settings hooks.%s entries must be objects", event)
			}
			handlersValue, ok := group["hooks"]
			if !ok {
				keptGroups = append(keptGroups, groupValue)
				continue
			}
			handlers, ok := handlersValue.([]any)
			if !ok {
				return false, fmt.Errorf("settings hooks.%s group hooks must be an array", event)
			}
			keptHandlers := make([]any, 0, len(handlers))
			removedFromGroup := false
			for _, handlerValue := range handlers {
				handler, ok := handlerValue.(map[string]any)
				if !ok {
					return false, fmt.Errorf("settings hooks.%s handlers must be objects", event)
				}
				if isOwned(handler) {
					changed = true
					removedFromGroup = true
					continue
				}
				keptHandlers = append(keptHandlers, handlerValue)
			}
			if removedFromGroup && len(keptHandlers) == 0 {
				continue
			}
			group["hooks"] = keptHandlers
			keptGroups = append(keptGroups, groupValue)
		}
		if len(keptGroups) == 0 && len(groups) > 0 {
			delete(hooks, event)
		} else {
			hooks[event] = keptGroups
		}
	}
	if len(hooks) == 0 {
		delete(root, "hooks")
	}
	return changed, nil
}

func isOwned(handler map[string]any) bool {
	if handler["type"] != "command" {
		return false
	}
	args, ok := handler["args"].([]any)
	return ok && reflect.DeepEqual(args, ownedArgs)
}

func canonicalGroup(binary string) map[string]any {
	return map[string]any{
		"matcher": "Bash|Write|Edit|WebFetch",
		"hooks": []any{map[string]any{
			"type":          "command",
			"command":       binary,
			"args":          append([]any(nil), ownedArgs...),
			"timeout":       json.Number("10"),
			"statusMessage": "hardno is checking project policy",
		}},
	}
}

func encodeSettings(root map[string]any) ([]byte, error) {
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode compatibility settings: %w", err)
	}
	return append(data, '\n'), nil
}

func writeAtomic(filename string, data []byte) error {
	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create compatibility settings directory %s: %w", dir, err)
	}
	temporary, err := os.CreateTemp(dir, ".hardno-settings-*")
	if err != nil {
		return fmt.Errorf("create temporary compatibility settings: %w", err)
	}
	name := temporary.Name()
	committed := false
	defer func() {
		if !committed {
			temporary.Close()
			_ = os.Remove(name)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure temporary compatibility settings: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		return fmt.Errorf("write temporary compatibility settings: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync temporary compatibility settings: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary compatibility settings: %w", err)
	}
	if err := os.Rename(name, filename); err != nil {
		return fmt.Errorf("replace compatibility settings %s: %w", filename, err)
	}
	committed = true
	return nil
}
