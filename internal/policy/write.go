package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// PrependRule atomically writes rule before all existing rules. A rule with the
// same ID is replaced, making repeated allow commands idempotent.
func PrependRule(filename string, rule Rule) error {
	if _, err := NewEngine([]Layer{{Name: "write", Rules: []Rule{rule}}}); err != nil {
		return err
	}

	config := policyFile{Version: 1, Rules: []Rule{}}
	data, err := os.ReadFile(filename)
	switch {
	case err == nil:
		decoder := yaml.NewDecoder(bytes.NewReader(data))
		decoder.KnownFields(true)
		if err := decoder.Decode(&config); err != nil {
			return fmt.Errorf("parse policy %s: %w", filename, err)
		}
		if config.Version != 1 {
			return fmt.Errorf("parse policy %s: unsupported version %d", filename, config.Version)
		}
	case errors.Is(err, os.ErrNotExist):
		// Start a new v1 policy below.
	case err != nil:
		return fmt.Errorf("read policy %s: %w", filename, err)
	}

	rules := make([]Rule, 0, len(config.Rules)+1)
	rules = append(rules, rule)
	for _, existing := range config.Rules {
		if existing.ID != rule.ID {
			rules = append(rules, existing)
		}
	}
	config.Rules = rules
	encoded, err := yaml.Marshal(config)
	if err != nil {
		return fmt.Errorf("encode policy %s: %w", filename, err)
	}

	dir := filepath.Dir(filename)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create policy directory %s: %w", dir, err)
	}
	temporary, err := os.CreateTemp(dir, ".hardno-policy-*")
	if err != nil {
		return fmt.Errorf("create temporary policy: %w", err)
	}
	temporaryName := temporary.Name()
	committed := false
	defer func() {
		if !committed {
			temporary.Close()
			_ = os.Remove(temporaryName)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		return fmt.Errorf("secure temporary policy: %w", err)
	}
	if _, err := temporary.Write(encoded); err != nil {
		return fmt.Errorf("write temporary policy: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		return fmt.Errorf("sync temporary policy: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary policy: %w", err)
	}
	if err := os.Rename(temporaryName, filename); err != nil {
		return fmt.Errorf("replace policy %s: %w", filename, err)
	}
	committed = true
	return nil
}
