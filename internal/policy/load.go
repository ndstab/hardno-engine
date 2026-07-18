package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type policyFile struct {
	Version int    `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

func Load(projectDir, hardnoHome string) (*Engine, error) {
	layers := make([]Layer, 0, 3)
	paths := []struct {
		name string
		path string
	}{
		{name: "project", path: filepath.Join(projectDir, ".hardno.yaml")},
		{name: "user", path: filepath.Join(hardnoHome, "policy.yaml")},
	}
	for _, candidate := range paths {
		layer, present, err := loadLayer(candidate.name, candidate.path)
		if err != nil {
			return nil, err
		}
		if present {
			layers = append(layers, layer)
		}
	}
	layers = append(layers, BuiltinLayer())
	return NewEngine(layers)
}

func loadLayer(name, filename string) (Layer, bool, error) {
	data, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		return Layer{}, false, nil
	}
	if err != nil {
		return Layer{}, false, fmt.Errorf("read %s policy %s: %w", name, filename, err)
	}
	var config policyFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&config); err != nil {
		return Layer{}, false, fmt.Errorf("parse %s policy %s: %w", name, filename, err)
	}
	if config.Version != 1 {
		return Layer{}, false, fmt.Errorf("parse %s policy %s: unsupported version %d", name, filename, config.Version)
	}
	return Layer{Name: name, Rules: config.Rules}, true, nil
}
