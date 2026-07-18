package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const starterPolicy = `# hardno project-independent exceptions and overrides.
# Built-in protections remain active after this layer.
version: 1
rules: []
`

func runInit(streams Streams, home string) int {
	if err := os.MkdirAll(home, 0o700); err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: create home: %v\n", err)
		return 1
	}
	filename := filepath.Join(home, "policy.yaml")
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		fmt.Fprintf(streams.Stderr, "hardno: policy already exists at %s; left unchanged\n", filename)
		return 1
	}
	if err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: create policy: %v\n", err)
		return 1
	}
	if _, err := file.WriteString(starterPolicy); err != nil {
		file.Close()
		fmt.Fprintf(streams.Stderr, "hardno: write policy: %v\n", err)
		return 1
	}
	if err := file.Close(); err != nil {
		fmt.Fprintf(streams.Stderr, "hardno: close policy: %v\n", err)
		return 1
	}
	fmt.Fprintf(streams.Stdout, "Initialized hardno at %s\n", filename)
	fmt.Fprintln(streams.Stdout, "Built-in protections are active. Add ordered overrides to this file when needed.")
	return 0
}
