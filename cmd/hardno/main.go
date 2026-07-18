package main

import (
	"os"
	"path/filepath"

	"github.com/ndstab/hardno-engine/internal/cli"
	"github.com/ndstab/hardno-engine/internal/shim"
)

func main() {
	name := filepath.Base(os.Args[0])
	if shim.IsShimName(name) {
		os.Exit(shim.Run(name, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
	}
	os.Exit(cli.Run(os.Args[1:], cli.Streams{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}, os.Getenv))
}
