package shim

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func Resolve(binary, originalPath, shimDir string) (string, error) {
	if binary == "" {
		return "", errors.New("binary name is required")
	}
	cleanShimDir, _ := filepath.Abs(shimDir)
	for _, dir := range filepath.SplitList(originalPath) {
		if dir == "" {
			dir = "."
		}
		cleanDir, err := filepath.Abs(dir)
		if err != nil || cleanDir == cleanShimDir {
			continue
		}
		candidate := filepath.Join(cleanDir, binary)
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		return candidate, nil
	}
	return "", fmt.Errorf("real binary %q was not found behind the hardno shim", binary)
}

func originalPath(getenv func(string) string) string {
	if value := getenv("HARDNO_ORIGINAL_PATH"); value != "" {
		return value
	}
	pathValue := getenv("PATH")
	shimDir := getenv("HARDNO_SHIM_DIR")
	parts := make([]string, 0)
	for _, entry := range filepath.SplitList(pathValue) {
		if entry != shimDir && !strings.HasPrefix(entry, shimDir+string(filepath.Separator)) {
			parts = append(parts, entry)
		}
	}
	return strings.Join(parts, string(os.PathListSeparator))
}
