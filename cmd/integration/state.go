package main

import (
	"fmt"
	"os"
	"path/filepath"
)

// checkState distinguishes a first start from a partial restore. Call under
// the writer lock before any credential or audit files can be created.
func checkState(path string, required bool) error {
	paths := []string{path, path + ".audit", path + ".access"}
	for _, role := range []string{"operator", "viewer", "webhook", "audit-key"} {
		paths = append(paths, filepath.Join(path+".access", role))
	}
	present := 0
	for _, name := range paths {
		info, err := os.Lstat(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect local state: %w", err)
		}
		if name == path+".access" {
			if !info.IsDir() {
				return fmt.Errorf("invalid access directory")
			}
		} else if !info.Mode().IsRegular() || info.Size() == 0 {
			return fmt.Errorf("invalid or empty state file %s; check the backup before starting", name)
		}
		present++
	}
	if present == len(paths) || (present == 0 && !required) {
		return nil
	}
	return fmt.Errorf("local state missing or incomplete at %s; check the mount and restore the queue, audit log and access directory together", path)
}
