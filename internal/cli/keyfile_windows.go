//go:build windows

package cli

import (
	"fmt"
	"os"
)

// checkLocalKeyFile on Windows: file modes and uids do not apply; access is
// governed by the file's ACL (keep it under your user profile). Only the
// regular-file requirement is checked.
func checkLocalKeyFile(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	return nil
}
