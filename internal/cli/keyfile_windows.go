// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

//go:build windows

package cli

import (
	"fmt"
	"io"
	"os"
)

// readLocalKeyFile on Windows: file modes and uids do not apply; access is
// governed by the file's ACL (keep it under your user profile). The file is
// opened once, checked to be a regular file, and read from that handle.
func readLocalKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, maxKeyFile+1))
}
