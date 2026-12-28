// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

//go:build unix

package cli

import "syscall"

// ExecProcess replaces the current process, so signals and the exit status
// belong to the child directly.
func ExecProcess(path string, argv []string, env []string) error {
	return syscall.Exec(path, argv, env)
}
