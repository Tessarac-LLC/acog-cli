// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

//go:build windows

package cli

import (
	"errors"
	"os"
	"os/exec"
)

// ExecProcess runs the child with the console attached and exits with its
// status (Windows has no exec).
func ExecProcess(path string, argv []string, env []string) error {
	cmd := exec.Command(path, argv[1:]...)
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return &exitError{code: ee.ExitCode()}
	}
	if err != nil {
		return err
	}
	return &exitError{code: 0}
}
