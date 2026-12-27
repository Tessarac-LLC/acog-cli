// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

//go:build unix

package cli

import "syscall"

func mkfifo(p string) error { return syscall.Mkfifo(p, 0o600) }
