// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

//go:build windows

package cli

import "errors"

func mkfifo(string) error { return errors.New("no FIFOs on Windows") }
