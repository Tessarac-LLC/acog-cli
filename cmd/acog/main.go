// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

// Command acog gets short-lived ACOG gateway tokens without a stored API key.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/Tessarac-LLC/acog-cli/internal/cli"
	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/login"
	"github.com/Tessarac-LLC/acog-cli/internal/sources"
)

func main() {
	dirs, err := config.DefaultDirs()
	if err != nil {
		fmt.Fprintln(os.Stderr, "acog:", err)
		os.Exit(1)
	}
	app := &cli.App{
		Stdout: os.Stdout, Stderr: os.Stderr, Stdin: os.Stdin,
		Dirs: dirs, SourceEnv: sources.DefaultEnv(), OpenBrowser: login.OpenBrowser,
		Exec: cli.ExecProcess,
	}
	os.Exit(app.Run(context.Background(), os.Args[1:]))
}
