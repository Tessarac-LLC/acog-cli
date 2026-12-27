// Package cli wires the acog commands.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/secrets"
	"github.com/Tessarac-LLC/acog-cli/internal/sources"
	"github.com/Tessarac-LLC/acog-cli/internal/tokens"
)

// Build information, set by -ldflags at release time.
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

// App holds what every command needs. Tests replace its fields.
type App struct {
	Stdout, Stderr io.Writer
	Stdin          io.Reader
	Dirs           config.Dirs
	SourceEnv      sources.Env
	OpenBrowser    func(string) error
	// Exec replaces the process (Unix) or runs the child (Windows).
	Exec func(path string, argv []string, env []string) error

	profileFlag string
	storeFlag   string
	over        config.Overrides
}

// targetFlags adds --gateway, --org and --rule (contract C11.3) to a command.
func (a *App) targetFlags(c *cobra.Command) {
	c.Flags().StringVar(&a.over.GatewayURL, "gateway", "", "gateway URL (else ACOG_GATEWAY_URL, the profile, ANTHROPIC_BASE_URL)")
	c.Flags().StringVar(&a.over.OrgID, "org", "", "organization id org_… (else ACOG_ORGANIZATION_ID, the profile, ANTHROPIC_ORGANIZATION_ID)")
	c.Flags().StringVar(&a.over.RuleID, "rule", "", "federation rule id fdr_… (else ACOG_FEDERATION_RULE_ID, the profile, ANTHROPIC_FEDERATION_RULE_ID)")
}

func (a *App) userAgent() string { return "acog/" + Version }

func (a *App) logf(format string, args ...any) {
	fmt.Fprintf(a.Stderr, "acog: "+format+"\n", args...)
}

func (a *App) load() (string, config.Profile, error) {
	f, err := config.Load(a.Dirs)
	if err != nil {
		return "", config.Profile{}, err
	}
	return config.Resolve(f, a.profileFlag, a.over)
}

func (a *App) store() (secrets.Store, error) {
	mode := a.storeFlag
	if mode == "" {
		mode = os.Getenv("ACOG_SECRET_STORE")
	}
	return secrets.Open(mode, filepath.Join(a.Dirs.Config, "secrets"))
}

// manager builds the token manager for a source spec.
func (a *App) manager(name string, p config.Profile, sourceSpec string) (*tokens.Manager, error) {
	if sourceSpec == "" {
		sourceSpec = p.Source
	}
	if sourceSpec == "" {
		sourceSpec = "signin"
	}
	cl := gwclient.New(p.GatewayURL, a.userAgent())
	kind, src, err := sources.Parse(sourceSpec, a.SourceEnv)
	if err != nil {
		return nil, err
	}
	var f tokens.Fetcher
	switch kind {
	case sources.KindSignin:
		st, err := a.store()
		if err != nil {
			return nil, err
		}
		f = &tokens.SigninFetcher{Profile: name, Store: st, Client: cl, Log: func(s string) { a.logf("%s", s) }}
	case sources.KindRegistered:
		f = &tokens.RegisteredFetcher{Profile: name, Dirs: a.Dirs, Client: cl, Log: func(s string) { a.logf("%s", s) }}
	default:
		if p.OrgID == "" || p.RuleID == "" {
			return nil, errors.New("this source needs the organization and federation rule ids: --org … --rule … (or ACOG_ORGANIZATION_ID / ACOG_FEDERATION_RULE_ID, or `acog configure --org … --rule …`)")
		}
		f = &tokens.AssertionFetcher{Source: src, Audience: p.DefaultAudience(), RuleID: p.RuleID, OrgID: p.OrgID, Client: cl}
	}
	return &tokens.Manager{Profile: name, Dirs: a.Dirs, Client: cl, Fetcher: f, Log: func(s string) { a.logf("%s", s) }}, nil
}

// Root builds the command tree.
func (a *App) Root() *cobra.Command {
	root := &cobra.Command{
		Use:           "acog",
		Short:         "Keyless credentials for the ACOG gateway",
		Long:          "acog gets short-lived ACOG gateway tokens without a stored API key: from your sign-in,\nfrom your platform's workload identity, or from a registered host key.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       Version,
	}
	root.SetOut(a.Stdout)
	root.SetErr(a.Stderr)
	root.SetIn(a.Stdin)
	root.SetVersionTemplate(fmt.Sprintf("acog %s (commit %s, built %s)\n", Version, Commit, Date))
	root.PersistentFlags().StringVar(&a.profileFlag, "profile", "", "profile name (default: ACOG_PROFILE, the configured default, or \"default\")")
	root.PersistentFlags().StringVar(&a.storeFlag, "secret-store", "", "where secrets live: auto, keychain or file (default: ACOG_SECRET_STORE or auto)")
	root.AddCommand(a.configureCmd())
	for _, c := range []*cobra.Command{a.loginCmd(), a.logoutCmd(), a.tokenCmd(), a.execCmd(),
		a.proxyCmd(), a.enrollCmd(), a.statusCmd()} {
		a.targetFlags(c)
		root.AddCommand(c)
	}
	return root
}

// Run executes the CLI and returns the process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	root := a.Root()
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		var ee *exitError
		if errors.As(err, &ee) {
			return ee.code
		}
		a.logf("%v", err)
		return 1
	}
	return 0
}

type exitError struct{ code int }

func (e *exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d)
}
