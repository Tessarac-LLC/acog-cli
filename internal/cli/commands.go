// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Tessarac

package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/Tessarac-LLC/acog-cli/internal/config"
	"github.com/Tessarac-LLC/acog-cli/internal/gwclient"
	"github.com/Tessarac-LLC/acog-cli/internal/jose"
	"github.com/Tessarac-LLC/acog-cli/internal/lock"
	"github.com/Tessarac-LLC/acog-cli/internal/login"
	"github.com/Tessarac-LLC/acog-cli/internal/proxy"
	"github.com/Tessarac-LLC/acog-cli/internal/secrets"
	"github.com/Tessarac-LLC/acog-cli/internal/sources"
	"github.com/Tessarac-LLC/acog-cli/internal/tokens"
)

func (a *App) configureCmd() *cobra.Command {
	var gw, org, rule, aud, src string
	var setDefault bool
	c := &cobra.Command{
		Use:   "configure",
		Short: "Create or update a profile",
		Example: `  acog configure --gateway https://acog.tessarac.com/gateway
  acog configure --profile ci --org org_123 --rule fdr_abc --source github-actions`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			f, err := config.Load(a.Dirs)
			if err != nil {
				return err
			}
			// The same name every other command would use: --profile, then
			// ACOG_PROFILE, then the configured default, then "default".
			name, err := config.ProfileName(f, a.profileFlag)
			if err != nil {
				return err
			}
			p := f.Profiles[name]
			fl := cmd.Flags()
			if fl.Changed("gateway") {
				n, err := config.NormalizeGatewayURL(gw)
				if err != nil {
					return err
				}
				p.GatewayURL = n
			}
			if fl.Changed("org") {
				p.OrgID = org
			}
			if fl.Changed("rule") {
				p.RuleID = rule
			}
			if fl.Changed("audience") {
				p.Audience = aud
			}
			if fl.Changed("source") {
				if _, _, err := sources.Parse(src, a.SourceEnv); err != nil {
					return err
				}
				p.Source = src
			}
			f.Profiles[name] = p
			if setDefault {
				f.DefaultProfile = name
			}
			if err := config.Save(a.Dirs, f); err != nil {
				return err
			}
			fmt.Fprintf(a.Stderr, "profile %q saved\n", name)
			return nil
		},
	}
	c.Flags().StringVar(&gw, "gateway", "", "gateway URL, e.g. https://acog.tessarac.com/gateway")
	c.Flags().StringVar(&org, "org", "", "ACOG organization id (federated sources)")
	c.Flags().StringVar(&rule, "rule", "", "federation rule id fdr_… (federated sources)")
	c.Flags().StringVar(&aud, "audience", "", "audience to request from the platform (default https://<host>/gateway/o/<org>)")
	c.Flags().StringVar(&src, "source", "", "default token source for this profile")
	c.Flags().BoolVar(&setDefault, "default", false, "make this the default profile")
	return c
}

func (a *App) loginCmd() *cobra.Command {
	var email string
	var device bool
	c := &cobra.Command{
		Use:   "login",
		Short: "Sign in from the terminal (email code; SSO organizations approve on any device)",
		Long: `Sign in from the terminal. Nothing opens a browser on this machine.

By default acog asks for your email address, then for the 6-digit code the
gateway emails you, then for your authenticator code if your account has a
second factor, and lets you pick an organization if you belong to more than one.

If your organization signs in through SSO, or with --device, acog prints a
short URL and a code instead: open the URL on any device (a phone is fine),
sign in there, and approve the code. This also works on a headless machine.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name, p, err := a.load()
			if err != nil {
				return err
			}
			st, err := a.store()
			if err != nil {
				return err
			}
			opts := login.Options{Profile: name, Client: gwclient.New(p.GatewayURL, a.userAgent()), Store: st,
				Email: email, OrgID: p.OrgID, Device: device, In: a.Stdin, Out: a.Stderr,
				FallbackDir: tokens.SigninFallbackDir(a.Dirs.Config),
				Lock:        func(f func() error) error { return a.withProfileLockWait(cmd.Context(), name, 30*time.Second, f) }}
			t, err := login.Login(cmd.Context(), opts)
			if err != nil {
				return err
			}
			m, err := a.manager(name, p, "signin")
			if err != nil {
				return err
			}
			if err := m.Seed(t); err != nil {
				a.logf("could not cache the first token: %v", err)
			}
			fmt.Fprintf(a.Stderr, "Signed in (profile %q). Device key and refresh token stored in: %s\n", name, st.Location())
			return nil
		},
	}
	c.Flags().StringVar(&email, "email", "", "your account's email address (else asked)")
	c.Flags().BoolVar(&device, "device", false, "approve the sign-in on another device instead of typing an email code")
	return c
}

func (a *App) logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "End the sign-in and delete local credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name, p, err := a.load()
			if err != nil {
				return err
			}
			st, err := a.store()
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), 45*time.Second)
			defer cancel()
			var told bool
			err = a.withProfileLockWait(ctx, name, 30*time.Second, func() error {
				var lerr error
				// Clear the cached token for the sign-in's own gateway as well as
				// the one this command resolved to.
				gws := []string{p.GatewayURL}
				if b, gerr := st.Get(tokens.GatewayItem(name)); gerr == nil {
					gws = append(gws, string(b))
				}
				told, lerr = login.Logout(ctx, name, a.userAgent(), st, tokens.SigninFallbackDir(a.Dirs.Config))
				for _, gw := range gws {
					pp := p
					pp.GatewayURL = gw
					if m, merr := a.manager(name, pp, "signin"); merr == nil {
						m.Clear()
					}
				}
				return lerr
			})
			if err != nil {
				return err
			}
			// A revoke answer cannot prove the sign-in ended: RFC 7009 has the
			// gateway answer 200 for tokens it does not know too. Say only what
			// this command knows.
			if told {
				fmt.Fprintln(a.Stderr, logoutTold)
			} else {
				fmt.Fprintln(a.Stderr, logoutNotTold)
			}
			return nil
		},
	}
}

// Messages `acog logout` prints; docs/troubleshooting.md quotes them.
const (
	logoutTold    = "Signed out on this machine: the local credentials are deleted and the gateway was asked to end the sign-in."
	logoutNotTold = "Local credentials deleted. The gateway could not be told; the sign-in ends when its refresh token expires."
)

// tokenDeadline bounds `acog token` and `acog exec`: Codex's auth.command is
// killed after timeout_ms (15 s recommended), so answer, or fail, before that.
var tokenDeadline = 14 * time.Second

const sourceHelp = "token source: github-actions | gitlab:<VAR> | k8s:<path> | gcp | azure | aws | file:<path> | env:<VAR> | signin | registered"

func (a *App) tokenCmd() *cobra.Command {
	var source string
	c := &cobra.Command{
		Use:   "token",
		Short: "Print a valid ACOG gateway token (for apiKeyHelper, auth.command, SDK callables)",
		Long: `Print a valid ACOG gateway token on stdout and nothing else.

The token is cached until 60 s before it expires; a cached token is checked with the
gateway every 30 s and replaced at once if it was revoked. Exits non-zero, printing
nothing on stdout, if no valid token can be obtained.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name, p, err := a.load()
			if err != nil {
				return err
			}
			m, err := a.manager(name, p, source)
			if err != nil {
				return err
			}
			// Codex's auth.command is killed after timeout_ms (15 s recommended).
			ctx, cancel := withTimeout(cmd.Context(), tokenDeadline)
			defer cancel()
			t, err := m.Get(ctx)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(a.Stdout, t)
			return err
		},
	}
	c.Flags().StringVar(&source, "source", "", sourceHelp)
	return c
}

// execEnv builds the child environment: gateway URLs and the token for the
// common SDKs, with competing credentials removed.
func execEnv(base []string, gw, tok string) []string {
	drop := map[string]bool{
		"ANTHROPIC_AUTH_TOKEN": true, "ANTHROPIC_FEDERATION_RULE_ID": true, "ANTHROPIC_ORGANIZATION_ID": true,
		"ANTHROPIC_IDENTITY_TOKEN_FILE": true, "ANTHROPIC_PROFILE": true, "ANTHROPIC_WORKSPACE_ID": true,
		"ANTHROPIC_BASE_URL": true, "ANTHROPIC_API_KEY": true, "OPENAI_BASE_URL": true, "OPENAI_API_KEY": true,
		"OPENAI_ORG_ID": true, "ACOG_API_KEY": true, "ACOG_BASE_URL": true,
	}
	var out []string
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[strings.ToUpper(k)] {
			out = append(out, kv)
		}
	}
	return append(out,
		"ACOG_BASE_URL="+gw, "ACOG_API_KEY="+tok,
		"ANTHROPIC_BASE_URL="+gw, "ANTHROPIC_API_KEY="+tok,
		"OPENAI_BASE_URL="+gw+"/v1", "OPENAI_API_KEY="+tok,
	)
}

func (a *App) execCmd() *cobra.Command {
	var source string
	c := &cobra.Command{
		Use:   "exec [flags] -- <command> [args…]",
		Short: "Run a short job with the gateway URL and a token in its environment",
		Long: `Run a command with ACOG_BASE_URL/ACOG_API_KEY, ANTHROPIC_BASE_URL/ANTHROPIC_API_KEY and
OPENAI_BASE_URL/OPENAI_API_KEY set to the gateway and a fresh token. The token is not
refreshed while the command runs (5 to 15 minutes), so use it for short jobs; long-running
programs should call ` + "`acog token`" + ` or use ` + "`acog proxy`" + `.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name, p, err := a.load()
			if err != nil {
				return err
			}
			m, err := a.manager(name, p, source)
			if err != nil {
				return err
			}
			ctx, cancel := withTimeout(cmd.Context(), tokenDeadline)
			t, err := m.Get(ctx)
			cancel()
			if err != nil {
				return err
			}
			path, err := exec.LookPath(args[0])
			if err != nil {
				return err
			}
			return a.Exec(path, args, execEnv(os.Environ(), p.GatewayURL, t))
		},
	}
	c.Flags().StringVar(&source, "source", "", sourceHelp)
	return c
}

const proxyKeyPrefix = "acogproxy_"

// localProxyKey returns the stable local key, creating it once.
func (a *App) localProxyKey(name, file string) (string, error) {
	if file != "" {
		b, err := readLocalKeyFile(file)
		if err != nil {
			return "", err
		}
		return checkLocalKey(file, b)
	}
	st, err := a.store()
	if err != nil {
		return "", err
	}
	b, err := st.Get(tokens.ProxyKeyItem(name))
	if err == nil && len(b) >= 32 {
		return string(b), nil
	}
	if err != nil && !errors.Is(err, secrets.ErrNotFound) {
		return "", fmt.Errorf("read the proxy's local key from %s: %w", st.Location(), err)
	}
	k, err := a.newProxyKey(name)
	if err != nil {
		return "", err
	}
	a.logf("created the proxy's local key in %s", st.Location())
	return k, nil
}

func (a *App) newProxyKey(name string) (string, error) {
	st, err := a.store()
	if err != nil {
		return "", err
	}
	k := proxyKeyPrefix + jose.RandomID(32)
	if err := st.Set(tokens.ProxyKeyItem(name), []byte(k)); err != nil {
		return "", fmt.Errorf("store the proxy's local key in %s: %w", st.Location(), err)
	}
	return k, nil
}

func (a *App) proxyCmd() *cobra.Command {
	var source, listen, keyFile string
	var showKey, rotateKey, check bool
	c := &cobra.Command{
		Use:   "proxy",
		Short: "Run a loopback proxy that adds ACOG tokens for clients that only take a static key",
		Long: `Run a local proxy for clients that can only be given a fixed API key and base URL
(Cline, Continue, Cursor, Aider, Gemini CLI, Copilot BYOK) and as a pod sidecar.

Point the client at http://127.0.0.1:18787 (plus the path prefix it expects, e.g. /v1 for
OpenAI-compatible clients) and give it the local key shown by --show-key as its API key.
The proxy refuses requests without that key, requests from web pages (Origin header) or
for other host names (DNS rebinding), CONNECT and absolute-form requests, and paths that
try to leave the gateway. It strips the client's key and sends the request to your
gateway with a fresh ACOG token, retrying once if that token was revoked.

--listen unix:/path binds a Unix socket created with mode 0600 instead.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name, p, err := a.load()
			if err != nil {
				return err
			}
			if check {
				// For a startup probe (the image has no shell): succeed once the
				// listen address accepts connections. Sends nothing.
				if err := proxy.Check(listen, 2*time.Second); err != nil {
					return fmt.Errorf("proxy not accepting on %s: %w", listen, err)
				}
				return nil
			}
			if rotateKey {
				if keyFile != "" {
					return errors.New("--rotate-key changes the key in the keychain; with --local-key-file, replace the file instead")
				}
				k, err := a.newProxyKey(name)
				if err != nil {
					return err
				}
				a.logf("new local key stored; update every client that uses the proxy")
				_, err = fmt.Fprintln(a.Stdout, k)
				return err
			}
			key, err := a.localProxyKey(name, keyFile)
			if err != nil {
				return err
			}
			if showKey {
				_, err := fmt.Fprintln(a.Stdout, key)
				return err
			}
			m, err := a.manager(name, p, source)
			if err != nil {
				return err
			}
			h, err := proxy.New(proxy.Options{Upstream: p.GatewayURL, LocalKey: key, Tokens: m,
				Log: func(s string) { a.logf("%s", s) }})
			if err != nil {
				return err
			}
			ln, err := proxy.Listen(listen)
			if err != nil {
				if strings.HasPrefix(listen, "unix:") {
					return err
				}
				// Never fall back or carry on: whoever holds the port would
				// receive the client's prompts and its local key.
				return fmt.Errorf("not starting: cannot listen on %s (%v). Another process may hold that port. "+
					"Choose another port, or a Unix socket, with --listen (for example --listen 127.0.0.1:18788 or --listen unix:$HOME/.acog-proxy.sock)", listen, err)
			}
			srv := proxy.Server(h)
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			go func() {
				<-ctx.Done()
				sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = srv.Shutdown(sctx)
			}()
			a.logf("proxy for %s listening on %s", p.GatewayURL, ln.Addr())
			if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		},
	}
	c.Flags().StringVar(&source, "source", "", sourceHelp)
	c.Flags().StringVar(&listen, "listen", "127.0.0.1:18787", "loopback address, or unix:<path> for a 0600 Unix socket")
	c.Flags().StringVar(&keyFile, "local-key-file", "", "read the local key from this file (sidecars): yours with mode 0600/0400, or a root-owned Secret mounted with your fsGroup, mode 0440")
	c.Flags().BoolVar(&showKey, "show-key", false, "print the local key to configure in the client, then exit")
	c.Flags().BoolVar(&check, "check", false, "exit 0 if a proxy is accepting connections on --listen (for a container startup probe), else 1")
	c.Flags().BoolVar(&rotateKey, "rotate-key", false, "replace the local key (after it may have been exposed), print the new one, then exit")
	return c
}

func (a *App) enrollCmd() *cobra.Command {
	var code string
	var rollover bool
	c := &cobra.Command{
		Use:   "enroll",
		Short: "Register this host's key with a one-time enrolment code (hosts without platform identity)",
		Long: `Generate this host's key and register it with a one-time enrolment code from the console.

Pass the code with --code -, which reads it from stdin, or in ACOG_ENROLLMENT_CODE; a code on
the command line is visible to other users of the host while the command runs. After
enrolment, ` + "`acog token --source registered`" + ` signs in with the host key, which is rolled daily.
--rollover rolls the key now.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name, p, err := a.load()
			if err != nil {
				return err
			}
			cl := gwclient.New(p.GatewayURL, a.userAgent())
			ctx, cancel := withTimeout(cmd.Context(), 30*time.Second)
			defer cancel()
			if rollover {
				r := &tokens.RegisteredFetcher{Profile: name, Dirs: a.Dirs, Client: cl, Log: func(s string) { a.logf("%s", s) }}
				return a.withProfileLock(ctx, name, func() error { return r.Rollover(ctx) })
			}
			switch {
			case code == "-":
				c, err := a.readSecretLine("Paste the enrolment code, then press Enter: ")
				if err != nil {
					return err
				}
				code = c
			case code == "":
				code = os.Getenv("ACOG_ENROLLMENT_CODE")
			default:
				a.logf("warning: a code on the command line is visible to other users of this host; prefer --code - or ACOG_ENROLLMENT_CODE")
			}
			if strings.TrimSpace(code) == "" {
				return errors.New("an enrolment code is required (--code - to read it from stdin)")
			}
			if p.Source != "" && p.Source != "registered" {
				return fmt.Errorf("profile %q uses --source %s; enrol with its own profile (for example --profile host) so the two do not replace each other", name, p.Source)
			}
			var st *tokens.RegState
			err = a.withProfileLock(ctx, name, func() error {
				// Fail closed: a profile that holds a sign-in (in the store or in
				// a fallback file), or whose store cannot be checked, is refused.
				if len(tokens.FallbackFiles(tokens.SigninFallbackDir(a.Dirs.Config), name)) > 0 {
					return fmt.Errorf("profile %q holds a sign-in; enrol with its own profile (for example --profile host)", name)
				}
				ss, serr := a.store()
				if serr != nil {
					return fmt.Errorf("cannot check whether profile %q holds a sign-in (%v); enrol with its own profile (for example --profile host)", name, serr)
				}
				if _, gerr := ss.Get(tokens.RefreshItem(name)); !errors.Is(gerr, secrets.ErrNotFound) {
					if gerr == nil {
						return fmt.Errorf("profile %q holds a sign-in; enrol with its own profile (for example --profile host)", name)
					}
					return fmt.Errorf("cannot check whether profile %q holds a sign-in (%v)", name, gerr)
				}
				var e error
				st, e = tokens.Enroll(ctx, a.Dirs, name, cl, code, time.Now())
				return e
			})
			if err != nil {
				return err
			}
			// The profile records the gateway the host enrolled with, so later
			// runs (and rollovers) go there without --gateway or env.
			f, err := config.Load(a.Dirs)
			if err != nil {
				return err
			}
			pp := f.Profiles[name]
			pp.GatewayURL = p.GatewayURL
			if pp.Source == "" {
				pp.Source = "registered"
			}
			f.Profiles[name] = pp
			if err := config.Save(a.Dirs, f); err != nil {
				return fmt.Errorf("enrolled, but could not save the profile: %w", err)
			}
			fmt.Fprintf(a.Stderr, "Enrolled with %s: lineage %s of rule %s. Host key stored as an owner-only file in %s; it rolls every %s.\n",
				p.GatewayURL, gwclient.Clean(st.LineageID), gwclient.Clean(st.RuleID), a.Dirs.Config,
				time.Duration(st.RolloverInterval)*time.Second)
			return nil
		},
	}
	c.Flags().StringVar(&code, "code", "", "enrolment code, or - to read it from stdin")
	c.Flags().BoolVar(&rollover, "rollover", false, "roll the host key now")
	return c
}

// readSecretLine reads one line from stdin. On a terminal it prompts on stderr
// and does not echo what is typed (an enrolment code is a credential); from a
// pipe it reads silently.
func (a *App) readSecretLine(prompt string) (string, error) {
	if f, ok := a.Stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		fmt.Fprint(a.Stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd()))
		fmt.Fprintln(a.Stderr)
		if err != nil {
			return "", fmt.Errorf("read the enrolment code: %w", err)
		}
		return string(b), nil
	}
	line, err := bufio.NewReader(a.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", errors.New("no enrolment code on stdin")
	}
	return line, nil
}

func (a *App) withProfileLock(ctx context.Context, name string, f func() error) error {
	return a.withProfileLockWait(ctx, name, tokens.LockWait, f)
}

func (a *App) withProfileLockWait(ctx context.Context, name string, wait time.Duration, f func() error) error {
	lctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	l, err := lock.Acquire(lctx, tokens.LockPath(a.Dirs, name))
	if err != nil {
		return fmt.Errorf("profile %q is busy (another acog process holds its lock): %w", name, err)
	}
	defer l.Release()
	return f()
}

func (a *App) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show the profile, where credentials are stored, and enrolment state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			name, p, err := a.load()
			if err != nil {
				return err
			}
			w := a.Stdout
			c := gwclient.Clean
			fmt.Fprintf(w, "profile:        %s\ngateway:        %s\n", name, c(p.GatewayURL))
			if p.OrgID != "" || p.RuleID != "" {
				fmt.Fprintf(w, "organization:   %s\nrule:           %s\naudience:       %s\n", c(p.OrgID), c(p.RuleID), c(p.DefaultAudience()))
			}
			src := p.Source
			if src == "" {
				src = "signin (default)"
			}
			fmt.Fprintf(w, "source:         %s\n", c(src))
			if st, err := a.store(); err == nil {
				_, kerr := st.Get(tokens.RefreshItem(name))
				fmt.Fprintf(w, "signed in:      %v\nsecret storage: %s\n", kerr == nil, st.Location())
				if gw, gerr := st.Get(tokens.GatewayItem(name)); gerr == nil {
					fmt.Fprintf(w, "signed in to:   %s\n", c(string(gw)))
				}
			} else {
				fmt.Fprintf(w, "secret storage: unavailable (%v)\n", err)
			}
			if fb := tokens.FallbackFiles(tokens.SigninFallbackDir(a.Dirs.Config), name); len(fb) > 0 {
				fmt.Fprintf(w, "fallback token: %s (the keychain refused the last rotated refresh token)\n", fb[0])
			}
			if rs, err := tokens.LoadRegState(a.Dirs, name); err == nil {
				kid := rs.Kid
				if len(kid) > 8 {
					kid = kid[:8] + "…"
				}
				fmt.Fprintf(w, "registered:     lineage %s, rule %s, key %s created %s, gateway %s\n",
					c(rs.LineageID), c(rs.RuleID), c(kid), rs.KeyCreatedAt.Format(time.RFC3339), c(rs.Gateway))
			}
			return nil
		},
	}
}
