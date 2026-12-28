# acog

`acog` gives your tools short-lived credentials for the [ACOG](https://tessarac.com)
gateway, so nothing on your machine or in your CI holds a long-lived API key.

It gets a token from one of:

- **your sign-in**: `acog login` signs you in from the terminal with a code from
  your email (or, for SSO organizations, a code you approve on any device); after
  that tokens are renewed automatically (developer laptops);
- **your platform's workload identity**: GitHub Actions, GitLab CI, Kubernetes
  service accounts, Google Cloud, Azure and AWS (`acog token --source …`);
- **a registered host key** for machines with no platform identity, such as
  on-premises servers (`acog enroll`).

Tokens live 5 to 15 minutes and are replaced before they expire. Static ACOG API
keys keep working; `acog` is an alternative to them.

## Install

macOS (Homebrew):

```bash
brew install tessarac-llc/tap/acog
```

Homebrew builds `acog` on your Mac from the release's signed source archive (it
installs Go for the build if needed; that takes about a minute). The result is the
same program, with the same version and commit, as the release binaries. Upgrade with
`brew upgrade acog`. Homebrew 7 asks you to trust the formula the first time; it
comes from Tessarac's tap, [Tessarac-LLC/homebrew-tap](https://github.com/Tessarac-LLC/homebrew-tap).

Debian and Ubuntu, Fedora and RHEL: download the `.deb` or `.rpm` for your
architecture from the [latest release](https://github.com/Tessarac-LLC/acog-cli/releases/latest)
and install it with `sudo apt install ./acog_*.deb` or `sudo dnf install ./acog_*.rpm`.

Windows, and any other system: download the archive for your platform from the
[releases page](https://github.com/Tessarac-LLC/acog-cli/releases), extract it, and
put `acog` on your `PATH`. Each release also carries a winget manifest; until it is
listed in the winget repository, use the zip.

Container (for example as a Kubernetes sidecar):

```bash
docker pull docker.io/tessarac/acog:latest
```

From source, with Go 1.27 or later:

```bash
go install github.com/Tessarac-LLC/acog-cli/cmd/acog@latest
```

Check what you installed before you use it: see [Verifying a release](#verifying-a-release).

## Quick start

On a laptop:

```bash
acog configure --gateway https://acog.tessarac.com/gateway --default
acog login        # asks for your email, then the code we email you
acog token        # prints a valid gateway token
```

In GitHub Actions (the job needs `permissions: id-token: write`):

```bash
acog token --source github-actions --rule fdr_… --org org_…
```

The ACOG console shows the exact command for each federation rule you create.
[docs/recipes.md](docs/recipes.md) has setups for Claude Code, the OpenAI SDKs,
LangChain, Codex, tools that only take a fixed key, CI systems, Kubernetes and
on-premises hosts.

## Commands

| Command | What it does |
|---|---|
| `acog configure` | create or update a profile (gateway URL, organization, rule, default source) |
| `acog login` / `logout` | sign in from the terminal / end the sign-in and delete local credentials |
| `acog token` | print a valid token and nothing else (for `apiKeyHelper`, Codex `auth.command`, SDK callables) |
| `acog exec -- <cmd>` | run a short job with the gateway URL and a token in its environment |
| `acog proxy` | a local proxy for tools that can only be given a fixed key, and for pod sidecars |
| `acog enroll --code -` | register this host's key with a one-time code from the console |
| `acog status` | show the profile, where credentials are stored, and enrolment state |

Token sources (`--source`): `signin` (the default), `registered`, `github-actions`,
`gitlab:<VAR>`, `k8s:<path>`, `gcp`, `azure`, `aws`, `file:<path>`, `env:<VAR>`.

## Signing in

`acog login` runs entirely in the terminal and never opens a browser:

```text
$ acog login
Email: you@example.com
If you@example.com has an ACOG account, a 6-digit sign-in code is on its way (valid 10 minutes).
Code from the email: 482913
Signed in (profile "default"). Device key and refresh token stored in: macOS login keychain
```

- If your account has a second factor, `acog` then asks for the code from your
  authenticator app.
- If you belong to more than one organization, it lists them and asks which one to
  use; `--org org_…` (or the profile's organization) answers in advance.
- `--email you@example.com` skips the first question.

**SSO organizations, and `acog login --device`.** An organization that requires its
own identity provider signs in through that provider's web page, so `acog` switches to
device sign-in (RFC 8628). It does the same when the account needs a step the terminal
cannot do safely, and on a self-hosted gateway without email sign-in. It prints a short URL and a code; open the URL on any
device (a phone is fine), sign in there, check the details, and approve. `acog` waits
and finishes by itself. This works over SSH and on machines with no browser at all.
Only approve a code that your own terminal printed: someone who sends you a code to
approve is trying to sign in as you.

The sign-in is bound to a new device key that never leaves this machine (DPoP,
RFC 9449). `acog logout` deletes the local credentials and asks the gateway to end it.
Signing in again replaces, and ends, the previous sign-in for that profile.

## Configuration

`token`, `exec`, `proxy`, `login`, `logout`, `enroll` and `status` take `--gateway`,
`--org` and `--rule`. Each value is taken from, highest first: the flag, the `ACOG_*`
variable below, the profile, then the Anthropic SDK's own variable
(`ANTHROPIC_BASE_URL` with any trailing `/anthropic` removed,
`ANTHROPIC_ORGANIZATION_ID`, `ANTHROPIC_FEDERATION_RULE_ID`), so one set of variables
serves both. `ANTHROPIC_BASE_URL` is ignored when it points at Anthropic's own API.

| Variable | Meaning |
|---|---|
| `ACOG_PROFILE` | profile name |
| `ACOG_GATEWAY_URL` | gateway base URL (default `https://acog.tessarac.com/gateway`) |
| `ACOG_ORGANIZATION_ID`, `ACOG_FEDERATION_RULE_ID` | the federation rule to exchange against |
| `ACOG_AUDIENCE` | audience to request from the platform (default `https://<host>/gateway/o/<org>`) |
| `ACOG_SOURCE` | default token source |
| `ACOG_SECRET_STORE` | `auto` (default), `keychain` or `file` |
| `ACOG_CONFIG_DIR`, `ACOG_STATE_DIR` | override the configuration and cache directories |

Profiles live in `config.json` in your user configuration directory
(`~/Library/Application Support/acog` on macOS, `~/.config/acog` on Linux,
`%AppData%\acog` on Windows), readable only by you. `acog configure` writes it:

```json
{
  "default_profile": "default",
  "profiles": {
    "default": {"gateway_url": "https://acog.tessarac.com/gateway"},
    "ci": {"gateway_url": "https://acog.tessarac.com/gateway", "organization_id": "org_…",
           "federation_rule_id": "fdr_…", "source": "github-actions"}
  }
}
```

Each profile also has `audience` (the audience requested from platform token
sources). Use `--profile <name>` or `ACOG_PROFILE` to pick one.

## Where credentials are kept

| Credential | Where |
|---|---|
| sign-in refresh token and device key | the OS credential store: macOS login keychain, Windows Credential Manager, or the Linux Secret Service. Where none is reachable (a headless Linux host), owner-only files; `acog status` says which. |
| a refresh token the credential store refused to save | an owner-only file in `signin/` under the configuration directory, used until the store works again and deleted by `acog logout`; `acog status` shows it |
| the proxy's local key | the same as the sign-in, or a file you name with `--local-key-file` (sidecars): yours with mode `0600`, or on Linux a root-owned Kubernetes Secret mounted `0440` with your `fsGroup`. On Windows the file's ACL is not checked; keep it under your user profile. |
| a registered host key | an owner-only file in the configuration directory, replaced daily |
| cached access tokens | owner-only files in the cache directory, valid for at most 15 minutes |

Keys are software P-256 keys; Secure Enclave and TPM storage are not used. On macOS,
other programs you run can read keychain items created this way. See
[SECURITY.md](SECURITY.md).

## Troubleshooting

`acog status` shows the profile, the gateway, where credentials are stored, and
whether you are signed in or enrolled. [docs/troubleshooting.md](docs/troubleshooting.md)
lists every message `acog` prints, what it means and what to do. The ACOG
documentation has the same guide with the console side:
[Use ACOG without API keys](https://tessarac.com/docs/acog/get-started/acog-cli).

## Verifying a release

Every archive, package, source archive and checksum file on a release has a
[Sigstore](https://www.sigstore.dev/) signature bundle (`<file>.sigstore.json`) and a
SLSA provenance attestation (`<file>.provenance.sigstore.json`), both signed by this
repository's release workflow. With [cosign](https://github.com/sigstore/cosign) 3.0 or
later (earlier versions cannot read the bundle format or the image signatures):

```bash
v=0.1.0   # the release you downloaded
id="https://github.com/Tessarac-LLC/acog-cli/.github/workflows/release.yml@refs/tags/v${v}"
cosign verify-blob "acog_${v}_SHA256SUMS" --bundle "acog_${v}_SHA256SUMS.sigstore.json" \
  --certificate-identity "$id" --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c "acog_${v}_SHA256SUMS"
cosign verify-blob-attestation "acog_${v}_linux_amd64.tar.gz" --type slsaprovenance1 \
  --bundle "acog_${v}_linux_amd64.tar.gz.provenance.sigstore.json" \
  --certificate-identity "$id" --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The container image is signed the same way and carries its own provenance:

```bash
cosign verify docker.io/tessarac/acog:${v} \
  --certificate-identity "$id" --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation docker.io/tessarac/acog:${v} --type slsaprovenance1 \
  --certificate-identity "$id" --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The provenance is produced by the release workflow on GitHub-hosted runners (SLSA
Build Level 2). The Homebrew formula pins the source archive by its SHA-256, the same
hash that is in the signed checksum file.

## Building and testing

```bash
go test -race ./...
go build ./cmd/acog
```

The tests run against an in-process fake gateway (`internal/fakegw`) that checks
what the real gateway checks: DPoP proofs and nonces, sign-in codes bound to the
device key, refresh-token rotation, replay of registered-key assertions, and copied
keys.

## Contributing

Issues and pull requests are welcome. Please open pull requests against `develop`,
include tests for the behaviour you change, and report security problems privately
as described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party
licenses are in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
