# acog

`acog` gets short-lived ACOG gateway tokens without a stored API key, from one of:

- your **sign-in** (`acog login`, for developer laptops);
- your platform's **workload identity**: GitHub Actions, GitLab CI, Kubernetes,
  GCP, Azure, AWS (`acog token --source …`);
- a **registered host key** for machines with no platform identity
  (`acog enroll`).

Tokens live 5 to 15 minutes and are replaced automatically. Static `acog_` API keys
keep working; `acog` is an alternative to them.

| Command | Use |
|---|---|
| `acog configure` | create or update a profile (gateway URL, organization, rule, default source) |
| `acog login` / `logout` | browser sign-in; the refresh token is bound to a device key in the OS keychain |
| `acog token [--source …]` | print a valid token (for `apiKeyHelper`, Codex `auth.command`, SDK callables) |
| `acog exec -- <cmd>` | run a short job with the gateway URL and a token in its environment |
| `acog proxy` | loopback proxy for tools that only take a fixed key, and pod sidecars |
| `acog enroll --code -` | register this host's key; `--rollover` rolls it now |
| `acog status` | show the profile, where secrets are stored, and enrolment state |

Sources: `signin` (default), `registered`, `github-actions`, `gitlab:<VAR>`,
`k8s:<path>`, `gcp`, `azure`, `aws`, `file:<path>`, `env:<VAR>`.

Recipes for Claude Code, the OpenAI SDKs, LangChain, Codex, the proxy, CI and
Kubernetes: [docs/recipes.md](docs/recipes.md).

## Configuration

`token`, `exec`, `proxy`, `login`, `logout`, `enroll` and `status` take `--gateway`,
`--org` and `--rule`. Each value is taken from, highest first: the flag, the `ACOG_*`
variable below, the profile, then the Anthropic SDK's own variable
(`ANTHROPIC_BASE_URL` with any trailing `/anthropic` removed, `ANTHROPIC_ORGANIZATION_ID`,
`ANTHROPIC_FEDERATION_RULE_ID`), so one set of variables serves the SDK and `acog`.
`ANTHROPIC_BASE_URL` is ignored when it points at Anthropic's own API.

Profiles live in the user config directory (`~/Library/Application Support/acog` on
macOS, `~/.config/acog` on Linux, `%AppData%\acog` on Windows), mode 0600. Every field
can be set from the environment instead, which is how CI uses it:

| Variable | Meaning |
|---|---|
| `ACOG_PROFILE` | profile name |
| `ACOG_GATEWAY_URL` | gateway base URL (default `https://acog.tessarac.com/gateway`) |
| `ACOG_ORGANIZATION_ID`, `ACOG_FEDERATION_RULE_ID` | the federation rule to exchange against |
| `ACOG_AUDIENCE` | audience to request from the platform (default `https://<host>/gateway/o/<org>`) |
| `ACOG_SOURCE` | default token source |
| `ACOG_SECRET_STORE` | `auto` (default), `keychain` or `file` |
| `ACOG_CONFIG_DIR`, `ACOG_STATE_DIR` | override the config and cache directories |

## Key storage

| Secret | Where |
|---|---|
| sign-in refresh token and DPoP device key | OS keychain: macOS login keychain, Windows Credential Manager, or the Secret Service on Linux. Where no keychain is reachable (a headless Linux host), owner-only files, and `acog status` says so. |
| proxy local key | same as above, or `--local-key-file` for sidecars |
| registered host key | owner-only file under the config directory, rolled daily |
| cached access tokens | owner-only files under the cache directory, valid at most 15 minutes |

The keys are software P-256 keys. Secure Enclave and TPM storage are not used: a
Secure Enclave key needs a code-signed macOS binary with a keychain entitlement, and
TPM access needs platform code this project cannot test in CI. The console shows the
storage kind the helper reported at sign-in.

## Verifying a release

Every release file has a cosign signature bundle (`<file>.sigstore.json`) and a SLSA
v1 provenance attestation (`<file>.provenance.sigstore.json`), both signed keylessly
by this repository's release workflow:

```bash
v=0.1.0
cosign verify-blob acog_${v}_SHA256SUMS \
  --bundle acog_${v}_SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Tessarac-LLC/acog-cli/.github/workflows/ci.yml@refs/tags/v${v}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c acog_${v}_SHA256SUMS
cosign verify-blob-attestation acog_${v}_linux_amd64.tar.gz \
  --bundle acog_${v}_linux_amd64.tar.gz.provenance.sigstore.json --type slsaprovenance1 \
  --certificate-identity "https://github.com/Tessarac-LLC/acog-cli/.github/workflows/ci.yml@refs/tags/v${v}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The provenance is generated and signed by this repository's own release job on
Tessarac's runners (SLSA Build Level 2: signed, tied to the workflow run). It is not
produced by an isolated provenance service, so it does not claim Build Level 3.

The macOS binaries are not notarized; the Homebrew cask removes the quarantine flag
from the binary it has just checked against the cask's SHA-256.

## Development

```bash
GOWORK=off go test -race ./...
```

Tests run against an in-process fake of the gateway (`internal/fakegw`) that checks
what the real one must check: DPoP proofs and nonces, PKCE, refresh-token rotation
with the lost-response rule, strict replay for registered keys, and clone detection.

Branches: work on a feature branch, pull request into `develop`; `develop` is promoted
to `main` by pull request. Tags `vX.Y.Z-rc.N` publish a pre-release (no Homebrew
update, no container image); tags `vX.Y.Z` publish a release.
