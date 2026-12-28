# Using acog with your tools

`acog token` prints one valid ACOG gateway token on stdout and nothing else. It
caches the token until 60 seconds before it expires, checks a cached token with the
gateway every 30 seconds, and replaces it at once if it was revoked. Every tool below
simply runs it again when it needs a token or gets a 401, so revocations and
expiries are handled without restarting anything.

Replace `https://acog.tessarac.com/gateway` with your gateway URL if you use a
different one (`acog status` shows the configured one).

## Developer laptop: sign in once

```bash
acog configure --gateway https://acog.tessarac.com/gateway --default
acog login
```

`acog login` asks for your email address and the 6-digit code we email you (and your
authenticator code, if your account has one). SSO organizations, and
`acog login --device`, print a URL and a code to approve on any device instead. Nothing
opens a browser on this machine. Your device key and refresh token are stored in the
OS keychain (macOS login keychain, Windows Credential Manager, or the Secret Service on
Linux); `acog status` shows where.

## Claude Code

In `~/.claude/settings.json` (or the project's `.claude/settings.json`):

```json
{
  "apiKeyHelper": "acog token",
  "env": {
    "ANTHROPIC_BASE_URL": "https://acog.tessarac.com/gateway",
    "CLAUDE_CODE_API_KEY_HELPER_TTL_MS": "60000"
  }
}
```

Claude Code runs the helper again every `CLAUDE_CODE_API_KEY_HELPER_TTL_MS` and on any
401/403, so a revoked token is replaced on the next request. Unset
`ANTHROPIC_API_KEY` and `ANTHROPIC_AUTH_TOKEN` so they do not take precedence.

## Anthropic SDKs

For a short job, `acog exec` sets `ANTHROPIC_BASE_URL` and `ANTHROPIC_API_KEY` (and the
OpenAI and ACOG equivalents) for the command:

```bash
acog exec -- python summarize.py      # Anthropic() reads both variables
```

The token in the environment is not refreshed while the command runs (5 to 15
minutes). For a long-running program on a laptop, run `acog proxy` and point the SDK
at it (`base_url="http://127.0.0.1:18787"`, `api_key=<the local key>`).

A backend service whose platform writes it an identity token file (for example a
Kubernetes projected service-account token) needs no `acog` at all: the Anthropic
Python SDK exchanges that token itself when these are set (the console's setup page
shows the values):

```bash
ANTHROPIC_BASE_URL=https://acog.tessarac.com/gateway
ANTHROPIC_FEDERATION_RULE_ID=fdr_…
ANTHROPIC_ORGANIZATION_ID=org_…
ANTHROPIC_IDENTITY_TOKEN_FILE=/var/run/secrets/acog/token
```

With those set, `Anthropic()` needs no API key. `acog token`, `exec` and `proxy` take
the gateway, rule and organization from the same `ANTHROPIC_*` variables (pass
`--source k8s:/var/run/secrets/acog/token` for the token), so one set serves both.

## OpenAI Python SDK

The `api_key` argument accepts a function the SDK calls before each request.

```python
import subprocess
from openai import OpenAI

def acog_token() -> str:
    return subprocess.run(["acog", "token"], check=True, capture_output=True,
                          text=True, timeout=15).stdout.strip()

client = OpenAI(base_url="https://acog.tessarac.com/gateway/v1", api_key=acog_token)
```

## OpenAI Node SDK

```js
import { execFileSync } from "node:child_process";
import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "https://acog.tessarac.com/gateway/v1",
  apiKey: async () => execFileSync("acog", ["token"], { encoding: "utf8", timeout: 15000 }).trim(),
});
```

## LangChain (Python)

```python
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4.1", base_url="https://acog.tessarac.com/gateway/v1",
                 api_key=acog_token)  # the function above
```

## Codex CLI

In `~/.codex/config.toml`:

```toml
model_provider = "acog"

[model_providers.acog]
name = "ACOG"
base_url = "https://acog.tessarac.com/gateway/v1"

[model_providers.acog.auth]
command = "acog"
args = ["token"]
timeout_ms = 15000
```

Keep `timeout_ms` at 15000: the default of 5 seconds can expire while `acog` waits for
another `acog` process that is refreshing the same sign-in.

## Tools that only take a fixed key (Cline, Continue, Cursor, Aider, Gemini CLI, Copilot BYOK)

Run the local proxy and give the tool its local key:

```bash
acog proxy --show-key      # the key to paste into the tool as its API key
acog proxy                 # listens on http://127.0.0.1:18787
```

Set the tool's base URL to `http://127.0.0.1:18787` plus the path it expects (for
OpenAI-compatible tools, `http://127.0.0.1:18787/v1`; for Anthropic-format tools,
`http://127.0.0.1:18787`). The local key never leaves your machine: the proxy checks
it, removes it, and sends the request to your gateway with a fresh ACOG token. It
refuses requests from web pages, requests addressed to any other host name, and
requests without the key, so other users and websites cannot use it. The key is
stored in your keychain and stays the same across restarts, so the tool keeps
working after a reboot.

**On a machine other people also log in to, use the Unix socket:**
`acog proxy --listen unix:$HOME/.acog-proxy.sock`. The socket is created readable by
you only. On loopback TCP every local user can open the port; the proxy refuses
anyone without the local key, and it refuses to start if another process already
holds its port (that process would receive your prompts and the key). If you see
"not starting: cannot listen on …", pick another port or the socket with `--listen`.
If you suspect the key reached someone else, run `acog proxy --rotate-key` and update
your tools.

In a Kubernetes pod the sidecar shares only the pod's network namespace, so loopback
TCP is fine there.

To start it at login, run `acog proxy` from a launchd agent (macOS), a systemd user
unit (Linux) or a scheduled task (Windows).

## CI

The console's setup snippets print the rule and organization as flags:
`acog token --source github-actions --rule fdr_… --org org_…`. Environment variables
work too, including the Anthropic SDK's `ANTHROPIC_FEDERATION_RULE_ID`,
`ANTHROPIC_ORGANIZATION_ID` and `ANTHROPIC_BASE_URL`.

GitHub Actions (the job needs `permissions: id-token: write`):

```yaml
- run: echo "ACOG_API_KEY=$(acog token --source github-actions)" >> "$GITHUB_ENV"
  env:
    ACOG_GATEWAY_URL: https://acog.tessarac.com/gateway
    ACOG_ORGANIZATION_ID: org_…
    ACOG_FEDERATION_RULE_ID: fdr_…
```

GitLab CI:

```yaml
job:
  id_tokens:
    ACOG_ID_TOKEN:
      aud: https://acog.tessarac.com/gateway/o/org_…
  script:
    - acog exec --source gitlab:ACOG_ID_TOKEN -- ./run-evals.sh
```

## Kubernetes sidecar

Project a service-account token with the ACOG audience and run the proxy beside the
app. Put the local key in a Secret and mount it with `defaultMode: 0440` and the
pod's `fsGroup`. On Linux the proxy accepts a key file that root owns, whose group is
one of the proxy's groups, that the group cannot write and that others cannot read,
which is how Kubernetes mounts a Secret with `fsGroup` (through a symlink). Every
container in the pod that runs with that group can read the key, which is what the
app needs. A file you own must be `0600`. Without `defaultMode`, Kubernetes mounts
the Secret world-readable (`0644`) and the proxy refuses it.

```yaml
spec:
  securityContext:
    runAsNonRoot: true
    fsGroup: 65532
  volumes:
    - name: acog-token
      projected:
        sources:
          - serviceAccountToken:
              audience: https://acog.tessarac.com/gateway/o/org_…
              expirationSeconds: 3600
              path: token
    - name: acog-local-key
      secret:
        secretName: acog-local-key        # key: local-key (32+ random characters)
        defaultMode: 0440
  containers:
    - name: acog
      image: docker.io/tessarac/acog:<version>
      args: ["proxy", "--source", "k8s:/var/run/secrets/acog/token",
             "--local-key-file", "/etc/acog/local-key",
             "--rule", "fdr_…", "--org", "org_…",
             "--gateway", "https://acog.tessarac.com/gateway"]
      volumeMounts:
        - {name: acog-token, mountPath: /var/run/secrets/acog, readOnly: true}
        - {name: acog-local-key, mountPath: /etc/acog, readOnly: true}
```

The app container uses `http://127.0.0.1:18787` with the same Secret value as its API
key. Inside a pod, loopback TCP is private to the pod.

To make the app wait until the proxy is listening, run it as a native sidecar
(an `initContainers` entry with `restartPolicy: Always`) with a startup probe. The
proxy listens on 127.0.0.1, which a kubelet TCP probe cannot reach, so the probe runs
`acog proxy --check` in the container; it exits 0 once the address accepts
connections and sends nothing:

```yaml
      startupProbe:
        exec:
          command: ["/usr/local/bin/acog", "proxy", "--check"]
        periodSeconds: 1
        failureThreshold: 30
```

## Hosts with no platform identity (on-prem VMs)

An admin creates a one-time enrolment code in the console. On the host:

```bash
acog configure --gateway https://acog.tessarac.com/gateway --default
acog enroll --code -          # paste the code, then Enter
acog token                    # signs with the host key
```

The host key is a P-256 key in an owner-only file and is replaced automatically every
day. If the host is cloned (for example from a VM snapshot), the gateway notices when
both copies use the key and stops accepting it; enrol the host again with a new code.
