# Troubleshooting

Every message `acog` prints, what it means, and what to do. Errors are printed on
standard error, prefixed with `acog:`; `acog token` prints nothing on standard output
when it fails and exits non-zero. Run `acog status` first: it shows the profile, the
gateway, where credentials are stored, and whether you are signed in or enrolled.

Text in angle brackets (`<…>`) stands for a value in the real message.

## Signing in (`acog login`)

| Message | Meaning and fix |
|---|---|
| `Email:` | Type the email address of your ACOG account. Pass `--email you@example.com` to skip the question. |
| `"<text>" is not an email address.` | What you typed has no `@` or contains spaces. Type the address again. |
| `no valid email address given` | Three answers in a row were not email addresses. Run `acog login --email you@example.com`. |
| `If <email> has an ACOG account, a 6-digit sign-in code is on its way (valid <n> minutes).` | Check that inbox (and its spam folder). On the hosted service the email comes from `no-reply@tessarac.com`; if your mail filter holds it, add that address to your allowed senders. The message is the same whether or not the address has an account, so that nobody can use `acog` to find out who has one. If no email arrives, check the address and your organization's sign-in method: SSO organizations do not use email codes (see "SSO" below). After 3 codes in 10 minutes or 10 in a day, no new email is sent; the most recent code you received still works, so type that one. Each new email replaces the code in the one before it: always type the code from the newest email. |
| `Code from the email:` | Type the 6-digit code from the email. Spaces and dashes are ignored. |
| `The code is the 6 digits in the email.` | What you typed was not a code. Type the 6 digits. |
| `That code is wrong or has expired. If you got more than one email, use the code in the newest one.` | Type the code again. Each new email replaces the code in the one before it, so only the newest code works. Codes last 10 minutes. |
| `too many wrong codes: run `acog login` again for a new code` | Five codes were refused (emailed and authenticator codes count together), so this sign-in attempt has ended. Run `acog login` again; a new code is emailed (or, past the sending limit above, the most recent code still works). |
| `Email sign-in is paused for this address; run `acog login --device`` | Too many wrong codes were typed for this address across several sign-ins (20 in a day), so the gateway has stopped accepting email codes for it for now. This protects the account from someone guessing codes. Use `acog login --device`, which signs in on a web page instead. If you did not type those codes yourself, tell your ACOG administrator. |
| `The sign-in service is busy; trying again in <n> seconds...` | The gateway could not check your code just now (its identity service is unavailable or busy, or many sign-ins for your address are in progress). Nothing is wrong with the code: `acog` sends the same code again after the wait, waiting longer each time and never less often than every 5 seconds, so it does not use up the gateway's allowance for your network. Leave it running. |
| `That code is wrong or has expired, or was used up while the service was busy. …` | Shown instead of the usual wrong-code message after a busy wait. Rarely, the gateway checks a code but fails to record it; a code works only once, so it cannot be used again. If you typed it correctly, press Ctrl-C and run `acog login` again: a new code is emailed. This costs at most one of your attempts. |
| `the sign-in service is busy; try again in a minute, or run `acog login --device`` | The gateway stayed busy for about two minutes. Run `acog login` again in a minute and type the code from the newest email (the new attempt may email a new code, which replaces the old one). `acog login --device` signs in on a web page instead. |
| `Code from your authenticator app:` | Your account has a second factor. Type the current 6-digit code from your authenticator app. |
| `The authenticator code is 6 digits.` | What you typed was not an authenticator code. |
| `That authenticator code was not accepted.` | The code was wrong or had already rolled over. Check that your device's clock is correct, then type the current code. |
| `no code entered: run `acog login` again` | Five answers in a row were not codes. |
| `Your account belongs to more than one organization:` followed by a numbered list and `Organization [1-<n>]:` | Type the number (or the `org_…` id) of the organization to use the gateway with. Organizations listed without a number cannot be used here; the reason follows the name. Pass `--org org_…` (or set it in the profile) to skip the question. |
| `Type a number from the list.` | The answer was not one of the numbers shown. |
| `no organization chosen` | Three answers in a row did not pick an organization. |
| `Organization <org_…> is not one you can sign in to here.` | The organization from `--org`, `ACOG_ORGANIZATION_ID`, the profile or `ANTHROPIC_ORGANIZATION_ID` is not one of yours, or does not allow gateway access. Pick one from the list that follows. |
| `none of your organizations allows gateway access: <name> (<org_…>): <reason>; …` | Your account exists, but no organization lets it use the gateway. An administrator of that organization can grant access; the reason says what is missing. |
| `your account belongs to no organization with gateway access` | Ask an administrator to invite you to an organization. |
| `Your account finishes signing in on a web page (for example, your organization uses SSO). Continuing with device sign-in.` | Something the terminal cannot do safely is needed: your organization signs in through its own identity provider or does not allow email codes, your account must first set up a second factor, or its second factor is not an authenticator app. `acog` continues with device sign-in (below), where the page handles it. |
| `This gateway signs in on a web page. Continuing with device sign-in.` | This gateway has no email sign-in (for example, a self-hosted installation). `acog` continues with device sign-in. |
| `To sign in, open this page on any device (a phone is fine): <url> and enter the code: <code>` | Open the URL in a browser on any device, sign in there as you would to the ACOG console, check the details the page shows (the organization, and the time the code was issued), and approve. `acog` never opens a browser itself, so this works over SSH and on headless machines. |
| `Or open <url>` | The same page with the code already filled in. |
| `Only approve this code on the page if you started this sign-in yourself.` | Someone who sends you a code and asks you to approve it is trying to sign in as you. Approve only a code your own terminal printed. |
| `Waiting for approval (the code expires in <n> minutes)...` | `acog` checks every few seconds until you approve, deny or the code expires. Press Ctrl-C to stop. |
| `the sign-in was not approved: it was denied on the approval page, or …` | Someone chose Deny on the page, or the approval page's sign-in step finished as a different person or in a different organization than the one picked (with more than one organization, sign in to the one you picked). Any reason the gateway gave is shown in brackets. Run `acog login` again. |
| `the code expired before it was approved: run `acog login` again` | Device codes last 10 minutes. |
| `no answer on standard input: run `acog login` in a terminal, or pass --email and type the code when asked (or use --device)` | `acog login` asks questions, but its standard input was closed (for example, it ran from a script). Run it in a terminal, or use `acog login --device`, which asks nothing. Machines that run without a person should not sign in as one: use workload identity (`--source github-actions`, `k8s:…`, …) or `acog enroll`. |
| `could not start sign-in: gateway answered 429 … (retry after <n>s)` | Too many sign-in requests from your address or for that email. Wait the time shown. |
| `could not start sign-in: …`, `could not start device sign-in: …`, `sign-in failed: …`, `device sign-in failed: …` | The gateway refused or could not be reached; the rest of the message says why (see "Gateway answers" below). |
| `Signed in (profile "<name>"). Device key and refresh token stored in: <location>` | Done. `<location>` is your OS credential store, or owner-only files if none is reachable. |
| `could not cache the first token: <error>` | The sign-in worked, but the first token could not be written to the cache directory. The next `acog token` gets a new one; check that the cache directory (`ACOG_STATE_DIR`) is writable. |
| `store device key in <location>: …`, `store refresh token in <location>: …`, `store sign-in gateway in <location>: …`, `clear sign-in gateway in <location>: …` | The credential store refused to save the sign-in, so `acog` ended it at the gateway and left you signed out. Unlock or repair the keychain (or use `--secret-store file`), then run `acog login` again. |
| `delete the old sign-in's fallback token: …` | A previous sign-in left a fallback file that could not be deleted. Delete the file named in the message, then sign in again. |

## Signing out (`acog logout`)

| Message | Meaning and fix |
|---|---|
| `Signed out on this machine: the local credentials are deleted and the gateway was asked to end the sign-in.` | Done. The gateway accepted the request, and for this machine's own credentials it ends the sign-in: the refresh token and any access token from it stop working everywhere. (The gateway gives the same answer to a token it does not know, so the CLI does not claim more than that.) |
| `Local credentials deleted. The gateway could not be told; the sign-in ends when its refresh token expires.` | The gateway could not be reached. Nothing is left on this machine. |
| `delete <item> from <location>: …`, `delete the fallback refresh token: …` | A local item could not be deleted. Delete it with your keychain tool, or delete the file named. |

## Getting tokens (`acog token`, `acog exec`, `acog proxy`)

| Message | Meaning and fix |
|---|---|
| `not signed in: run `acog login`` | The profile uses your sign-in, and there is none. |
| `… your sign-in has ended; run `acog login`` | The gateway ended the sign-in: you signed out with another copy of these credentials, an administrator ended it, it expired, or an old refresh token was used again (which ends the sign-in to protect you). |
| `… the gateway refused this device's proof; check that the system clock is correct, then run `acog login` if it persists` | Requests are signed with your device key and a timestamp, so a wrong system clock makes the gateway refuse them. |
| `profile "<name>" is signed in to <gateway>, not <other>; run `acog login --gateway <other>` (or use another --profile) to sign in there` | A sign-in is only used with the gateway that issued it. Use the gateway you signed in to, or sign in to the other one under another profile. |
| `not enough time left to refresh the sign-in safely; retry` | The command's deadline was nearly over. Run it again. |
| `could not store the rotated refresh token in <location> (…); kept it in the owner-only file <file> until the keychain works again` | The keychain refused a write; the sign-in continues from the file. Fix the keychain when you can. |
| `could not store the rotated refresh token anywhere (…); your sign-in will end at the next refresh by any other acog process: fix the keychain and run `acog login`` | Neither the keychain nor the fallback file could be written. |
| `could not remove or update <file> (…); delete it by hand, then run `acog login` if refreshes fail` and `could not remove <file> (…); kept it current instead` | A fallback refresh-token file could not be deleted. Delete it by hand. |
| `read device key from <location>: …`, `read refresh token from <location>: …`, `read sign-in gateway from <location>: …` | The credential store could not be read. Unlock it, or run `acog login` again. |
| `this source needs the organization and federation rule ids: --org … --rule … (…)` and `federation rule id and organization id are required (…)` | Workload sources exchange a platform token against a federation rule. Pass `--org` and `--rule`, set `ACOG_ORGANIZATION_ID` and `ACOG_FEDERATION_RULE_ID`, or save them with `acog configure`. |
| `… (the gateway refused the <source> token for rule <fdr_…>: check the rule's issuer, audience and pins)` | The platform token does not match the rule. The rule's activity log in the console shows the reason (`audience`, `subject`, `condition`, …). |
| `no token source: pass --source or set one in the profile (acog configure)` | The profile has no default source and none was given. |
| `unknown source "<name>" (github-actions, gitlab:<VAR>, k8s:<path>, gcp, azure, aws, file:<path>, env:<VAR>, signin, registered)` | Use one of the listed sources. |
| `--source <name>:<VAR> needs an environment variable name`, `--source file:<path> needs a path` | Add the variable name or path after the colon. |
| `environment variable <VAR> is empty` | The variable that should hold the platform token is empty. For GitLab, define it under `id_tokens:`. |
| `read token file: …` | The token file is missing or unreadable (for Kubernetes, check the projected volume). |
| `the token source returned an empty token`, `the token source did not return a compact JWT`, `the token source returned <n> bytes; the gateway accepts at most <max>` | The platform did not supply a usable identity token. |
| `GitHub Actions OIDC is not available: the job needs `permissions: id-token: write`` | Add `id-token: write` to the job's permissions. |
| `ACTIONS_ID_TOKEN_REQUEST_URL is not a URL` | The runner environment is damaged; rerun the job. |
| `no audience configured (set the profile's audience or ACOG_AUDIENCE)` | Set the audience the rule expects, normally `https://<host>/gateway/o/<org_…>`. |
| `no audience configured: Azure rules use your app registration's application ID URI as the audience` | For Azure, set the audience to the application ID URI. |
| `refusing to fetch an identity token from <host> over <scheme>`, `identity token request: …`, `identity token request answered <status>`, `identity token response is not JSON` | The cloud's metadata service did not answer as expected. Check that the workload runs with an identity attached. |
| `no AWS region configured (set AWS_REGION): …`, `load AWS configuration: …`, `STS GetWebIdentityToken (is IAM outbound identity federation enabled for the account?): …`, `STS GetWebIdentityToken returned no token` | For `--source aws`, set `AWS_REGION` and enable IAM outbound identity federation in the account. |
| `token request failed (<error>); retrying in <time>` | A temporary failure; `acog` retries within its deadline. |
| `cached token was revoked; exchanging again` | The gateway said the cached token was revoked; `acog` gets a new one. |
| `could not write the token cache: …` | Tokens still work but are fetched every time. Check the cache directory. |
| `timed out waiting for this process's own token refresh; retry`, `another acog process is refreshing this profile's token and none is cached yet; retry`, `timed out waiting for the profile lock` | Another `acog` was refreshing the same profile. Run the command again. In Codex, keep `timeout_ms` at 15000. |
| `profile "<name>" is busy (another acog process holds its lock): …` | Another `acog` is signing in or enrolling with this profile. Wait for it to finish. |

## The local proxy (`acog proxy`)

| Message | Meaning and fix |
|---|---|
| `created the proxy's local key in <location>` | The first run created the key the proxy checks. See it with `acog proxy --show-key`. |
| `proxy for <gateway> listening on <address>` | Running. |
| `not starting: cannot listen on <address> (…). Another process may hold that port. Choose another port, or a Unix socket, with --listen (…)` | Something else holds the port. The proxy never falls back to another port, because whatever holds the port would receive your prompts and key. |
| `listen address "<spec>": the proxy binds only a loopback IP (127.0.0.1 or ::1)` | The proxy is not a network service. Use a loopback address or `unix:<path>`. |
| `unix: needs a socket path`, `<path> exists and is not a socket; refusing to replace it`, `<path> is in use by another process`, `socket <path> is not 0600` | Fix the socket path given to `--listen unix:…`. |
| `proxy not accepting on <address>: …` | `--check` found nothing listening (the container startup probe keeps waiting). |
| `--rotate-key changes the key in the keychain; with --local-key-file, replace the file instead` | With a key file, replace the file's content. |
| `new local key stored; update every client that uses the proxy` | Paste the new key into each tool. |
| `read the proxy's local key from <location>: …`, `store the proxy's local key in <location>: …` | The credential store could not be read or written. |
| `<file> is larger than …`, `<file> holds fewer than 32 characters; …`, `<file> does not hold a key: …` | The key file must hold one line of 32 or more printable characters. |
| `<file> has mode <mode>: …`, `<file> (mode <mode>) is owned by uid <n>, not by this user …`, `<file> is not a regular file …`, `cannot read the owner of <file>` | The key file's permissions would let another user read or change it. Use `chmod 600` on a file you own, or mount the Kubernetes Secret with `defaultMode: 0440` and the pod's `fsGroup`. |
| `refused <status> <method> <path>: <reason>` | A request to the proxy was refused, and why: no or wrong local key (401), a web page (403, `Origin` header), another host name (403), `CONNECT` (405), an absolute-form or malformed request, or a path outside the gateway (400). |
| `gateway answered token_revoked; getting a new token and retrying once` | Expected after a revocation; the request is retried with a fresh token. |
| `upstream error: …` | The gateway could not be reached or a token could not be obtained; the client receives an error. |

## Host enrolment (`acog enroll`)

| Message | Meaning and fix |
|---|---|
| `an enrolment code is required (--code - to read it from stdin)` | Pass `--code -` and paste the code, or set `ACOG_ENROLLMENT_CODE`. |
| `warning: a code on the command line is visible to other users of this host; …` | Prefer `--code -`. |
| `no enrolment code on stdin`, `read the enrolment code: …` | Paste the code when asked and press Enter. |
| `that is not an ACOG enrolment code (acog_enr_…)`, `enrolment code is damaged or incomplete; copy it again from the console`, `enrolment code names no federation rule`, `enrolment code is damaged` | Copy the whole code from the console again. |
| `… the code is unknown, used, expired or cancelled; ask an admin for a new one` | Codes work once and expire. |
| `this host is already enrolled for profile "<name>"; …` | Use another `--profile`, or have an admin quarantine the old lineage, delete the directory named, and enrol again. |
| `profile "<name>" uses --source <source>; enrol with its own profile …`, `profile "<name>" holds a sign-in; enrol with its own profile …`, `cannot check whether profile "<name>" holds a sign-in …` | A host key and a personal sign-in never share a profile. Use `--profile host`. |
| `Enrolled with <gateway>: lineage <lin_…> of rule <fdr_…>. Host key stored as an owner-only file in <dir>; it rolls every <interval>.` | Done. Use `acog token --source registered`. |
| `enrolled, but could not save the profile: …` | The key is registered; fix the config directory, then run `acog configure --source registered`. |
| `this host is not enrolled for the profile: run `acog enroll --code …`` | Enrol first, or use the profile you enrolled with. |
| `this host is enrolled with <gateway>, not <other>; …` | Use the gateway you enrolled with. |
| `… the host key was refused; if an admin quarantined this lineage (for example after a VM clone), re-enrol with a new code` | The gateway stopped accepting this host's key. Ask an admin for a new code. |
| `rolled the host key (new key <kid>…)` | The daily key rollover happened. |
| `key rollover did not complete (…); using the current key`, `the gateway already holds the pending key; promoting it` | A rollover was interrupted; `acog` recovers on the next run. |
| `gateway registered a different key than the one sent`, `gateway enrolled the host under a different rule than the code names`, `gateway enrolment answer has an invalid <field>`, `gateway enrolment answer has an invalid audience`, `gateway enrol response …`, `gateway rollover response is not JSON` | The gateway's answer did not match the request, so `acog` refused it. Report it with `acog --version`. |
| `read host key: …`, `read pending key: …`, `promote pending key: …`, `registered-key state: …` | The files in the host-key directory are unreadable or damaged. |

## Configuration and storage

| Message | Meaning and fix |
|---|---|
| `profile "<name>" saved` | `acog configure` wrote the profile. |
| `invalid profile name "<name>" (from <where>): use …` | Profile names use lower-case letters, digits, `.`, `_` and `-`, do not end in `.`, and are not a Windows device name such as `nul` or `con`. |
| `gateway URL "<url>" must use https`, `… must be a plain https://host[/path] URL`, `… must not contain '..'`, `gateway URL: …` | Use your gateway's https URL, for example `https://acog.tessarac.com/gateway`. |
| `no user config directory: … (set ACOG_CONFIG_DIR)`, `no user cache directory: … (set ACOG_STATE_DIR)` | Set the variable to a directory you own. |
| `<file> has permissions <mode>; it must be readable by its owner only (chmod 600)`, `tighten <dir>: …` | A config or credential file is readable by others. Run `chmod 600` on it. |
| `OS keychain unavailable: …` | No credential store is reachable (for example over SSH on Linux without a Secret Service). Use `--secret-store file` or `ACOG_SECRET_STORE=file` to keep secrets in owner-only files. |
| `…; this machine's acog secrets are in the OS keychain (recorded in <file>), which this session cannot reach. …` | Earlier runs stored secrets in the keychain. Run from a session that can reach it, or use `--secret-store file` for a separate file store. |
| `unknown secret store "<mode>" (auto, keychain, file)` | Use one of those values. |
| `invalid secret item name "<name>"` | Internal; report it with `acog --version`. |

## Gateway answers

Errors that come from the gateway read `gateway answered <status> <code>: <description>`.

| Code | Meaning |
|---|---|
| `invalid_grant` | The code, token or assertion was refused (see the description). |
| `invalid_dpop_proof`, `use_dpop_nonce` | The device-key signature was refused. `acog` retries a nonce request by itself; persistent errors usually mean a wrong clock. |
| `slow_down` (429) | Too many requests; wait the time shown. |
| `temporarily_unavailable`, any 5xx | The gateway is briefly unavailable; `acog token` retries within its deadline. |
| `gateway request failed: …` | No complete answer: DNS, TLS, a firewall, or a proxy between you and the gateway. |
| `gateway response too large`, `gateway token response is not JSON`, `… has no ACOG access token`, `… has token_type …`, `… has expires_in …`, `gateway sign-in response has no refresh token`, `gateway refresh response has no rotated refresh token`, `gateway sign-in answer has no login id`, `gateway device sign-in answer is incomplete`, `gateway device sign-in answer has no usable verification URL` | The answer did not look like the gateway's, so `acog` refused it. Check `--gateway` (it must be your ACOG gateway, not a provider's API), then report it with `acog --version`. |
| `jose: …` | A stored key or a signature could not be read. For a sign-in, run `acog login` again; for a host key, enrol again. |
