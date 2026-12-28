# Security policy

## Reporting a vulnerability

Please report security problems in `acog` privately, by email to
**security@tessarac.com**. Do not open a public issue for them.

Include what you found, how to reproduce it (the command, the input, and what you
saw), the `acog --version` output, and your operating system. We acknowledge reports
within two business days and keep you informed until the issue is resolved. When a
fix is released we credit the reporter in the release notes unless you ask us not to.

## Supported versions

Security fixes are released for the latest minor version. Upgrade with your package
manager (`brew upgrade`, `apt`, `dnf`) or download the newest release.

## What acog protects, and how

- **Sign-in** (`acog login`) happens in the terminal: a one-time code emailed to the
  user (plus a TOTP code when the account has a second factor), or, for SSO
  organizations and `--device`, the device authorization grant (RFC 8628), approved
  by the user on any device. `acog` never opens a browser or listens for a redirect.
  The gateway gives the same answer for unknown email addresses, limits wrong codes,
  and binds the sign-in to a device key generated for it (DPoP, RFC 9449), so a
  device code approved elsewhere can only be redeemed by the `acog` that started it.
  The refresh token is bound to that device key;
  both are kept in the operating system's credential store (macOS keychain, Windows
  Credential Manager, or the Linux Secret Service), or in owner-only files where no
  credential store is reachable. `acog status` shows which.
- A sign-in, a registered host key and every cached token are used only with the
  gateway they were issued by.
- **Registered host keys** (`acog enroll`) are P-256 keys in owner-only files,
  replaced automatically every day; a copied key is detected by the gateway.
- **The local proxy** (`acog proxy`) listens on the loopback interface or on a Unix
  socket readable only by you. It refuses requests without its local key, requests
  from web pages, requests addressed to any other host name, `CONNECT` and
  absolute-form requests, and paths that try to leave the gateway. It refuses to
  start if another process holds its port.
- Tokens are never written to logs or error messages, and `acog token` prints only
  the token.

Known limits: keys are software keys (not Secure Enclave or TPM); on macOS, other
programs you run can read keychain items created through `/usr/bin/security`.
Device sign-in can be abused by someone who persuades you to approve a code they
started; approve only codes your own terminal printed.

## Verifying what you install

Every release file is signed with [Sigstore](https://www.sigstore.dev/) by this
repository's release workflow and carries SLSA provenance; see "Verifying a release"
in the README.
