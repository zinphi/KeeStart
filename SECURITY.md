# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in KeeStart, please report it privately via GitHub's Security Advisory system:
1. Go to https://github.com/zinphi/KeeStart/security/advisories/new
2. Describe the vulnerability with as much detail as possible
3. We will respond within 48 hours

Do **not** open a public issue for security vulnerabilities.

## Supported Versions

| Version         | Supported            |
| --------------- | -------------------- |
| 0.1.x (current) | ✅ Active development |

## Threat Model

KeeStart protects the **master secret** that encrypts the private credential store:

**What KeeStart protects against:**
- Offline brute-force attacks on the credential store (master secret never stored plaintext)
- Physical attacker who has stolen the device's storage (TPM/SEP-bound key)
- Other user accounts on the same machine (per-user working directory, 0700/0600 permissions)
- PATH hijacking attempts (KeePassXC path validated and stored inside authenticated store)

**Residual risks (accepted, documented in-app):**
- **Same-user process can request the auth prompt** — The TPM/SEP authenticates "any process running as this user". Another process running as you could present an identical prompt and, if you approve it, obtain the unwrapped secret. This is inherent to the TPM/SEP threat model and is mitigated by the principle that you shouldn't run untrusted code as your user.
- **Post-open protection** — Once KeePassXC is opened with the credentials, it lives in KeePassXC's memory governed by KeePassXC's own auto-lock settings. KeeStart has no control after the initial handover.

## Security Properties

- **Secrets via stdin only** — Passwords are piped to KeePassXC via stdin, never passed as command-line arguments (argv is world-visible to all processes)
- **Zeroized buffers** — All password buffers use `secrecy::SecretString` and are zeroized on drop
- **CSPRNG master secret** — ≥256-bit from the OS's cryptographically secure RNG (`OsRng`)
- **Hardware-wrapped** — Master secret is sealed to the TPM/SEP; can only be unwrapped with the hardware auth prompt
- **No network, telemetry, or IPC** — KeeStart never opens network connections, never phones home, and communicates with KeePassXC only via stdin
- **Minimal dependencies** — Carefully audited crate set with `cargo audit` and `cargo deny` in CI
- **Tamper-evident store** — `store.kdbx` uses KDBX4's HMAC integrity protection; any modification makes it fail to open

## Dependency tooling note (accepted advisories)

The following `cargo audit` advisories are intentionally ignored in `.cargo/audit.toml`
with a documented rationale. They are **unmaintained-crate warnings, not known
vulnerabilities**, and each is either unreachable at KeeStart's runtime or comes from a
dependency we cannot replace:

- `RUSTSEC-2026-0192` (`ttf-parser`) — unmaintained but zero-unsafe, no known
  vulnerability; used only for Wayland client-side window decorations via
  `sctk-adwaita` 0.10 (still pinned by `egui-winit` 0.37).
- `RUSTSEC-2026-0543` (`chrono`) — unmaintained; pulled in by the `keepass` crate for KDBX
  date/time fields.
- `RUSTSEC-2026-0370` / `-0371` / `-0372` (`zvariant`, `zbus_names`, `zvariant_derive`) —
  unmaintained; reachable only through the Linux GUI's D-Bus stack (file dialogs /
  accessibility), never on the login path.

**Resolved and removed:** `RUSTSEC-2026-0194` / `-0195` (quick-xml DoS) no longer apply —
`wayland-scanner` 0.31.11 now depends on `quick-xml >= 0.41`, and the `keepass` crate moved
to `quick-xml 0.42`.

**Tracking:** once `egui` adopts `sctk-adwaita >= 0.12` (which drops `ttf-parser`), run
`cargo update` and remove that ignore; likewise re-check the others on each dependency
refresh — a stale ignore should be deleted rather than kept around.
