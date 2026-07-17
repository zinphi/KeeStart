# KeeStart — Copilot / AI working instructions

KeeStart sets up passwordless-at-login opening of KeePassXC databases via KeePassXC's
native **AutoOpen** feature, with the AutoOpen database's master password protected by the
platform's hardware-backed, anti-hammering authentication. **`plan.md` in the repo root is
the single source of truth** — read it before proposing changes and keep it in sync.

## What this project is
- Cross-platform (Windows, Linux, macOS) Rust tool.
- Ships as **two binaries + one library** (Cargo workspace):
  - `keestart-core` (lib) — kdbx, protector, pwgen, secret, config, store, autostart, handover.
  - `keestart-open` (bin) — the **login launcher**. GUI-less, minimal deps. Runs once at
    login and exits. This is the security-critical, frequently-run path.
  - `keestart` (bin) — the GUI/management app (egui/eframe). The only binary that writes config.

## Core dataflow (must stay linear & one-directional)
`autostart → keestart-open (no args) → load working dir (sealed blob + AutoOpen DB) →
[Protector auth prompt] → unwrap secret → open AutoOpen DB in-process (keepass) → read the
trusted keepassxc path from the settings entry → filter entries by IfDevice==hostname → for
each main DB spawn <keepassxc-abs> --pw-stdin --keyfile <kf> <maindb> and pipe its password →
zeroize → exit`

No IPC, no sockets, no network, no telemetry, no plugin/dynamic loading.

## Working directory & data model
KeeStart owns a standard NON-roaming per-OS working dir (Windows `%LOCALAPPDATA%\KeeStart`,
macOS `~/Library/Application Support/KeeStart`, Linux `~/.local/share/keestart`; resolved via
`directories`, with a `KEESTART_HOME` override for tests only). It holds ONE auto-managed
AutoOpen DB (`autoopen.kdbx`) and the Protector-wrapped (sealed) secret blob — NO config file.
Settings (validated keepassxc absolute path, schema version) live INSIDE the AutoOpen DB as a
reserved entry outside the `AutoOpen` group (integrity-protected by the KDBX HMAC); autostart
status is queried from the OS. The user never chooses the AutoOpen DB path. Multi-DB = multiple
entries in the one AutoOpen DB + per-entry `IfDevice`. Only `keestart` (GUI) writes the working
dir; `keestart-open` only reads it. Perms: dir 0700, files 0600 (Unix) / restrictive per-user
ACL (Windows).

## Entry & launch model
- AutoOpen-group entries store ABSOLUTE main-DB and keyfile paths and support all shapes:
  password-only, keyfile-only, or both (add `--keyfile` / pipe password only when present).
  CR/hardware-protected main DBs are unsupported — detect and warn at Add time.
- Isolate the keepassxc launch in a `keepassxc` module (resolve validated absolute path +
  spawn with `--pw-stdin`). KeePassXC is single-instance: ensure the instance is READY before
  firing subsequent opens (cold-start race); a per-entry failure must not abort the rest.
- `keestart-open` fails quietly at login but LOGs (redacted); the GUI shows last-run status.
- AutoOpen DB KDF cost can be LOW (the master password is full-entropy), keeping login fast.
- Keep the login path minimal: KDBX-write and autostart-register live behind Cargo features
  used only by the `keestart` GUI binary.

## Security rules (non-negotiable)
- **Secrets via stdin only** to keepassxc — NEVER as command-line args (argv is world-visible).
- **Never log secrets.** Wrap secrets in `secrecy::Secret`; `zeroize` all password buffers.
- The AutoOpen master password is CSPRNG (`OsRng`, ≥256-bit), stored ONLY as a
  Protector-wrapped blob in a 0600 file. No plaintext, no silent fallback.
- **Mandatory hardware-throttled auth** to unwrap: Windows Hello / macOS Touch ID·passcode /
  Linux TPM2+PIN. If no usable TPM 2.0 / Secure Enclave is present, **refuse** to enable
  auto-open — do not add a software-KDF or no-prompt fallback.
- Invoke `keepassxc` by a **validated absolute path** stored INSIDE the authenticated AutoOpen
  DB (tamper-evident), not a plaintext config. Never rely on `PATH`.
- `keestart-open` only **reads** the working dir (sealed blob + AutoOpen DB); both are
  tamper-evident. Still validate entry-provided paths and fail closed.
- Verify the user-supplied main-DB credentials actually open the main DB before storing.
- Keep the dependency set small and pinned; gate CI with `cargo audit` + `cargo deny`.

## Rust coding style
- **Edition 2021+.** `#![forbid(unsafe_code)]` at each crate root where feasible; platform
  crypto/FFI that needs `unsafe` is isolated in a small module with a `// SAFETY:` comment on
  every `unsafe` block explaining the upheld invariants.
- **Formatting/lints:** `rustfmt` (default config); `cargo clippy` must pass with `-D warnings`.
  Prefer clippy's suggestions; don't `#[allow(...)]` without a one-line justification.
- **Docs:** `#![warn(missing_docs)]` on `keestart-core`'s public API. Every public item gets a
  `///` doc comment; every module a `//!` header stating its single responsibility. Document
  fallible fns with `# Errors`, panicking ones with `# Panics`, `unsafe` ones with `# Safety`,
  and add a short `# Examples` for non-obvious public APIs.
- **Comments explain WHY, not WHAT.** No comments restating the code, no commented-out code, no
  dead code. Keep comments in sync with the code. `// TODO(name):` / `// FIXME:` sparingly and
  actionably.
- **Structure:** small, single-responsibility functions (aim < ~40 lines); one responsibility
  per module; keep the public surface minimal — default to private, expose `pub(crate)`/`pub`
  deliberately. Split large files by concern.
- **Types over primitives:** newtypes (e.g. `KeepassxcPath`, `Hostname`) instead of bare
  `String`/`PathBuf` where meaning matters; make illegal states unrepresentable with enums;
  prefer `enum` state machines over boolean soup.
- **Errors:** `thiserror` enums in `keestart-core`; `anyhow` only at binary boundaries. Use `?`
  and add context. NEVER `unwrap()`/`expect()`/`panic!`/`unreachable!` on runtime paths
  (allowed in tests and truly-impossible cases with a justifying message).
- **Ownership:** accept `&str`/`&Path`/`&[T]` in params, return owned; avoid gratuitous
  `.clone()`; minimize `mut` and interior mutability; prefer iterators/combinators over manual
  index loops when it reads clearly.
- **Naming:** follow the Rust API Guidelines (snake_case fns/vars, UpperCamelCase types,
  SCREAMING_SNAKE consts; `as_/to_/into_` conversions; getters without `get_`).
- **Secrets:** wrap in `secrecy::Secret`; `zeroize` buffers on drop; never put secrets in
  `Debug`/`Display`/logs. Secrets reach keepassxc via stdin only, never argv.
- **Platform code** behind `cfg(target_os = ...)` inside `protector`/`autostart`; one
  cross-platform trait with per-OS impls; no platform types leaking into the public API.
- **Tests:** `#[cfg(test)] mod tests` next to code for units; `tests/` for integration; use
  `tempfile` for fs; deterministic and offline (no network). Cover kdbx CRUD, pwgen entropy,
  config/workdir perms. Protector round-trips are manual/hardware-gated (`#[ignore]`).
- **Dependencies:** minimal, well-maintained, pinned; prefer std; justify any new crate; use
  `cargo add` (don't hand-edit versions blindly); keep transitive trees small (especially for
  `keestart-open`). CI runs `cargo audit` + `cargo deny`.

## AI development workflow rules
- **Read `plan.md` first**, follow its architecture/security decisions, and keep it in sync. Do
  not silently diverge — if a change touches architecture, security, dependencies, or how
  secrets flow, call it out and update `plan.md`.
- **Minimal, focused diffs.** Change only what the task needs. Don't refactor, rename, or
  reformat unrelated code; don't add unrequested features.
- **Don't touch code you didn't change** with new comments/docstrings/annotations.
- **Never invent APIs or crates.** Verify a crate/function exists (and is maintained) before
  using it; don't guess versions or feature flags.
- **After every change run** `cargo fmt`, `cargo clippy -- -D warnings`, `cargo test`, and
  `cargo build` (whole workspace); fix what you broke. Don't weaken lints/tests or use
  `--no-verify` to get green.
- **Never** hardcode secrets/paths, log secrets, put secrets in argv, add network/telemetry,
  spawn background processes, or relax a security rule just to compile. If a requirement seems
  to force that, stop and flag it.
- **Validate at boundaries, fail closed.** Treat config and filesystem input as semi-trusted.
- Prefer editing existing files over creating new ones; don't create markdown docs unless asked.
- Write tests for new logic; keep functions small and names honest.
- When unsure, pick the simplest, smallest-attack-surface option and note the assumption.

## When unsure
Prefer the simplest, smallest-attack-surface option. If a change adds a dependency, network
access, background process, or a new way secrets are handled, flag it explicitly and update
`plan.md`.
