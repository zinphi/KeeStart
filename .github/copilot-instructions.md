# KeeStart — Copilot / AI working instructions

KeeStart sets up passwordless-at-login opening of a KeePassXC main database. It manages a
private, tool-owned KDBX store (never opened by real KeePassXC) of main-DB credentials,
with exactly one entry "active" at a time; the store's own master secret is
protected by the platform's hardware-backed, anti-hammering authentication.
**`ARCHITECTURE.md` in the repo root is the single source of truth** — read it before proposing
changes and keep it in sync.

## What this project is
- Cross-platform (Windows, Linux, macOS) Rust tool.
- Ships as **one binary + one library** (Cargo workspace):
  - `keestart-core` (lib) — kdbx, protector, pwgen, secret, workdir, keepassxc, autostart,
    handover.
  - `keestart` (bin) — the combined GUI/management app AND login launcher (egui/eframe).
    Runs in four modes:
    * **Normal mode** (no args): the GUI/management app. The only mode that writes the store.
    * **`--autostart` mode**: the login launcher used by every platform's autostart entry.
      Full GUI — the window stays on top so the unlock prompt is never missed — spawns ONE
      `keepassxc` on successful unlock, then exits. This is the security-critical,
      frequently-run path.
    * **`--open` mode**: the same one-shot login flow as a non-interactive CLI variant (no
      window; manual/scripted use only). It shares the single binary, so egui is linked but
      never initialized on this path.
    * **`--uninstall` mode**: hardware + data reset invoked by the per-platform uninstall
      scripts before the binary is removed.
- **All three Protector backends are fully implemented**: Windows Hello (`windows_hello`),
  macOS Secure Enclave (`mac_secure_enclave`), Linux TPM2+PIN (`tpm_pin`).
  - Linux TPM: uses persistent handles (`0x810A_0001` OEM range) with authPolicy markers
    for slot identification. Supports `scan_slots()`, `delete_slot()`, `set_preferred_slot()`.
  - Slot Manager UI (`Screen::SlotManager`) accessible from Locked, Initialize, and Main screens.
  - Non-blocking TPM work via `Screen::Working` (two-frame pattern: paint message on frame 1,
    run blocking TPM ops on frame 2).
  - `AuthPromptKind::Pin` (Linux) vs `AuthPromptKind::OsProvided` (Windows/macOS).
  - `ReturnScreen` enum (`Initialize | Locked | Unlocked`) controls Slot Manager back navigation.

## Core dataflow (must stay linear & one-directional)
`autostart → keestart --autostart (no other args) → load working dir (sealed blob + store.kdbx) →
[Protector auth prompt] → unwrap secret → open store.kdbx in-process (keepass) → read the
trusted keepassxc path + the active-entry UUID from the settings record →
resolve that entry's main-DB/keyfile paths → spawn ONE
<keepassxc-abs> --pw-stdin [--keyfile <kf>] <maindb> and pipe its password → zeroize → exit`

Only ONE main DB is ever opened by the login path — there is no cascade, no loop, no
multi-invocation. Switching which DB is active is a separate, GUI-only, attended flow (see
ARCHITECTURE.md's "Switch active DB flow") that locks + gracefully terminates any running
`keepassxc` before relaunching with the newly active entry; the login path never does this.

No sockets, no network, no telemetry, no plugin/dynamic loading beyond the one `keepassxc`
child process spawn.

## Working directory & data model
KeeStart owns a standard NON-roaming per-OS working dir (Windows `%LOCALAPPDATA%\KeeStart`,
macOS `~/Library/Application Support/KeeStart`, Linux `~/.local/share/keestart`; resolved via
`directories`, with a `KEESTART_HOME` override for tests only). It holds ONE private KDBX
store (`store.kdbx`) and the Protector-wrapped (sealed) secret blob — NO config file.
`store.kdbx` is a **flat list** of main-DB entries (title, absolute main-DB path, absolute
keyfile path (optional), password) — no group hierarchy, since real KeePassXC never opens
this file (it's self-consumed only by `keestart-core`'s own `keepass`-crate code). One
reserved settings record (kept alongside the entries, integrity-protected by the KDBX HMAC)
holds: the validated absolute `keepassxc` path, schema version, and a single
`active_entry` pointer (not keyed by hostname — the store is per-machine and non-roaming,
so it only ever exists on the one machine that created it; assumes a genuinely local,
non-shared working directory — an NFS-mounted/roaming `$HOME` is unsupported/undefined).
Autostart status is queried live from the OS, not
stored. In the GUI it is session-cached (refreshed only when the app itself registers/
deregisters autostart — the OS state can only change through the app's own actions).
The user never chooses the store's path. Only `keestart` (GUI) writes the working
dir; the login path (`--autostart` / `--open`) only reads it. Perms: dir 0700, files 0600
(Unix) / restrictive per-user ACL (Windows, but confirm default `%LOCALAPPDATA%` perms
aren't already sufficient before adding custom ACL code).

## Entry & launch model
- Store entries hold ABSOLUTE main-DB and keyfile paths and support all shapes:
  password-only, keyfile-only, or both (add `--keyfile` / pipe password only when present).
  CR/hardware-protected main DBs are unsupported — detect and warn at Add time. Reject
  duplicate main-DB paths at Add time. The first entry ever added auto-becomes active.
  Removing the active entry must clear `active_entry` (never leave a dangling UUID).
- Isolate the keepassxc launch in a `keepassxc` module (resolve validated absolute path +
  spawn with `--pw-stdin`/optional `--keyfile`). This module also owns `--lock` invocation
  and the per-OS graceful-terminate primitive (SIGTERM on Unix — confirmed caught by
  KeePassXC's own signal handler; `WM_CLOSE` on Windows), used only by the GUI's switch
  flow — in the current single-binary design, neither login mode (`--autostart` /
  `--open`) ever calls those code paths (they are regular functions in `app.rs`, not behind
  Cargo features).
- KeePassXC's single-instance IPC only forwards file names to an already-running instance,
  never credentials (confirmed in KeePassXC's own source) — this is *why* switching the
  active DB requires terminating the running process first rather than trying to "add" a
  second database to it. Never build code that assumes credentials can be forwarded to an
  already-running `keepassxc` instance.
- The switch flow fails closed on a slow/unresponsive `keepassxc` (bounded timeout, then a
  clear error) — it must NEVER escalate to a forceful kill as a fallback. This is
  deliberate: fewer code paths, no data-loss risk from a forced kill.
- The login path (`--autostart` / `--open`) fails quietly at login but LOGs (redacted); the
  GUI shows last-run status.
- `store.kdbx` KDF cost can be LOW (the master secret is full-entropy), keeping login fast.

## Security rules (non-negotiable)
- **Secrets via stdin only** to keepassxc — NEVER as command-line args (argv is world-visible).
- **Never log secrets.** Wrap secrets in `secrecy::Secret`; `zeroize` all password buffers.
- The store's master secret is CSPRNG (`OsRng`, ≥256-bit), stored ONLY as a
  Protector-wrapped blob in a 0600 file. No plaintext, no silent fallback.
- **Mandatory hardware-throttled auth** to unwrap: Windows Hello / macOS Touch ID·passcode /
  Linux TPM2+PIN. If no usable TPM 2.0 / Secure Enclave is present, **refuse** to enable
  auto-open — do not add a software-KDF or no-prompt fallback. Probe this at GUI first
  launch, before any Add-DB UI, so an unsupported machine is told immediately.
- Invoke `keepassxc` by a **validated absolute path** stored INSIDE the authenticated
  store's settings record (tamper-evident), not a plaintext config. Never rely on `PATH`.
  If that path goes stale later, offer an explicit re-detect GUI action rather than failing
  silently at login.
- The login path only **reads** the working dir (sealed blob + `store.kdbx`); both are
  tamper-evident. Still validate entry-provided paths and fail closed.
- The password is piped to `keepassxc` as verbatim **UTF-8** bytes. KeePassXC >= 2.8.0
  (Qt6) decodes `--pw-stdin` as UTF-8; never reintroduce a locale/ANSI-code-page
  conversion (it corrupts non-ASCII passwords such as German umlauts). KeePassXC 2.7.x is
  not supported.
- Verify the user-supplied main-DB credentials actually open the main DB before storing.
- macOS: if the process is running from a bare (unsigned) binary but a signed `.app` bundle
  exists in the same directory, `main.rs`'s `reroute_to_signed_app_if_available`
  automatically execs the `.app` binary instead so the user always gets a persistent SEP
  key (an unsigned process has no SEP access and shows `Refused`; no session-only mode).
  For the login path, the autostart entry (LaunchAgent / Run key / `.desktop`) is
  set to point directly at the `.app` bundle binary by `setup.sh`/`post_build.rs`.
- Accept the documented residual risk that the Protector key id is not app-bound (any
  process running as the same OS user could request the same auth prompt) — do not attempt
  a bespoke per-OS mitigation for this; state it in the GUI's threat-model notice instead.
- Hostname is not used anywhere in this design (the store is per-machine and non-roaming,
  so there is nothing to disambiguate by host) — never introduce hostname-based logic
  without updating `ARCHITECTURE.md` first.
- Keep the dependency set small and pinned; gate CI with `cargo audit` + `cargo deny`.

## Rust coding style
- **Edition 2021+.** `#![forbid(unsafe_code)]` at each crate root where feasible; platform
  crypto/FFI that needs `unsafe` is isolated in a small module with a `// SAFETY:` comment on
  every `unsafe` block explaining the upheld invariants.
  - `keestart/src/main.rs` uses `#![forbid(unsafe_code)]` (strongest — can't be overridden).
  - `keestart-core/src/lib.rs` uses `#![deny(unsafe_code)]` (weaker — allows per-module
    `#[allow(unsafe_code)]`). This is intentional: the Windows Hello backend (`windows_hello.rs`)
    needs `unsafe` for platform FFI and relaxes it at the module level with justification.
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
- **Types over primitives:** newtypes (e.g. `KeepassxcPath`) instead of bare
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
  the `keestart` binary's `--open` path). CI runs `cargo audit` + `cargo deny`.

## AI development workflow rules
- **Read `ARCHITECTURE.md` first**, follow its architecture/security decisions, and keep it in sync. Do
  not silently diverge — if a change touches architecture, security, dependencies, or how
  secrets flow, call it out and update `ARCHITECTURE.md`.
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

## Update pipeline

When making changes, follow this order to keep all documentation consistent:

1. **Code files** (`.rs`) — implement the change
2. **`ARCHITECTURE.md`** — update if architecture, security model, dataflow, or design decisions changed
3. **`README.md`** — update if user-facing behavior, setup steps, or troubleshooting changed
4. **`CONTRIBUTING.md`** — update if build pipeline or project structure changed
5. **`CHANGELOG.md`** — add entry summarizing the change

**`:warning: CRITICAL: The Architecture Document (ARCHITECTURE.md) is the SINGLE SOURCE OF TRUTH. Any change that contradicts it WILL be rejected. Update it FIRST, then implement, then test.`**

## When unsure
Prefer the simplest, smallest-attack-surface option. If a change adds a dependency, network
access, background process, or a new way secrets are handled, flag it explicitly and update
`ARCHITECTURE.md`.
