# Plan: KeeStart — cross-platform KeePassXC auto-open setup tool

> Name: **KeeStart** (workspace `keestart`). Binaries: `keestart` (GUI/management) and
> `keestart-open` (minimal, GUI-less login launcher). Shared lib `keestart-core`.
> (Formerly "AutoOpenKPXC".)

## TL;DR
Build a Rust tool (all 3 OSes) that manages KeePassXC "AutoOpen" databases. Ships as TWO
small binaries sharing a `keestart-core` lib: `keestart` (the GUI/management app) and
`keestart-open` (a tiny, GUI-less login launcher — the ONLY part that runs at every login,
kept minimal for attack surface). User provides a main DB (path, optional keyfile,
password). `keestart` verifies the creds open the main DB, then records it in a
**tool-managed working directory** (a standard per-OS location, not user-chosen) that
holds a single auto-managed AutoOpen KDBX4 (Argon2id). Its master password is a
CSPRNG-generated secret wrapped by a hardware key that requires **mandatory,
hardware-throttled auth**
(Windows Hello / macOS Touch ID·passcode / Linux TPM2-PIN) to unwrap, and registers a
per-user login item. At login `keestart-open` runs ONCE (no resident/tray process): it
prompts the auth, unwraps the secret, opens the AutoOpen DB **in-process only briefly**,
launches each qualifying main DB directly via `keepassxc --pw-stdin`, zeroizes, and EXITS —
so the aggregate AutoOpen DB is never left loaded in KeePassXC; only the individual main
DBs (with user-known creds) stay open. `keestart` supports add / list / deregister-one /
delete-all + autostart.

## Confirmed decisions
- Language/runtime: **Rust** (recommended; Python+PySide6 is documented fallback).
- KDBX handling: **native in-process** via `keepass` crate (no keepassxc-cli dependency).
  The AutoOpen DB stays a KDBX (reuse vetted KDBX crypto; don't roll our own; entries stay
  KeePassXC-compatible) even though we orchestrate opening ourselves.
- Login-open: **one-shot orchestrated handover** — tool opens AutoOpen DB in-process,
  then launches each main DB directly via `keepassxc --pw-stdin` (one invocation per DB;
  KeePassXC is single-instance → tabs), then exits. AutoOpen DB unloaded immediately.
  No resident process. (Native cascade mode dropped — see Scope.)
- Interface: **GUI-focused** (egui/eframe). Split into TWO binaries to minimize the
  login-path attack surface: `keestart` (GUI/management, links egui) and `keestart-open`
  (tiny login launcher, NO GUI). Shared `keestart-core` lib.
- Working directory: the tool OWNS a standard per-OS working dir (NON-roaming data dir;
  Windows `%LOCALAPPDATA%\KeeStart`, macOS `~/Library/Application Support/KeeStart`,
  Linux `~/.local/share/keestart`). It holds ONE auto-managed AutoOpen DB and the sealed
  secret blob — NO separate config file (settings live in the DB, see below). The user does
  NOT choose the AutoOpen DB path (no visible benefit); a hidden `KEESTART_HOME` env
  override exists only for testing.
- Multi-DB: ONE AutoOpen DB holds all entries (multi-DB via multiple AutoOpen entries +
  per-entry IfDevice). One wrapped secret; autostart passes NO db path.
- No config file: settings (validated keepassxc absolute path, schema version) live INSIDE
  the AutoOpen DB as a reserved entry OUTSIDE the `AutoOpen` group — encrypted AND
  integrity-protected by the KDBX HMAC (tamper-evident). Autostart status is queried from
  the OS, not stored.
- Protector key: a FIXED, deterministic per-user identifier (e.g. `org.keestart.autoopen`).
  The per-user OS keystore gives user-scoping and TPM/SEP gives device-scoping, so the name
  need not be stored. The sealed blob is self-describing (backend tag + params).
- Wrapped-secret storage: **plain file** (the sealed blob) in the working dir (safe:
  TPM/SEP-wrapped) — no `keyring` dependency.
- keepassxc invoked via a **validated absolute path** stored INSIDE the AutoOpen DB
  (integrity-protected), never via PATH. This removes the plaintext-config tamper vector
  (an attacker can't repoint keepassxc to a malicious binary that would receive piped pws).
- Platforms: **Windows, Linux, macOS** at first release.

## Verified KeePassXC mechanics (from official user guide)
- Group must be named exactly `AutoOpen`, child of root.
- Entry fields: `url` = DB path (supports `{DB_DIR}`), `username` = keyfile path,
  `password` = DB password. Optional attribute `IfDevice` = comma list of hostnames
  (prefix `!` to exclude) restricts which machines auto-open.
- GUI CLI: `keepassxc --pw-stdin --keyfile <kf> <db.kdbx>` reads password from stdin.
- We ORCHESTRATE (not native cascade), so entries store ABSOLUTE main-DB + keyfile paths
  (no `{DB_DIR}`/relative). Support all credential shapes: password-only, keyfile-only, both
  (add `--keyfile` / pipe password only when present).
- Only password/keyfile-protected main DBs can be auto-opened; hardware/challenge-response-
  protected main DBs cannot (out of scope) — detect and warn at Add time.

## Protection model — mandatory hardware-throttled auth to unwrap the secret
Single, simple model (no tiers, no no-prompt mode): the CSPRNG AutoOpen master password is
wrapped by a hardware-backed key that REQUIRES per-unwrap user auth, and the auth is made
safe against brute force by hardware ANTI-HAMMERING (short PIN or biometric, device-bound).
The one-shot launcher triggers this auth AT login. Because every unwrap needs auth, the
secret is never silently accessible — so there is no "lock after use" problem to solve.

Why a SHORT PIN is safe here: (1) device-bound — the key never leaves the TPM/Secure
Enclave, so NO offline brute force; (2) hardware anti-hammering — the chip throttles/locks
after a few wrong attempts (TPM 2.0 DictionaryAttackParameters; SEP passcode throttling).
This is exactly the Windows Hello PIN / systemd TPM2+PIN model.

Per-OS realization (`Protector` trait, one backend each):
- Windows: **Windows Hello** (`KeyCredentialManager`, TPM-backed, DA lockout). Reuses the
  user's existing Hello PIN/biometric — no separate PIN. (Unpackaged Win32 use likely needs
  RequestCreateForWindowAsync + a window handle — verify in a spike.)
- macOS: **Secure Enclave** key with `SecAccessControl` (`.userPresence` /
  `.biometryCurrentSet` / device passcode) — Touch ID or device passcode, SEP-throttled.
  (A custom app PIN is NOT used: SEP only anti-hammers the system passcode/biometric.)
- Linux: **TPM2 seal + auth-value PIN** (`tss-esapi`), relying on TPM DA lockout — this is
  the tool's own short PIN (like `systemd-cryptenroll --tpm2-with-pin`).

HARD REQUIREMENT: a usable TPM 2.0 / Secure Enclave is REQUIRED. If none is present (old
desktop, VM without vTPM, etc.) the tool REFUSES to enable auto-open (no software-KDF short
PIN, no silent fallback) — chosen by user. Capability probe at setup enforces this.

Recoverability (not catastrophic): if the user forgets the PIN or trips TPM lockout,
auto-open simply doesn't fire; the MAIN DBs remain openable manually with the user's own
known passwords. Note TPM DA lockout is a shared global resource and firmware behavior
varies by vendor — surface a clear lockout/reset message. A TPM clear / Secure Enclave
reset / new machine invalidates the sealed secret (device-bound); the user just re-runs
setup — main DBs are unaffected.

Residual (document honestly): auth protects the AGGREGATE AutoOpen secret at unwrap time.
After the launcher opens the main DBs, those live in KeePassXC's memory for the session,
governed by KeePassXC's own auto-lock + Quick Unlock. The aggregate AutoOpen DB is opened
only briefly in the short-lived launcher and never left loaded in KeePassXC.

## Architecture
TWO binaries + one shared lib (Cargo workspace) — keeps the frequently-run login path tiny:
- `keestart-core` (lib): kdbx (incl. settings entry), protector, pwgen, secret, workdir,
  keepassxc, autostart, handover.
- `keestart-open` (bin, the LOGIN LAUNCHER — no GUI, minimal deps): invoked by autostart as
  `keestart-open` (NO arguments — it uses the tool's working dir). One-shot dataflow:
  read the sealed blob → Protector.unwrap() via the deterministic key (auth prompt) →
  open the AutoOpen DB in-process (`keepass`) → read the TRUSTED keepassxc absolute path
  from the reserved settings entry → filter AutoOpen-group entries by IfDevice==hostname,
  resolve paths → for EACH main DB spawn `<keepassxc-abs> --pw-stdin --keyfile <kf>
  <maindb>`, write that DB's password to child stdin → zeroize → exit (AutoOpen DB closed
  as the process exits). Passwords via stdin ONLY, never argv.
- `keestart` (bin, GUI/management — links egui): add/list/deregister/delete, autostart
  toggle, "Open now" (runs the same handover). Only THIS binary WRITES the working dir.

Dataflow is linear and one-directional (no IPC, no sockets, no network, no plugins):
autostart → keestart-open → [Protector auth] → keepass read → spawn keepassxc → exit.

Modules (all in `keestart-core` unless noted):
- `kdbx` — create/open the AutoOpen DB (KDBX4 + Argon2id, high mem/iters), ensure the
  `AutoOpen` group, add/update/remove entries, read/write the reserved SETTINGS entry
  (keepassxc path, schema version) kept OUTSIDE the `AutoOpen` group, open+verify a main DB.
  Uses `keepass`.
- `workdir` — own the tool-managed working dir (per-OS data dir; `KEESTART_HOME` test
  override): resolve/create it, enforce perms (dir 0700, files 0600 / restrictive ACL on
  Windows), expose the two fixed paths (`autoopen.kdbx`, sealed blob), and read/write the
  sealed blob (safe: TPM/SEP-wrapped; no `keyring`). GUI writes; `keestart-open` only reads.
- `protector` — ONE backend per OS {WindowsHello, MacSecureEnclave, TpmPin}: `provision`
  (create device key + wrap secret), `unwrap` (auth-gated), `delete` (deprovision on Reset),
  `capability` probe (TPM/SEP present) — absent ⇒ refuse. Fixed deterministic key id.
- `pwgen` — CSPRNG (OsRng) 256-bit master password for the AutoOpen DB.
- (No `config` module/file.) Settings live in the AutoOpen DB (via `kdbx`); autostart
  status is queried live from the OS (via `autostart`).
- `autostart` — per-OS login-item register/deregister (cfg(target_os)).
- `secret` — `secrecy`/`zeroize` wrappers; redacted logging.
- `keepassxc` — resolve+validate the keepassxc absolute path (PATH + known dirs + override)
  and spawn it (`--pw-stdin`, optional `--keyfile`), piping the password via stdin ONLY;
  isolates the security-critical process launch.
- `handover` — the one-shot open logic (unwrap → open DB → per-entry `keepassxc` spawn;
  continue-on-error per entry), shared by `keestart-open` and the GUI "Open now".
- GUI screens live in the `keestart` binary (egui/eframe), not in core.

To keep the login path minimal, `keestart-open` compiles only what it needs (kdbx READ,
`protector` unwrap, `keepassxc`, `secret`, `workdir`); KDBX-write and autostart-register sit
behind Cargo features used only by `keestart`.

## Platform integration (per-user, no admin)
Tool-managed working dir (NON-roaming — the wrapped secret is TPM/SEP device-bound and must
not roam to other machines), resolved via `directories` (`KEESTART_HOME` test override):
- Windows: `%LOCALAPPDATA%\KeeStart\`
- macOS: `~/Library/Application Support/KeeStart/`
- Linux: `~/.local/share/keestart/`
Holds just `autoopen.kdbx` and the sealed secret blob (perms tightened) — no config file.
Autostart runs `keestart-open` with NO arguments (no path passed → less tamper surface):
- Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `KeeStart` →
  `"<keestart-open.exe>"`. Registry via `windows`/`winreg`.
- Linux: XDG autostart `~/.config/autostart/keestart.desktop` → `Exec=keestart-open`
  (graphical session required).
- macOS: LaunchAgent `~/Library/LaunchAgents/org.keestart.plist` (RunAtLoad) →
  `keestart-open`; codesign the binary.
Protector per OS: Windows Hello / macOS Secure Enclave (Touch ID·passcode) / Linux TPM2+PIN,
keyed by a FIXED deterministic per-user identifier (no stored key name).
keepassxc is invoked by a VALIDATED ABSOLUTE PATH stored INSIDE the authenticated AutoOpen
DB (tamper-evident) — never via PATH lookup (prevents PATH-hijack / binary-planting).

## Security requirements baked in
1. Secrets stdin-only to keepassxc; never as argv.
2. `zeroize` all password buffers; wrap in `secrecy::Secret`; no secret logging.
3. AutoOpen master pw: OsRng, >=256-bit; stored ONLY as a Protector-wrapped blob
   (hardware-throttled auth required to unwrap). No plain/silent-fallback storage.
4. AutoOpen DB: KDBX4/Argon2id. KDF cost can be LOW (master pw is a full-entropy 256-bit
   key, so an expensive KDF only adds login latency for no real gain) — pick modest params.
5. Verify provided main-DB creds actually unlock the main DB before storing (fail fast).
6. Set AutoOpen entry `IfDevice` = current hostname (safe multi-device default).
7. Working dir perms: dir 0700, files 0600 on Unix (AutoOpen DB + sealed blob);
   restrictive per-user ACL on Windows. Non-roaming location.
8. Keyfile referenced by path (matches KeePassXC); warn if on removable/network media.
9. Reset/delete: remove autostart entry + Protector key + wipe the working dir (AutoOpen
   DB + sealed blob); document that secure-erase is unreliable on SSD/CoW.
10. Path validation; avoid TOCTOU/symlink issues when writing user-dir files.
11. THREAT-MODEL NOTE to surface to user: mandatory hardware-throttled auth protects the
    aggregate AutoOpen secret at unwrap time and device-binds it (no offline brute force;
    online guessing throttled). After unlock, the main DBs live in KeePassXC's memory for
    the session (governed by KeePassXC auto-lock + Quick Unlock) — the tool can't protect
    those post-open.
12. Zeroize all secret buffers and ensure the AutoOpen DB is closed the instant the
    handover completes (it is only ever opened in the short-lived launcher).
13. Invoke keepassxc by a VALIDATED ABSOLUTE PATH stored INSIDE the authenticated AutoOpen
    DB (KDBX HMAC = tamper-evident), never via PATH. Closes the plaintext-config tamper
    vector (no attacker-editable file can repoint keepassxc). Re-validate it exists before spawning.
14. Minimal attack surface: no network, no telemetry, no IPC/sockets, no plugin/dynamic
    loading. `keestart-open` (the login path) links NO GUI and only READS the working dir.
    Keep the dependency set small and pinned; gate CI with `cargo audit` + `cargo deny`.
15. Trust model: the sealed blob is opaque (tamper → unwrap fails) and the AutoOpen DB is
    authenticated (tamper → won't open), so their contents are trusted once opened. Still
    defensively validate entry-provided DB/keyfile paths (exist, are files); fail closed.
16. Diagnostics: `keestart-open` writes a minimal REDACTED log (never secrets) to the OS log
    or a working-dir logfile so silent login-time failures are diagnosable; the GUI shows
    the last-run status. Loud in the GUI, quiet-but-logged at login.

## GUI features
- Add DB: form (main DB path, keyfile optional, password). No AutoOpen-DB-path field —
  the tool owns it. Flow: probe TPM/SEP (REFUSE if none) → resolve+validate keepassxc
  absolute path → verify main-DB creds → ensure working dir + AutoOpen DB (gen master pw
  + seal on first run) → write the keepassxc path into the reserved settings entry →
  add/update the main-DB entry (url, username=keyfile, password, IfDevice=hostname) →
  ensure autostart registered.
- Protection info: single model — hardware-throttled auth (Hello / Touch ID·passcode /
  TPM2-PIN) required to unwrap; show a clear message if no TPM/SEP (auto-open disabled)
  and lockout/PIN-reset guidance.
- List: managed main-DB entries in the AutoOpen DB (titles/paths only; no passwords shown).
- Deregister one: remove a single main-DB entry from the AutoOpen DB.
- Reset all: remove autostart + Protector key + wipe the working dir (AutoOpen DB + blob);
  run this BEFORE uninstalling the binaries (else autostart + Protector key orphan).
- Managing entries opens the AutoOpen DB, so the GUI triggers one Protector auth per session.
- Autostart toggle; "Open now" runs the same one-shot handover immediately (manual
  trigger; app does not stay resident). Re-opening after KeePassXC auto-locks is out of
  scope — handled by KeePassXC Quick Unlock or the main DBs' own (user-known) passwords;
  recommend enabling Quick Unlock.

## Implementation phases
Phase 0 – Workspace scaffolding
  - Cargo workspace: `keestart-core` lib + `keestart-open` bin + `keestart` bin. Pin deps;
    add `cargo audit` + `cargo deny` in CI; rustfmt + clippy (deny warnings).
Phase 1 – Core KDBX + crypto (parallelizable with Phase 2)
  - GO/NO-GO SPIKE FIRST: confirm the `keepass` crate can WRITE KDBX4 (Argon2id) that
    KeePassXC opens, incl. entry custom attributes (`IfDevice`) + the settings entry. If it
    can't, reconsider (another crate or, last resort, keepassxc-cli) BEFORE building on it.
  - kdbx create/add/update/remove + open-and-verify. pwgen. secret wrappers. Unit tests.
Phase 2 – Working dir + sealed blob (no config file)
  - `workdir`: resolve/create with perms (dir 0700 / restrictive ACL) + sealed-blob
    read/write (0600); settings entry read/write lives in `kdbx`; validated absolute
    keepassxc-path resolver (PATH + known dirs + override) resolved ONCE at setup and
    persisted INTO the AutoOpen DB.
Phase 3 – Protector layer (per-OS, one backend each; MANDATORY, no fallback)
  - WindowsHello (KeyCredentialManager — verify unpackaged Win32 window-handle need);
    MacSecureEnclave (SecAccessControl / Touch ID·passcode); TpmPin (tss-esapi, TPM2
    seal + auth-value PIN, DA lockout). Capability probe (TPM/SEP) → REFUSE setup if none.
    wrap/unwrap. Spike TPM DA-lockout behavior + PIN-enroll/reset + lockout UX.
Phase 4 – Autostart integration (per-OS, behind trait)
  - Windows Run key; Linux .desktop; macOS LaunchAgent. register/deregister/status.
Phase 5 – `keestart-open` login launcher (one-shot, no resident process, no GUI)
  - unwrap sealed blob (deterministic key) → open AutoOpen DB in-process → read keepassxc
    path from the settings entry → filter by IfDevice (KeePassXC semantics: comma list,
    `!` exclude) → per main DB spawn `<keepassxc-abs> --pw-stdin` (add `--keyfile` only if
    set; pipe password only if set), zeroize, exit.
  - Robustness: KeePassXC is single-instance — start it and ensure the instance is READY
    before firing subsequent opens (avoid a cold-start race spawning duplicates/drops);
    handle the not-running case; a per-entry failure must NOT abort the rest (aggregate +
    log). Verify tabs open AND the AutoOpen DB is not left loaded.
Phase 6 – GUI (`keestart`, egui/eframe)
  - screens wiring all flows; input validation; error surfacing; threat-model notice.
Phase 7 – Packaging & signing
  - Windows code-sign, macOS codesign+notarize (required for Secure Enclave), Linux
    tarball/AppImage. Ship both binaries; `cargo deny`/`audit` gate in CI.

## Verification
- Unit: kdbx create/add/remove + settings-entry read/write in temp dirs; pwgen entropy.
- Integration: create AutoOpen DB then reopen with `keepass` (and optionally
  keepassxc-cli if present) to assert AutoOpen group + entry fields + IfDevice.
- Workdir: sealed-blob read/write round-trip; dir/file perms. Tamper test: mutating the
  kdbx bytes makes it fail to open (integrity).
- Protector: wrap→unwrap round-trip per backend (manual, needs TPM/SEP hardware);
  capability-probe unit tests; verify wrapped blob is useless without the auth; verify
  TPM DA lockout triggers on repeated wrong PINs (Linux) and that setup REFUSES on a
  no-TPM/SEP machine.
- Manual E2E per OS: add DB via GUI → log out/in → ONE auth prompt (Hello / Touch ID·
  passcode / TPM2-PIN) as part of login → main DBs open; AutoOpen DB is NOT left as a
  KeePassXC tab. deregister → no auto-open; delete → secret+key+autostart gone.

## Scope
Included: two-binary workspace (`keestart` GUI + `keestart-open` launcher + `keestart-core`
lib); a tool-managed working dir holding ONE auto-managed AutoOpen DB (multi-DB via multiple
entries + IfDevice); one-shot orchestrated open that unloads the AutoOpen DB after handover;
per-OS autostart; ONE mandatory hardware-throttled Protector per OS (Windows Hello / macOS
Touch ID·passcode / Linux TPM2-PIN) keyed by a fixed deterministic identifier, refusing setup
when no TPM/SEP; NO config file (settings live inside the AutoOpen DB); sealed-blob file
(no keyring); validated absolute keepassxc path stored in the DB; GUI.
Excluded (v1): native KeePassXC AutoOpen-group cascade mode (conflicts with in-DB settings
+ the unload goal); user-chosen AutoOpen DB location / multiple AutoOpen DBs; FIDO2/YubiKey &
no-stored-secret modes; no-prompt or software-KDF PIN fallback; resident/background or tray
agent; re-open after KeePassXC auto-lock (delegated to KeePassXC Quick Unlock); editing main
DB contents; browser/SSH integration; mobile; syncing; portable/USB mode.

## Open questions & key risks
1. GUI framework: egui/eframe (pure Rust, simplest — recommended default) vs Slint (nicer
   native look). Decide at Phase 6.
2. KEY RISK — `keepass` crate KDBX4 WRITE capability (Argon2id + custom attributes like
   `IfDevice` + the settings entry). Gate in the Phase 1 go/no-go spike; have a fallback in
   mind before building on it.
3. KEY RISK — KeePassXC single-instance launch semantics: cold-start race + attach-as-tabs
   behavior across all 3 OSes. Validate early in Phase 5.
4. KEY RISK — Windows Hello `KeyCredentialManager` from an unpackaged Win32 process
   (window-handle requirement); TPM DA-lockout behaviour + PIN enroll/reset UX across TPM
   vendors on Linux. Validate in the Phase 3 spike.

(All product decisions — name, two-binary split, tool-owned working dir, no config file,
mandatory hardware-throttled auth, one-shot footprint, dropped FIDO2/native-cascade — are
settled and captured in the sections above.)
