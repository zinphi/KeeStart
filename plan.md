# Plan: KeeStart — cross-platform KeePassXC auto-open setup tool

> Name: **KeeStart** (workspace `keestart`). Binaries: `keestart` (GUI/management) and
> `keestart-open` (minimal, GUI-less login launcher). Shared lib `keestart-core`.

## TL;DR
A Rust tool (Windows/Linux/macOS) that manages a small set of KeePassXC main-DB
credentials in its own **private, tool-managed KDBX store** (never opened by real
KeePassXC — self-consumed only), protected by a CSPRNG master secret that is wrapped by a
**mandatory hardware-throttled key** (Windows Hello / macOS Touch ID·passcode / Linux
TPM2-PIN). The user can register several main DBs, but **exactly one is "active" at a
time** — this is the one `keestart-open` opens at login. Switching which DB
is active is a manual, attended action in the `keestart` GUI, never part of the login
path. At login, `keestart-open` runs once: auth prompt → unwrap secret → open the private
store in-process → resolve the active entry → spawn a single
`keepassxc --pw-stdin [--keyfile <kf>] <maindb>` → zeroize → exit. No cascade, no
multi-invocation, no container tab, no IPC, no network.

## Why single-active-DB (not simultaneous multi-DB)
This was the original design (one AutoOpen container DB cascading open several main DBs at
once) and was changed after investigation surfaced four compounding problems, all avoided
by moving to a single-active-DB model instead:
1. **KeePassXC's single-instance forwarding only carries file names, never credentials.**
   Confirmed directly in KeePassXC's `src/gui/Application.cpp`
   (`sendFileNamesToRunningInstance` / `processIncomingConnection`): the IPC protocol used
   when a second `keepassxc` invocation detects an already-running instance supports
   exactly two message types — "open these file names" (`id=1`, no password/keyfile data
   at all) and "lock all databases" (`id=2`). A second `--pw-stdin` invocation targeting a
   running instance therefore cannot auto-unlock anything; this matches KeePassXC's own
   long-standing open issue [#2089](https://github.com/keepassxreboot/keepassxc/issues/2089)
   ("Pass command line credentials and key files to single instance", open since 2018). A
   fix exists as [PR #12166](https://github.com/keepassxreboot/keepassxc/pull/12166)
   (milestone v2.8.0) but is unmerged/unreleased — not something to depend on.
2. **A single cold-start invocation CAN open multiple files with per-file stdin
   passwords** — confirmed directly in `src/main.cpp`: it loops over every positional
   filename argument and, if `--pw-stdin` is set, reads one stdin line per file via
   `Utils::getPassword()`. But `--keyfile` is a **single global `QCommandLineOption`**
   applied identically to every filename in that command — there is no per-file keyfile
   syntax. This breaks as soon as different main DBs use different keyfiles, which is the
   realistic case (keyfiles are normally unique per database).
3. **Native KeePassXC AutoOpen-group cascade** (a group literally named `AutoOpen` with
   entries whose `url`/`username`/`password` fields point at other databases) *does*
   handle per-DB keyfiles correctly, since each entry carries its own fields natively. But
   it requires the container database itself to be opened by a real, visible KeePassXC
   tab, and there is **no documented or source-confirmed way to auto-close/hide that
   container tab afterward** — checked the IPC protocol (only "open files" and "lock all"
   exist) and the CLI (`--lock`, `--minimized`, no per-database close command). Adopting
   it would also force the private store to be genuinely KeePassXC-openable (real
   cross-implementation compatibility required), a higher bar than "self round-trip only."
4. **Plugin/browser-extension/SSH-agent integrations operate against the active tab.**
   With any container-DB design, that container is often the tab in focus, actively
   breaking the browser extension and similar integrations — the actual "comfort" problem
   that triggered this reconsideration.

Single-active-DB avoids all four problems simultaneously: `keestart-open` only ever does
ONE cold-start invocation of ONE database, so single-instance forwarding, global-keyfile
conflicts, and container tabs are all structurally impossible, and the one database the
user actually works in is the one that's open and focused.

## Confirmed decisions
- Language/runtime: **Rust.**
- KDBX handling: **native in-process** via the `keepass` crate (crate: `keepass`,
  https://github.com/sseemayer/keepass-rs) — no `keepassxc-cli` dependency, no shelling
  out. The private store is a KDBX4 (Argon2id) file purely to reuse vetted crypto/format,
  NOT for KeePassXC compatibility (KeePassXC never opens it — see above). Plain **KDBX4**
  writing (not 4.1) has been supported/feature-flagged in `keepass-rs` for 3+ years and
  the project is actively maintained; the crate's "experimental" label applies only to the
  newer KDBX **4.1** variant, which this project does not use and must avoid opting into.
- Store contents: a **flat list** of main-DB entries — no group hierarchy at all (dropped
  intentionally: since KeePassXC never reads this file, there is no reason to exercise
  `keepass`-rs's group-handling code path; fewer KDBX features touched = smaller surface
  for the Phase 1 round-trip to get wrong). Each entry: title, absolute main-DB path,
  absolute keyfile path (optional), password. One reserved settings record holds: the
  validated absolute `keepassxc` path, schema version (for future migrations), and a
  single `active_entry: Option<Uuid>` pointer. Not keyed by hostname: the store is a
  per-machine, non-roaming file (see Platform integration) — it only ever exists on the
  one machine that created it, so there is nothing to disambiguate. (Assumption: the
  working directory is a genuinely local, non-shared location; an NFS-mounted or roaming
  `$HOME`/profile visible from multiple machines simultaneously is unsupported/undefined,
  consistent with syncing being out of scope — and the Protector-wrapped secret is
  device-bound anyway, so it wouldn't unwrap on a second machine even if the file were
  shared.)
- Login-open: **one-shot, single-DB cold start** — `keestart-open` resolves the active
  entry and spawns exactly one
  `keepassxc --pw-stdin [--keyfile <kf>] <maindb>`, then exits. No loop, no aggregation,
  no partial-failure handling (only one DB is ever involved).
- Switching the active DB is a **GUI-only, attended action** (see "Switch active DB
  flow" below) — never triggered by `keestart-open`.
- Interface: **egui/eframe** (final — no alternative framework under consideration).
  Two binaries: `keestart` (GUI/management, writes the store) and `keestart-open` (tiny
  login launcher, no GUI, read-only). Shared `keestart-core` lib.
- Working directory: tool-owned, standard per-OS **non-roaming** data dir (Windows
  `%LOCALAPPDATA%\KeeStart`, macOS `~/Library/Application Support/KeeStart`, Linux
  `~/.local/share/keestart`; resolved via the `directories` crate; `KEESTART_HOME`
  override for tests only). Holds exactly `store.kdbx` and the sealed secret blob — no
  config file. The user never chooses this location.
- Protector key: fixed deterministic per-user identifier (e.g. `org.keestart.store`); OS
  need not be stored. The sealed blob is self-describing (backend tag + params).
- Wrapped-secret storage: **plain file** (the sealed blob) in the working dir (safe:
  TPM/SEP-wrapped) — no `keyring` dependency.
- keepassxc invoked via a **validated absolute path** stored INSIDE the private store's
  settings record (integrity-protected), never via PATH. This removes the plaintext-config
  tamper vector (an attacker can't repoint keepassxc to a malicious binary that would
  receive piped passwords). If that path later becomes invalid (KeePassXC moved/upgraded
  to a new location), the GUI must offer an explicit "Re-detect keepassxc" action rather
  than silently failing at login — surfacing this clearly beats a confusing dead end.
- Only password/keyfile-protected main DBs can be auto-opened; hardware/challenge-response-
  protected main DBs cannot (out of scope) — detect and warn at Add time.
- Platforms: **Windows, Linux, macOS** at first release.

## Verified KeePassXC CLI/process mechanics (confirmed from source, not just docs)
Gathered directly from `keepassxreboot/keepassxc` (`src/main.cpp`, `src/gui/Application.cpp`,
`src/gui/DatabaseWidget.cpp`) — record these precisely since they drove the architecture:
- **Cold start** (`main.cpp`): builds a `QCommandLineParser` with options `--config`,
  `--localconfig`, `--lock`, `--keyfile <keyfile>`, `--pw-stdin`, `--debug-info`,
  `--allow-screencapture`, `--minimized`, plus positional `filename(s)`. It loops over
  every positional filename; if `--pw-stdin` is set, it reads **one stdin line per
  filename**, in order, via `Utils::getPassword()` (always consumes a line even if the
  file doesn't exist — keep stdin lines and filenames in lock-step if this is ever
  revisited). `--keyfile` is a **single global value** applied identically to every
  filename in that invocation — no per-file keyfile syntax exists.
- **Already-running instance** (`Application.cpp`): `app.isAlreadyRunning()` short-circuits
  before any file is opened. The IPC protocol (`processIncomingConnection` /
  `socketReadyRead`) supports exactly two message ids: `id=1` sends a list of file **names
  only** (triggers `openFile()` per name — no credentials travel with it) and `id=2` is
  "lock all databases" (what `--lock` sends via `sendLockToInstance()`). There is **no
  message type for closing/locking a single specific database, nor for quitting**.
- **`--lock` is safe to call unconditionally**: if no instance is running, `main.cpp` logs
  "KeePassXC is not running. No open database to lock" and returns `EXIT_SUCCESS` — a
  harmless no-op, not an error.
- **`DatabaseWidget::lock()`** (`DatabaseWidget.cpp`): if the database is modified, it
  silently calls `save()` only when `Config::AutoSaveOnExit` or
  `Config::AutoSaveAfterEveryChange` is enabled and the save succeeds; otherwise it shows a
  blocking `MessageBox::question` ("Database was modified. Save changes?", Save/
  Discard/Cancel, default Save) and waits for a human. No automated flow should rely on
  this being non-interactive in the general case.
- **Unix signal handling**: KeePassXC registers real handlers for `SIGTERM`/`SIGINT`/
  `SIGQUIT` that route through a self-pipe to a graceful `quitSignalReceived()` Qt event
  (`Application::handleUnixSignal`/`quitBySignal`) — a plain `SIGTERM` is caught and
  triggers the normal quit path, not a hard kill.
- **Windows** has no equivalent signal mechanism in the source reviewed; the practical
  graceful-close primitive is posting `WM_CLOSE` to the app's top-level window(s)
  (`EnumWindows` + `GetWindowThreadProcessId` + `PostMessageW`); `TerminateProcess` is a
  true hard-kill with zero grace period and is deliberately NOT used (see Switch flow).
- `--minimized` ("start minimized to the system tray") exists in `main.cpp` but is not
  needed here — there is no container tab to hide under this design.

## Protection model — mandatory hardware-throttled auth to unwrap the secret
Single, simple model (no tiers, no no-prompt mode): the CSPRNG store master secret is
wrapped by a hardware-backed key that REQUIRES per-unwrap user auth, and the auth is made
safe against brute force by hardware ANTI-HAMMERING (short PIN or biometric, device-bound).
The one-shot launcher triggers this auth AT login. Because every unwrap needs auth, the
secret is never silently accessible — so there is no "lock after use" problem to solve.

Why a SHORT PIN is safe here: (1) device-bound — the key never leaves the TPM/Secure
Enclave, so NO offline brute force; (2) hardware anti-hammering — the chip throttles/locks
after a few wrong attempts (TPM 2.0 DictionaryAttackParameters; SEP passcode throttling).
This is exactly the Windows Hello PIN / systemd TPM2+PIN model.

Anti-hammering mechanics, made explicit (don't take this on faith — verify in Phase 3):
- **Not exponential by default.** The raw TPM 2.0 spec's `TPM2_DictionaryAttackParameters`
  sets FIXED values (`maxTries`, `recoveryTime`, `lockoutRecoveryTime`) — the chip does not
  escalate the wait time on its own after repeated lockouts. KeeStart deliberately does
  NOT layer its own exponential-backoff logic on top (that would mean tracking a failure
  counter ourselves outside the TPM and re-issuing `TPM2_DictionaryAttackParameters` to
  raise `recoveryTime` over time) — one more stateful code path for a marginal gain, when a
  conservatively-chosen fixed `recoveryTime` (e.g. tens of seconds) already makes online
  brute-forcing of even a short PIN computationally infeasible. Skip building this;
  document the fixed values chosen instead.
- **Must survive reboot — this is the whole point, verify it doesn't regress.** The DA
  counter and lockout timer are TPM-internal NV-backed state, specifically designed so an
  attacker can't reset the count by power-cycling/rebooting the machine — only the
  TPM's own lockout-authority reset (`TPM2_DictionaryAttackLockReset`) or waiting out
  `recoveryTime` clears it. This reboot-persistence is the foundational reason a short PIN
  is safe at all; if it didn't hold, an attacker could brute-force across reboots with no
  throttling. **Explicit Phase 3 spike task**: trigger a lockout on real hardware, reboot,
  and confirm the TPM still refuses auth until `recoveryTime`/`lockoutRecoveryTime` has
  actually elapsed — don't assume spec compliance without checking on the target chip(s).
- Windows Hello / macOS Secure Enclave anti-hammering is entirely owned by the OS vendor's
  own NGC/SEP stack — KeeStart has no equivalent `TPM2_DictionaryAttackParameters`-style
  call to configure it directly. This is a deliberate, documented trust delegation: we
  rely on Microsoft's/Apple's own implementation being reboot-persistent and
  hammer-resistant, the same guarantee that protects the OS login itself.
- **Lockout is temporary, NOT destructive — the sealed object is never deleted by
  exceeding `maxTries`.** Hitting the limit only makes the TPM refuse further auth
  attempts (for ANY DA-protected object on that chip — lockout is a shared, TPM-global
  resource, already noted above) until `recoveryTime` elapses; the sealed secret itself
  is untouched and works normally again once the wait passes and the correct PIN is given.
  This is categorically different from the genuinely destructive events already documented
  elsewhere in this plan: an explicit TPM Clear/Secure Enclave reset (device-bound secret
  invalidated, requires deliberate physical/firmware-level action), KeeStart's own
  "Reset all", or Windows Hello's user-initiated "destructive PIN reset" ("I forgot my
  PIN") — none of which happen automatically just from typing the wrong PIN too many
  times. Recoverability after a lockout is simply: wait, then retry with the correct PIN.
- **Could an admin bypass the wait early?** For KeeStart's own Linux backend: the DA
  lockout counter is administered through a SEPARATE TPM authorization value — the
  "lockout hierarchy" auth (`TPM2_RH_LOCKOUT`, distinct from the sealed object's own auth
  and from the Owner/Storage hierarchy auth used to create/evict objects; confirmed via
  `tpm2-tools`' `tpm2_changeauth -c lockout <newauth>`) — and only whoever holds that
  specific auth value can call `TPM2_DictionaryAttackLockReset` to clear the lockout early.
  **Design decision: KeeStart provisions the TPM's lockout-hierarchy auth to a random value
  and never retains it anywhere (not written to the sealed blob, not logged, not kept in
  memory beyond the provisioning call)** — so nobody, including KeeStart itself, a local
  admin/root, or anyone reading our own files, can reset the lockout early; the only way
  through is waiting out `recoveryTime`. This doesn't block "Reset all", since deleting/
  evicting the sealed object uses the Owner hierarchy auth (a different value we do
  legitimately manage), not the lockout hierarchy — Reset-all still works even mid-lockout.
  For Windows Hello / Secure Enclave: no admin API exists to reset the per-attempt wait
  either (it's internal to the NGC/SEP stack, not exposed for early-reset by design); the
  only admin-level capability is forcing a full destructive re-provision (delete + recreate
  the credential), which is a loud, deliberate, visible action — not a stealthy bypass —
  and is already covered by the destructive-event handling above.

Per-OS realization (`Protector` trait, one backend each):
- Windows: **Windows Hello** (`KeyCredentialManager`, TPM-backed, DA lockout) — **DONE,
  implemented and verified against real hardware** (`keestart-core::windows_hello`).
  Reuses the user's existing Hello PIN/biometric — no separate PIN. The no-window
  `RequestCreateAsync`/`OpenAsync`/`RequestSignAsync` overloads work from an unpackaged
  Win32 process exactly as predicted (matches Microsoft's own canonical sample code and
  the `windows-rs` crate's primary binding) — confirmed by running the real backend, not
  just reading docs. Only this ONE code path is implemented — no runtime
  try-this-then-that fallback between the no-window and `RequestCreateForWindowAsync`
  variants. Since `KeyCredential` only signs (no direct encrypt/decrypt), wrapping derives
  an AES-256-GCM key as SHA-256(signature over a fixed, non-secret challenge); this
  requires `RequestSignAsync` to be deterministic for the same key+challenge, which is
  now empirically confirmed (see "Open questions & key risks" #1 below and the
  `#[ignore]`d hardware-gated tests in `windows_hello.rs`/`handover.rs`).
- macOS: **Secure Enclave** key with `SecAccessControl` (`.userPresence` /
  `.biometryCurrentSet` / device passcode) — Touch ID or device passcode, SEP-throttled.
  (A custom app PIN is NOT used: SEP only anti-hammers the system passcode/biometric.)
- Linux: **TPM2 seal + auth-value PIN** (`tss-esapi`), relying on TPM DA lockout — this is
  the tool's own short PIN (like `systemd-cryptenroll --tpm2-with-pin`). KeeStart sets the
  DA policy explicitly at provision time (`maxTries`/`recoveryTime`/`lockoutRecoveryTime`
  via `TPM2_DictionaryAttackParameters`) rather than relying on vendor defaults — fixed
  values, no home-grown exponential escalation (see above).

HARD REQUIREMENT: a usable TPM 2.0 / Secure Enclave is REQUIRED. If none is present (old
desktop, VM without vTPM, etc.) the tool REFUSES to enable auto-open (no software-KDF short
PIN, no silent fallback) — chosen by user. Capability probe at setup enforces this.

Recoverability (not catastrophic): if the user forgets the PIN or trips TPM lockout,
auto-open simply doesn't fire; the MAIN DB remains openable manually with the user's own
known password. Note TPM DA lockout is a shared global resource and firmware behavior
varies by vendor — surface a clear lockout/reset message. A TPM clear / Secure Enclave
reset / new machine invalidates the sealed secret (device-bound); the user just re-runs
setup — main DBs are unaffected.

Residual risk 1 (document honestly): auth protects the store's secret at unwrap time. Once
`keestart-open` opens the active main DB, it lives in KeePassXC's memory for the session,
governed by KeePassXC's own auto-lock + Quick Unlock — the tool can't protect it post-open.

Residual risk 2 (confused deputy — accept, do not attempt to solve in code): the Protector
key id is fixed and not bound to a specific signed binary. Any process running as the same
OS user could independently request the identical Hello/Touch ID/TPM-PIN prompt and, if the
user approves it (it looks identical to the legitimate one), obtain the unwrapped secret.
No cheap, uniform mitigation exists across all three OSes — Windows `KeyCredentialManager`
and Linux TPM policies aren't bindable to a specific signed binary without heavy packaging
machinery; only macOS Keychain ACLs could restrict by code signature, and that's not
portable to the other two. **Document this plainly in the GUI's threat-model notice**: the
auth protects against offline/physical/other-account attackers, not against local code
execution as the same user.

## Architecture
TWO binaries + one shared lib (Cargo workspace) — keeps the frequently-run login path tiny:
- `keestart-core` (lib): kdbx (store + settings record), protector, pwgen, secret, workdir,
  keepassxc (resolve/validate/spawn + `--lock` + graceful-terminate primitives), autostart,
  handover.
- `keestart-open` (bin, the LOGIN LAUNCHER — no GUI, minimal deps): invoked by autostart as
  `keestart-open` (NO arguments). One-shot dataflow:
  read the sealed blob → Protector.unwrap() via the deterministic key (auth prompt) →
  open `store.kdbx` in-process (`keepass`) → read the TRUSTED keepassxc absolute path and
  the active-entry UUID from the settings record → resolve that entry's
  absolute main-DB/keyfile paths → spawn ONE `<keepassxc-abs> --pw-stdin [--keyfile <kf>]
  <maindb>`, write the password to child stdin → zeroize → exit. Passwords via stdin
  ONLY, never argv. If no active entry is configured, or an instance is
  already unexpectedly running, log (redacted) and exit quietly — no retry, no forceful
  action from the login path (fail before fallback).
- `keestart` (bin, GUI/management — links egui): add/list/remove main-DB entries, set the
  active entry (triggers the Switch active DB flow below), autostart toggle,
  reset-all, threat-model notice. Only THIS binary WRITES the working dir.

Dataflow is linear and one-directional (no IPC, no sockets, no network, no plugins):
autostart → keestart-open → [Protector auth] → keepass read → spawn keepassxc → exit.

Modules (all in `keestart-core` unless noted):
- `kdbx` — create/open `store.kdbx` (KDBX4 + Argon2id, modest KDF cost), a **flat list** of
  main-DB entries (no group hierarchy — KeePassXC never reads this file, so there's no
  reason to exercise `keepass`-rs's group-handling code at all), plus the reserved SETTINGS
  record (keepassxc path, schema version, single `active_entry: Option<Uuid>` pointer — not
  keyed by hostname, since the store is per-machine and never roams; see Confirmed
  decisions).
  Add/update/remove entries; reject duplicate main-DB paths at Add time (same absolute path
  added twice is almost certainly a user mistake); open+verify a main DB. Uses `keepass`.
  When adding the FIRST entry ever on a fresh install, mark it active automatically
  (obvious default, avoids an extra manual step).
  When REMOVING the active entry, clear `active_entry` too — never leave a dangling UUID
  reference in the settings record.
- `workdir` — own the tool-managed working dir (per-OS data dir; `KEESTART_HOME` test
  override): resolve/create it, enforce perms (dir 0700, files 0600 / restrictive ACL on
  Windows — confirm default `%LOCALAPPDATA%` NTFS perms aren't already sufficient before
  adding custom ACL code), expose the two fixed paths (`store.kdbx`, sealed blob), and
  read/write the sealed blob (safe: TPM/SEP-wrapped; no `keyring`). GUI writes;
  `keestart-open` only reads. (GUI-vs-login-launcher concurrent access to `store.kdbx` is
  accepted as a low-probability race — writes only happen on rare, explicit user actions,
  not worth an advisory file lock.)
- `protector` — ONE backend per OS {WindowsHello, MacSecureEnclave, TpmPin}: `provision`
  (create device key + wrap secret), `unwrap` (auth-gated), `delete` (deprovision on Reset),
  `capability` probe (TPM/SEP present) — absent ⇒ refuse. Fixed deterministic key id. The
  GUI should run this probe on first launch, before any Add-DB UI is shown, so an
  unsupported machine is told clearly and immediately (fail fast, not after data entry).
  TpmPin's `provision` also sets the TPM lockout-hierarchy auth to a random, immediately
  discarded value (never retained) so DA lockout can only ever be cleared by waiting out
  `recoveryTime` — not by KeeStart, an admin, or anyone else (see Protection model).
- `pwgen` — CSPRNG (OsRng) 256-bit master secret for `store.kdbx`.
- (No `config` module/file.) Settings live in `store.kdbx` (via `kdbx`); autostart status
  is queried live from the OS (via `autostart`).
- `autostart` — per-OS login-item register/deregister (cfg(target_os)).
- `secret` — `secrecy`/`zeroize` wrappers; redacted logging.
- `keepassxc` — resolve+validate the keepassxc absolute path (PATH + known dirs + override)
  and spawn it (`--pw-stdin`, optional `--keyfile`), piping the password via stdin ONLY;
  also owns `--lock` invocation and the per-OS graceful-terminate primitive (SIGTERM on
  Unix; `WM_CLOSE` on Windows) used only by the GUI's switch flow, feature-gated out of
  `keestart-open`. Isolates the security-critical process launch/lifecycle logic.
- `handover` — the one-shot open logic (unwrap → open store → resolve this host's active
  entry → single `keepassxc` spawn), shared by `keestart-open` and the GUI's initial
  "Open now". The Switch active DB flow (below) is GUI-only and layers on top of this, not
  inside it — `keestart-open` never switches anything.
- GUI screens live in the `keestart` binary (egui/eframe), not in core.

To keep the login path minimal, `keestart-open` compiles only what it needs (kdbx READ,
`protector` unwrap, `keepassxc` spawn-only, `secret`, `workdir`); KDBX-write,
autostart-register, and the process-discovery/terminate primitives used for switching sit
behind Cargo features used only by `keestart`.

## Switch active DB flow (GUI-only, attended — never part of `keestart-open`)
1. No-op if the target entry is already active and KeePassXC is already running for it.
2. Detect whether `keepassxc` is currently running for this user (process enumeration by
   validated path, e.g. via the `sysinfo` crate). If not running, skip to step 6.
3. Show an explicit in-app warning first: switching will close the running KeePassXC
   session; save unsaved changes. This sets expectations before KeePassXC's own
   save-changes prompt, if any, can appear (see `DatabaseWidget::lock()` behavior above).
4. Send `keepassxc --lock` as BEST-EFFORT only — it is not fatally relied upon: although a
   clean no-op when nothing is running, it can spuriously exit non-zero against a running
   instance (observed when the instance's databases are already locked and its IPC then
   errors out). Ignore its result and continue: a locked/unmodified instance closes cleanly
   regardless, and a modified instance's own save-changes prompt fails closed via step 5's
   timeout.
5. Request graceful process exit: SIGTERM (Unix) or post `WM_CLOSE` to its window
   (Windows). Poll for exit with a bounded timeout (a few seconds). If the timeout expires
   but the process turns out to have exited shortly after (already-locked databases were
   observed to close a few seconds LATE), the switch PROCEEDS with a warning in the result
   message ("took longer than expected to close") instead of a false failure. **Only an
   instance still genuinely running after that short grace period FAILS the switch with a
   clear error ("close KeePassXC manually and retry") — no forceful kill/fallback.**
   Deliberate: a forced kill risks data loss and adds a second, less-safe code path for
   marginal benefit; failing closed is simpler and safer.
6. Update `active_entry` in the settings record.
7. Cold-start the newly active entry (same single-invocation logic as `keestart-open`) —
   this doubles as a live credential check: a stale/broken stored password or keyfile
   surfaces immediately as a failed open, so no separate proactive "Verify now" feature is
   needed on top of this and the reactive last-run-status logging.
8. Report success/failure in the GUI. Reuse the same process-discovery call from step 2 to
   drive a passive "currently open: <title>" status indicator elsewhere in the GUI — nearly
   free since the detection code already has to exist for this flow.

## Platform integration (per-user, no admin)
Tool-managed working dir (NON-roaming — the wrapped secret is TPM/SEP device-bound and must
not roam to other machines), resolved via `directories` (`KEESTART_HOME` test override):
- Windows: `%LOCALAPPDATA%\KeeStart\`
- macOS: `~/Library/Application Support/KeeStart/`
- Linux: `~/.local/share/keestart/`
Holds just `store.kdbx` and the sealed secret blob (perms tightened) — no config file.
Autostart runs `keestart-open` with NO arguments (no path passed → less tamper surface):
- Windows: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `KeeStart` →
  `"<keestart-open.exe>"`. Registry via `windows`/`winreg`.
- Linux: XDG autostart `~/.config/autostart/keestart.desktop` → `Exec=keestart-open`
  (graphical session required).
- macOS: LaunchAgent `~/Library/LaunchAgents/org.keestart.plist` (RunAtLoad) →
  `keestart-open`; codesign the binary.
Protector per OS: Windows Hello / macOS Secure Enclave (Touch ID·passcode) / Linux TPM2+PIN,
keyed by a FIXED deterministic per-user identifier (no stored key name).
keepassxc is invoked by a VALIDATED ABSOLUTE PATH stored INSIDE the authenticated store's
settings record (tamper-evident) — never via PATH lookup (prevents PATH-hijack /
binary-planting).

## Security requirements baked in
1. Secrets stdin-only to keepassxc; never as argv.
2. `zeroize` all password buffers; wrap in `secrecy::Secret`; no secret logging.
3. Master secret: OsRng, >=256-bit; stored ONLY as a Protector-wrapped blob
   (hardware-throttled auth required to unwrap). No plain/silent-fallback storage.
4. `store.kdbx`: KDBX4/Argon2id. KDF cost can be LOW (master secret is a full-entropy
   256-bit key, so an expensive KDF only adds login latency for no real gain).
5. Verify provided main-DB creds actually unlock the main DB before storing (fail fast).
   Reject duplicate main-DB paths at Add time.
6. Working dir perms: dir 0700, files 0600 on Unix (`store.kdbx` + sealed blob);
   restrictive per-user ACL on Windows — confirm default `%LOCALAPPDATA%` perms aren't
   already sufficient before writing custom ACL code. Non-roaming location.
7. Keyfile referenced by path (matches KeePassXC); warn if on removable/network media.
8. Reset/delete: remove autostart entry + Protector key + wipe the working dir (`store.kdbx`
   + sealed blob); document that secure-erase is unreliable on SSD/CoW.
9. Path validation; avoid TOCTOU/symlink issues when writing user-dir files.
10. THREAT-MODEL NOTE to surface to user: mandatory hardware-throttled auth protects the
    store's secret at unwrap time and device-binds it (no offline brute force; online
    guessing throttled) — but not against another process running as the same OS user
    requesting the same prompt (documented residual risk, not solved in code). After
    unlock, the active main DB lives in KeePassXC's memory for the session (governed by
    KeePassXC auto-lock + Quick Unlock) — the tool can't protect it post-open.
11. Zeroize all secret buffers; `store.kdbx` is only ever opened briefly, in-process, by
    `keestart-core`'s own code — real KeePassXC never opens it.
12. Invoke keepassxc by a VALIDATED ABSOLUTE PATH stored INSIDE the authenticated settings
    record (KDBX HMAC = tamper-evident), never via PATH. Closes the plaintext-config tamper
    vector. Re-validate it exists before spawning; offer an explicit re-detect GUI action if
    it has gone stale (KeePassXC moved/reinstalled) rather than failing silently at login.
13. Minimal attack surface: no network, no telemetry, no IPC/sockets, no plugin/dynamic
    loading. `keestart-open` (the login path) links NO GUI and only READS the working dir.
    Keep the dependency set small and pinned; gate CI with `cargo audit` + `cargo deny`.
14. Trust model: the sealed blob is opaque (tamper → unwrap fails) and `store.kdbx` is
    authenticated (tamper → won't open), so their contents are trusted once opened. Still
    defensively validate entry-provided DB/keyfile paths (exist, are files); fail closed.
15. Diagnostics: `keestart-open` writes a minimal REDACTED log (never secrets) to the OS log
    or a working-dir logfile so silent login-time failures are diagnosable; the GUI shows
    the last-run status. Loud in the GUI, quiet-but-logged at login.

## GUI features
- **First launch**: probe TPM/SEP capability immediately, before any Add-DB UI is shown —
  refuse cleanly with a clear message if absent (fail fast, no partial setup state).
- **Add main DB**: form (path, optional keyfile, password). Flow: resolve+validate
  keepassxc absolute path (once) → verify supplied creds actually open the DB → reject if
  the same absolute path is already registered → ensure working dir + `store.kdbx` exist
  (generate + seal master secret on first run) → write/update the entry (auto-marks itself
  active if it's the first entry ever) → ensure autostart registered. An empty password is
  valid for keyfile-only DBs: verification then uses NO password component at all, matching
  KeePassXC's own empty-password semantics (SHA-256("") as a key component would never
  match). The typed password is revealed only while a hold-to-reveal button is pressed;
  after the entry is added, its password is never displayed anywhere again.
- **List**: selectable list of managed main-DB entries (titles/paths only; no passwords
  shown); shows which entry is active and a passive "currently open" marker
  (reusing the switch flow's process-discovery call). **Add / Remove / Activate buttons
  sit directly next to the list** and act on its current selection.
- **Remove** one entry — if it was the active entry, clear `active_entry` too.
- **Modify** one entry (title, paths, keyfile, password) in place, keeping its id and the
  `active_entry` pointer. The stored password is NEVER displayed: the form's password field
  starts empty and leaving it empty keeps the current password. As with Add, the resulting
  credential combination is verified against the database before saving, and a path already
  registered under a DIFFERENT entry is rejected.
- **Set active** → triggers the Switch Active DB flow above.
- **Reset all**: remove autostart + Protector key + wipe the working dir (`store.kdbx` +
  blob); run this BEFORE uninstalling the binaries (else autostart + Protector key orphan).
  An info window appears first, explaining that only KeeStart's locally stored secrets are
  deleted — the main database files on disk always stay intact. KeeStart never deletes
  anything it did not create itself; there is deliberately NO option to remove the main
  database files.
- Autostart toggle. Threat-model notice (residual risks from Protection Model section,
  stated plainly, not buried).

## Implementation phases
Phase 0 – Workspace scaffolding
  - Cargo workspace: `keestart-core` lib + `keestart-open` bin + `keestart` bin. Pin deps;
    add `cargo audit` + `cargo deny` in CI; rustfmt + clippy (deny warnings).
Phase 1 – Core KDBX + crypto (parallelizable with Phase 2)
  - Verify plain KDBX4 (not 4.1) write→read round-trip via `keepass`-rs, self-consumed
    only (no real-KeePassXC-openability requirement — see "Why single-active-DB"). If this
    fails, STOP and reassess the crate/format choice as a project decision; do not build a
    second (e.g. `keepassxc-cli`-backed) write path just to route around a failure.
  - kdbx create/add/update/remove + open-and-verify a main DB. pwgen. secret wrappers.
    Unit tests.
Phase 2 – Working dir + sealed blob + settings record (no config file)
  - `workdir`: resolve/create with perms (dir 0700 / restrictive ACL — confirm Windows
    default perms first) + sealed-blob read/write (0600); settings record (keepassxc path,
    schema version, `active_entry` pointer) read/write lives in `kdbx`; validated
    absolute keepassxc-path resolver (PATH + known dirs + override) resolved ONCE at setup
    and persisted INTO the settings record.
Phase 3 – Protector layer (per-OS, one backend each; MANDATORY, no fallback)
  - WindowsHello — **DONE** (`keestart-core::windows_hello`): no-window `RequestCreateAsync`/
    `OpenAsync`/`RequestSignAsync`, confirmed working from a real unpackaged Win32 process
    against real hardware (capability/provision/wrap/unwrap/delete all implemented and
    passing `#[ignore]`d hardware-gated tests). Wraps via AES-256-GCM keyed by
    SHA-256(signature over a fixed challenge) — confirmed deterministic on real hardware.
    MacSecureEnclave (SecAccessControl / Touch ID·passcode); TpmPin (tss-esapi, TPM2
    seal + auth-value PIN, DA lockout set explicitly via fixed, non-exponential
    `maxTries`/`recoveryTime`/`lockoutRecoveryTime` — don't rely on vendor defaults, don't
    build our own escalating-backoff on top). Capability probe (TPM/SEP) → REFUSE setup if
    none, checked at GUI first-launch before any Add-DB UI. wrap/unwrap. Spike real-hardware
    TPM DA-lockout behavior — explicitly confirm a triggered lockout survives a reboot
    (the whole security rationale for a short PIN depends on this) — plus fTPM
    lockout-state persistence, and PIN-enroll/reset + lockout UX.
Phase 4 – Autostart integration (per-OS, behind trait)
  - Windows Run key; Linux .desktop; macOS LaunchAgent. register/deregister/status.
Phase 5 – `keestart-open` login launcher (one-shot, no resident process, no GUI)
  - unwrap sealed blob (deterministic key) → open `store.kdbx` in-process → read keepassxc
    path + the active entry from the settings record → spawn ONE
    `<keepassxc-abs> --pw-stdin [--keyfile <kf>] <maindb>`, pipe password, zeroize, exit.
    No loop, no per-entry logic — only one DB is ever involved.
  - Edge cases: no active entry configured, or an instance is already
    running (rare race) → log (redacted) and exit quietly. No retry, no forceful action —
    this binary never tries to close/replace a running instance (that's `keestart`-only).
Phase 6 – GUI (`keestart`, egui/eframe) — **DONE**
  - Implemented in `keestart::app`/`keestart::protector` (egui 0.35/eframe 0.35, `rfd` for
    native file pickers). Screens: first-launch TPM/SEP probe (refuses before any Add-DB UI
    if `Protector::capability()` fails), Add (verifies creds actually open the main DB via
    `kdbx::verify_main_db_credentials`, creates the working dir + master secret + store on
    the very first entry), List (active indicator + passive "currently open" status via
    `keepassxc::is_running`), Remove (clears `active_entry` if needed, confirm dialog),
    Set-active (full Switch Active DB flow below, confirm dialog only when something is
    actually running), Reset-all (confirm dialog; removes autostart + Protector key + wipes
    the working dir), autostart toggle (live-queried), threat-model notice (collapsible).
    `keepassxc::is_running`/`graceful_terminate` (the switch flow's prerequisites) live in
    `keestart-core::keepassxc`, using `sysinfo` for process discovery and native `WM_CLOSE`
    broadcast (Windows) / `SIGTERM` via `sysinfo::Process::kill_with` (Unix); never a
    forceful kill on timeout (fails closed per the flow below). Manually verified: launches
    without crashing against a clean `KEESTART_HOME`, lands on the first-run screen.
Phase 7 – Packaging & signing
  - Windows code-sign, macOS codesign+notarize (required for Secure Enclave), Linux
    tarball/AppImage. Ship both binaries; `cargo deny`/`audit` gate in CI.

## Verification
- Unit: `store.kdbx` entry add/remove + settings-record read/write round-trip in temp dirs
  (self-consumed only, no external `keepass`/`keepassxc-cli` cross-check needed); pwgen
  entropy; duplicate-path rejection; active-pointer cleared when its entry is removed.
- Tamper test: mutating `store.kdbx` bytes makes it fail to open (KDBX HMAC integrity).
- Workdir: sealed-blob read/write round-trip; dir/file perms.
- Protector: wrap→unwrap round-trip per backend (manual, needs TPM/SEP hardware);
  capability-probe unit tests; verify wrapped blob is useless without the auth; verify
  TPM DA lockout triggers on repeated wrong PINs (Linux) and that setup REFUSES on a
  no-TPM/SEP machine.
- Process lifecycle: unit-test `--lock`'s no-op-when-not-running behavior; integration
  test for graceful-terminate-with-timeout-then-fail (there is deliberately no forceful
  kill path to test).
- Manual E2E per OS: add a DB via GUI → log out/in → ONE auth prompt (Hello / Touch ID·
  passcode / TPM2-PIN) as part of login → the DB opens. Set a different entry active while
  the first is open → warning shown → old instance closes → new DB opens. Remove →
  no longer opens at login. Reset → secret+key+autostart gone.

## Scope
Included: two-binary workspace (`keestart` GUI + `keestart-open` launcher + `keestart-core`
lib); a tool-managed private store (`store.kdbx`, never opened by real KeePassXC, per-machine
and non-roaming) holding multiple main-DB entries with exactly one active entry at a time;
single-invocation cold-start login-open; per-OS autostart; ONE mandatory hardware-throttled
Protector per OS (Windows Hello / macOS Touch ID·passcode / Linux TPM2-PIN) keyed by a fixed
deterministic identifier, refusing setup when no TPM/SEP; NO config file (settings live inside
`store.kdbx`); sealed-blob file (no keyring); validated absolute keepassxc path stored in
the settings record; GUI including the attended switch-active-DB flow.
Excluded (v1): simultaneous multiple main DBs open at once; native KeePassXC AutoOpen-group
cascade (see "Why single-active-DB"); user-chosen store location / multiple stores;
FIDO2/YubiKey & no-stored-secret modes; no-prompt or software-KDF fallback;
resident/background or tray process; forceful process termination as a fallback in the
switch flow (fails closed instead); re-open after KeePassXC auto-lock (delegated to
KeePassXC's own Quick Unlock); editing main DB contents; browser/SSH integration; mobile;
syncing; portable/USB mode.

## Open questions & key risks (remaining, investigated pre-implementation)
1. **RESOLVED, implemented and empirically verified on real hardware.** Windows Hello
   `KeyCredentialManager` from an unpackaged Win32 process works via the no-window
   `RequestCreateAsync`/`OpenAsync`/`RequestSignAsync` overloads, exactly as the docs-only
   research predicted — confirmed by running the real `keestart-core::windows_hello`
   backend against real Windows Hello hardware (no packaging, plain `cargo run`/`cargo
   test`). Implementation: `keestart-core/src/windows_hello.rs` (Windows-only, via the
   `windows` crate's `Security_Credentials`/`Security_Cryptography`/`Storage_Streams`/
   `Foundation` features). Since `KeyCredential` only exposes a SIGNING primitive (no
   direct encrypt/decrypt), wrapping works by deriving an AES-256-GCM key as
   SHA-256(signature over a FIXED, non-secret challenge) — this requires
   `RequestSignAsync` to be deterministic for the same key+challenge, which was the one
   remaining hardware-dependent unknown. **Confirmed deterministic**: two `#[ignore]`d,
   hardware-gated tests (`windows_hello::tests::
   provision_wrap_unwrap_roundtrip_against_real_windows_hello` and `handover::tests::
   open_active_entry_end_to_end_with_real_windows_hello`, the latter driving the exact
   code path `keestart-open`'s real `main()` runs, down to spawning a stand-in
   `keepassxc` process) both pass end-to-end against real, interactively-completed
   Windows Hello prompts — provision → wrap (sign) → unwrap (sign again) round-trips the
   master secret correctly. No dual-path try-this-then-that logic was needed or written;
   this is the one path, decided and verified before shipping. (One operational note
   found during verification: Windows Hello's `IsSupportedAsync()` capability probe can
   correctly report `Unavailable` over an active Remote Desktop session even when a PIN
   is configured — re-verify capability from a local/console session if debugging a
   surprising `Unavailable` result.)
2. TPM DA-lockout behavior varies by vendor — narrowed to a concrete, controllable
   surface: KeeStart's own provisioning sets the DA policy explicitly via
   `TPM2_DictionaryAttackParameters` (three FIXED, non-exponential parameters: `maxTries`,
   `recoveryTime`, `lockoutRecoveryTime` — same ones `tpm2-tools`' `tpm2_dictionarylockout`
   and `tss-esapi` expose), rather than depending on vendor out-of-box defaults or building
   our own escalating-backoff logic on top (deliberately skipped — see Protection model).
   What remains genuinely open and hardware-dependent (needs the Phase 3 spike, can't be
   resolved from docs): the DA counter is specified to be NV-backed and reboot-persistent
   precisely to defeat power-cycle attacks, but fTPM/firmware-TPM implementations on some
   surface: KeeStart's own provisioning sets the DA policy explicitly via
   `TPM2_DictionaryAttackParameters` (three FIXED, non-exponential parameters: `maxTries`,
   `recoveryTime`, `lockoutRecoveryTime` — same ones `tpm2-tools`' `tpm2_dictionarylockout`
   and `tss-esapi` expose), rather than depending on vendor out-of-box defaults or building
   our own escalating-backoff logic on top (deliberately skipped — see Protection model).
   What remains genuinely open and hardware-dependent (needs the Phase 3 spike, can't be
   resolved from docs): the DA counter is specified to be NV-backed and reboot-persistent
   precisely to defeat power-cycle attacks, but fTPM/firmware-TPM implementations on some
   vendors are known to have lockout-state persistence quirks — **explicitly test that a
   triggered lockout survives a reboot** on at least one discrete TPM and one fTPM if
   available, and confirm PIN enroll/reset UX/messaging around a real lockout.
3. Windows working-dir ACL: user profile folders under `C:\Users\<user>` have been
   owner-only by default (NTFS ACL granting only that user, SYSTEM, and Administrators)
   since Windows Vista's profile model — well-established Windows behavior, though a fresh
   citable Microsoft doc quote wasn't obtainable during this investigation (dead links).
   Confidence is high enough that the plan's existing approach stands: do a one-time
   `icacls` check in Phase 2 and only add custom ACL-hardening code if that check shows the
   default is insufficient — don't pre-build ACL code against an unconfirmed assumption.

(GUI framework (egui/eframe) and language/runtime (Rust) are final — no alternatives
carried forward. `keepass`-rs plain-KDBX4-write risk is downgraded from "key risk" to a
routine Phase 1 verification step, since the crate's "experimental" label applies only to
the unused KDBX 4.1 variant. KeePassXC single-instance/multi-DB risk is resolved
architecturally by the single-active-DB model, not by a runtime workaround.)

## Implementation reference notes (for faster, more focused coding later)
Concrete pointers gathered during design research — check these first before re-deriving:
- **`keepass` crate**: https://github.com/sseemayer/keepass-rs. Re-exports
  `keepass::db::Database` and `keepass::DatabaseKey` (password and/or keyfile). KDBX4
  saving has been behind a stable feature flag for 3+ years (added in PR #106); only KDBX
  **4.1** writing is marked experimental — do not opt into 4.1-only features.
- **KeePassXC CLI options actually used** (confirmed in `src/main.cpp`): `--pw-stdin`,
  `--keyfile <keyfile>` (single/global, no per-file variant), `--lock` (safe no-op if
  nothing running), positional `filename(s)`. Not used/needed: `--minimized`, `--config`,
  `--localconfig`, `--debug-info`, `--allow-screencapture`.
- **Single-instance IPC** lives in `src/gui/Application.cpp`
  (`processIncomingConnection`/`socketReadyRead`/`sendFileNamesToRunningInstance`/
  `sendLockToInstance`) — only 2 message ids exist (open file names; lock all). No quit
  message. This is *why* the switch flow must terminate the OS process rather than ask
  nicely via IPC.
- **Graceful shutdown primitives**: Unix — `SIGTERM` (KeePassXC's own handler in
  `Application.cpp`'s `handleUnixSignal`/`quitBySignal` routes it through a normal Qt quit,
  confirmed in source; use the `nix` or `libc` crate to send it). Windows — no signal
  equivalent; use `EnumWindows` + `GetWindowThreadProcessId` + `PostMessageW(hwnd,
  WM_CLOSE, 0, 0)` via the `windows` crate to request a graceful close of the target PID's
  window(s).
- **Process discovery** (for "is keepassxc running" / the passive status indicator): the
  `sysinfo` crate, filtering by the validated absolute keepassxc path and current-user
  ownership.
- **Windows Hello**: `Windows.Security.Credentials.KeyCredentialManager` — key methods
  `IsSupportedAsync()` (capability probe — also confirms Hello is enrolled, not just that
  a TPM chip exists), `RequestCreateAsync`/`RequestCreateForWindowAsync`, `OpenAsync`,
  `DeleteAsync`. RSA 2048-bit keys. The `windows-rs` crate's binding for
  `RequestCreateAsync` takes only `(name: &HSTRING, option: KeyCredentialCreationOption)`
  — no window parameter — matching Microsoft's own canonical no-window sample code. Spike
  this path in Phase 3 as a one-time design decision (ship only the winning path, not a
  runtime try-both): fall back to `RequestCreateForWindowAsync`/`RequestSignForWindowAsync`
  + a hidden message-only window only if the no-window path is empirically proven to fail.
- **macOS Secure Enclave**: `SecAccessControlCreateWithFlags` with
  `kSecAccessControlUserPresence` or `.biometryCurrentSet`, key generated with
  `kSecAttrTokenIDSecureEnclave`.
- **Linux TPM2**: `tss-esapi` crate; seal via `TPM2_Create` with an auth-value policy (the
  tool's own PIN). Set the DA-lockout policy explicitly at provision time via
  `TPM2_DictionaryAttackParameters` — three FIXED parameters, not exponential/escalating:
  `maxTries` (failed attempts before lockout), `recoveryTime` (wait after lockout before
  another DA-protected-object attempt), `lockoutRecoveryTime` (wait before another
  lockout-authority attempt) — same parameters `tpm2-tools`' `tpm2_dictionarylockout`
  exposes; don't rely on vendor out-of-box defaults, and don't implement a separate rate
  limiter or our own escalating backoff — the TPM's own fixed counter is authoritative and
  sufficient. The counter is NV-backed specifically to survive reboot/power-cycle attacks
  — verify this holds on real hardware in the Phase 3 spike rather than assuming spec
  compliance. Exceeding `maxTries` only locks out further auth attempts — it does NOT
  delete/invalidate the sealed object. The lockout hierarchy has its own distinct auth
  value (`tpm2-tools`' `tpm2_changeauth -c lockout <newauth>`, separate from the sealed
  object's own auth and from the Owner/Storage hierarchy auth used for object
  creation/eviction) — set it once at provision time to a random value and discard it
  immediately, so early lockout-reset (`TPM2_DictionaryAttackLockReset`) is impossible for
  anyone, keeping `recoveryTime` as the only path past a lockout.
- **KDBX AutoOpen field semantics** (kept only as background — NOT used by this design
  since KeePassXC never reads `store.kdbx`): `url`/`username`/`password`/`IfDevice` were
  the native AutoOpen-group fields; irrelevant now but documented here so nobody
  re-derives or accidentally re-introduces that coupling later.
- **Windows profile ACLs**: `C:\Users\<user>` (and its `AppData` subtree) has been
  owner-only by NTFS ACL default since Windows Vista's profile redesign — verify once with
  `icacls "%LOCALAPPDATA%\KeeStart"` in Phase 2 rather than assuming or pre-building
  custom ACL-hardening code against an unconfirmed premise.
