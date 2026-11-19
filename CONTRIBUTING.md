# Contributing to KeeStart

## Build Pipeline

| Step | Command | When | Does |
|------|---------|------|------|
| Format | `cargo fmt` | Before every commit | Formats all Rust code |
| Lint | `cargo clippy -- -D warnings` | Before every commit | Enforces coding standards, must pass |
| Test | `cargo test` | Before every commit | Runs all unit tests |
| Build | `cargo build --release` | For production | Builds optimized binary with release profile (LTO, strip) |
| Post-build | `cargo post build --package keestart` | macOS: required | Bundles + signs .app (macOS); sets TPM cap (Linux dev convenience) |
| Audit | `cargo audit` + `cargo deny check` | Regularly | Security audit for dependencies |

All steps must pass before a PR can be merged.

## Project Structure

```
keestart/             — GUI binary (egui/eframe), build.rs, post_build.rs
keestart-core/        — Shared library (KDBX, protector, secrets)
linux-support/        — Linux setup, install, uninstall scripts
macos-support/        — macOS setup, install, uninstall, signing support
windows-support/      — Windows setup, install, uninstall scripts
```

### Build Pipeline Architecture

| File/script | Responsibility |
|-------------|---------------|
| `keestart/build.rs` | Generate platform icons (PNG, .icns, .ico) from workspace-root `KeeStartLogo.png` |
| `keestart/post_build.rs` | macOS: bundle .app + code signing injection; Linux: setcap on built binary |
| `*-support/setup.{sh,ps1}` | Check system deps, TPM/SEP/Hello, KeePassXC — run once |
| `*-support/install.{sh,ps1}` | Copy to PATH, desktop icons + .desktop/launcher, production capabilities |
| `*-support/uninstall.{sh,ps1}` | Remove binary, desktop integration, autostart, optionally workdir |

Desktop integration (icons, .desktop files, GTK cache) belongs in `install.sh` (and is cleaned up by `uninstall.sh`), NOT in `post_build.rs`. This keeps a clean separation between build artifacts and deployment.

## Coding Standards

See [.github/copilot-instructions.md](.github/copilot-instructions.md) (Rust coding style section) for the complete documentation requirements. Summary:

- Every public entity needs a `///` docstring and `//` inline comments
- `cargo fmt` (default config)
- `cargo clippy -- -D warnings` must pass
- No `unwrap()`/`expect()` on runtime paths
- Secrets wrapped in `secrecy::SecretString`, zeroized on drop

## AI Development Rules

See [.github/copilot-instructions.md](.github/copilot-instructions.md) for the authoritative instructions that guide AI-assisted development.

## IDE setup (VS Code / rust-analyzer)

The workspace pins `channel = "stable"` in `rust-toolchain.toml`. The VS Code
rust-analyzer extension runs its **own bundled server** by default, which can be older
than the pinned toolchain. When that happens, proc-macro expansion fails with:

```
proc macro server error: Cannot create expander for .../libthiserror_impl-....dylib:
unsupported metadata version 11
```

(`#[derive(Debug, thiserror::Error)]` and every other derive macro then shows an error.)
The fix is to use the rust-analyzer build that ships with the toolchain itself, so the
proc-macro ABI matches the `rustc` that built the macros:

```bash
rustup component add rust-analyzer   # adds it to the pinned toolchain
rust-analyzer --version              # e.g. "rust-analyzer 1.100.0 (<rustc commit>)"
```

Then point VS Code at the rustup shim (user or workspace settings), and reload the window:

```jsonc
"rust-analyzer.server.path": "~/.cargo/bin/rust-analyzer"
```

The shim resolves through `rustup`, so it follows `rust-toolchain.toml` and stays in sync
with the toolchain after updates — unlike a hard-coded toolchain path.

This repository is inherently per-OS (`#[cfg(windows)]` / `#[cfg(target_os = "macos")]` /
`#[cfg(all(unix, …))]`), so rust-analyzer's `inactive_code` weak warning ("code is inactive
due to `#[cfg]` directives") fires for every other platform's blocks by design. It is
disabled in `.vscode/settings.json`; the inactive blocks are still greyed out visually.

## Security

KeeStart is a security tool. Any change that touches:
- Secrets handling (passwords, master secret)
- Protector/TPM/SEP code
- Process spawning (KeePassXC)
- File permissions

Must be reviewed with security in mind. See [SECURITY.md](SECURITY.md) for the threat model.

## Architecture

The single source of truth for architectural decisions is [ARCHITECTURE.md](ARCHITECTURE.md). Read it before proposing significant changes.

## Update Pipeline

When making changes, follow this order to keep all documentation consistent:

1. **Code files** (`.rs`) — implement the change
2. **`ARCHITECTURE.md`** — update if architecture, security model, or design decisions changed
3. **`README.md`** — update if user-facing behavior, setup steps, or troubleshooting changed
4. **`CONTRIBUTING.md`** — update if build pipeline or project structure changed
5. **`CHANGELOG.md`** — add entry summarizing the change
