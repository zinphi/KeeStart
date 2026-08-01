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

See [CodingStyleChecklist.md](CodingStyleChecklist.md) for the complete documentation requirements. Summary:

- Every public entity needs a `///` docstring and `//` inline comments
- `cargo fmt` (default config)
- `cargo clippy -- -D warnings` must pass
- No `unwrap()`/`expect()` on runtime paths
- Secrets wrapped in `secrecy::SecretString`, zeroized on drop

## AI Development Rules

See [.github/copilot-instructions.md](.github/copilot-instructions.md) for the authoritative instructions that guide AI-assisted development.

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
6. **`CodingStyleChecklist.md`** — update if new entities were added or modified
