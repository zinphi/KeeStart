# KeeStart Coding Style Checklist

Each entity needs:
- **Docstring** (`///` or `//!`) explaining WHAT and WHY
- **Inline comments** (`//`) on every logical code block explaining HOW

Legend: `[ ]` = not started, `[~]` = partially done (docstring OR inline comments exist, not both), `[x]` = complete (both exist)

---

## keestart-core

### keestart-core/src/lib.rs
- [x] Module docstring ✓

### keestart-core/src/autostart.rs
- [x] Module docstring ✓
- [x] `pub enum AutostartError` — docstring + each variant ✓
- [x] `register()` / `deregister()` / `is_registered()` — docstrings ✓
- [x] Windows `mod platform` — inline comments ✓
- [x] macOS `mod platform` — inline comments ✓
- [x] Linux `mod platform` — inline comments ✓
- [x] `mod tests` — skip

### keestart-core/src/protector.rs
- [x] All entities fully documented ✓
- [x] `mod tests` — skip

### keestart-core/src/secret.rs
- [x] All entities documented ✓
- [x] `mod tests` — skip

### keestart-core/src/pwgen.rs
- [x] All entities documented ✓
- [x] `mod tests` — skip

### keestart-core/src/workdir.rs
- [x] All entities documented ✓

### keestart-core/src/kdbx.rs
- [x] All 22 public entities documented ✓
- [x] `get_custom_data_string()` — docstring ✓ (private helper)
- [x] `set_custom_data_string()` — docstring ✓ (private helper)
- [x] `clear_custom_data()` — docstring ✓ (private helper)
- [x] `path_to_string()` — trivial one-liner ✓ (private helper)

### keestart-core/src/keepassxc.rs
- [x] Module docstring ✓
- [x] `KeepassxcError` — docstring + each variant ✓
- [x] `resolve_path()` — docstring ✓
- [x] `resolve_path_with()` — docstring + inline ✓
- [x] `known_install_locations()` (3 platforms) — docstrings ✓
- [x] `validate()` — docstring ✓
- [x] `spawn()` — exhaustive docstring + inline ✓
- [x] `lock()` — docstring ✓
- [x] `lock_with_timeout()` — docstring + inline ✓
- [x] `is_running()` — docstring + zombie filter inline ✓
- [x] `is_running_by_pid()` — docstring + inline (zombie filter, System::new rationale) ✓
- [x] `same_executable()` — inline ✓
- [x] `graceful_terminate()` — docstring + inline (zombie filter in poll loop) ✓
- [x] `request_close()` — docstring ✓
- [x] `request_graceful_close()` — platform docstrings ✓

### keestart-core/src/mac_secure_enclave.rs
- [x] All entities documented ✓

### keestart-core/src/windows_hello.rs
- [x] All entities documented ✓

### keestart-core/src/handover.rs
- [x] All entities documented ✓

---

## keestart/src — Binary crate

### keestart/src/main.rs
- [x] Module docstring ✓
- [x] `main()` — updated to document three modes (`--open`, `--autostart`, GUI) ✓
- [~] `run_login_open()` — needs inline step comments per logical block
- [x] `log()` — docstring ✓
- [x] `load_app_icon()` — docstring ✓

### keestart/src/protector.rs
- [x] All entities documented ✓

### keestart/src/macos_cert.rs
- [x] All entities documented ✓

### keestart/build.rs
- [x] Module + `main()` documented ✓
- [~] `gen_icns()` — size loop needs inline comments
- [~] `gen_ico()` — error path needs inline comment

### keestart/post_build.rs
- [x] Module + `run()` documented ✓
- [~] `copy_dir_recursively()` — no inline comments on recursion
- [~] `find_team_id()` — no docstring, no inline comments

---

## keestart/src/app — GUI modules (12 files)

### keestart/src/app/mod.rs
- [x] Module docstring ✓
- [x] `App` struct — docstrings on all fields ✓
- [x] `Screen` / `ReturnScreen` enums — docstrings ✓
- [x] `App::new(autostart_mode)` — docstring ✓
- [x] `spawn_and_exit()` — full docstring + inline step comments ✓
- [x] `eframe::App` impl — inline comments on throttled lockout, Enter key detection ✓
- [x] `Screen::Locked` handler — inline comments on PIN auth, autostart branch ✓

### keestart/src/app/locked.rs
- [x] Module docstring ✓
- [x] `unlock()` — docstring ✓ (N/A for inline — linear step sequence from docstring)
- [x] `render_key_mismatch()` — docstring + inline on error string matching ✓

### keestart/src/app/initialize.rs
- [x] Module docstring ✓
- [x] `render_initialize()` — docstring ✓ (N/A for inline — dispatch-only, delegates to two/single step)
- [x] `render_two_step_init()` — docstring + inline on each step ✓
- [x] `render_single_step_init()` — docstring + inline on PIN validation, button actions ✓
- [x] `provision_and_seal_thread()` — docstring ✓ (N/A for inline — linear command sequence from docstring)
- [x] `complete_seal_and_store()` — docstring ✓ (N/A for inline — linear command sequence from docstring)

### keestart/src/app/unlocked.rs
- [x] Module docstring ✓
- [x] `MainScreen` struct — docstrings on all fields ✓
- [x] `UnlockedState` — docstrings ✓
- [x] `MainScreen::first_run()` / `unlocked()` — docstrings ✓
- [x] `render_main()` — docstring + inline comments (idle tracking, 1s repaint, tick_switch, cached is_running at 1 Hz) ✓

### keestart/src/app/auth_section.rs
- [x] Module docstring ✓
- [x] `render_protector_row()` — docstring + inline ✓

### keestart/src/app/keepassxc_section.rs
- [x] Module docstring ✓
- [x] `render_keepassxc_section()` — docstring + inline (two-row layout) ✓
- [x] `persist_keepassxc_path()` — docstring + inline comments ✓

### keestart/src/app/entries_section.rs
- [x] Module docstring ✓
- [x] `render_entries()` — docstring + inline on each section (list, buttons, Set active) ✓
- [x] `keepassxc_running()` — docstring ✓ (N/A for inline — one-liner delegating to MainScreen cache)

### keestart/src/app/autostart_section.rs
- [x] Module docstring ✓
- [x] `render_autostart_checkbox()` — docstring + inline on has_active guard, checkbox click vs value-change detection ✓

### keestart/src/app/switch.rs
- [x] Module docstring ✓
- [x] `SwitchPhase` / `SwitchTarget` — docstrings + field docs ✓
- [x] `tick_switch()` — docstring + inline (lock child, process exit, deadline, notification cleanup) ✓
- [x] `spawn_target()` — docstring + inline ✓
- [x] `close_keepassxc()` — docstring + inline ✓
- [x] `reload_active()` — docstring + inline ✓
- [x] `set_active()` — docstring + inline ✓
- [x] `begin_switch()` — docstring + inline ✓

### keestart/src/app/forms.rs
- [x] All entities documented ✓ (not modified in this session)

### keestart/src/app/confirm.rs
- [x] Module docstring ✓
- [x] `render_confirm_remove()` — docstring + inline (auto-deregister, auto-activate logic) ✓
- [x] `render_confirm_switch()` — docstring + inline ✓
- [x] `render_confirm_reset()` — docstring + inline ✓

### keestart/src/app/common.rs
- [x] Module docstring + section comments ✓
- [x] `display_path()` — docstring ✓ (N/A for inline — one-liner)
- [x] `keestart_open_exe_path()` — docstring ✓ (N/A for inline — one-liner)
- [x] `remove_file_if_exists()` — docstring ✓ (N/A for inline — single match)
- [x] `protector_full_label()` — docstring ✓ (N/A — one-liner)
- [x] `protector_threat_tooltip()` — docstring + inline on lockout branching ✓
- [x] `protector_tooltip_unlocked()` — docstring ✓ (N/A — delegates)
- [x] `notify()` — docstring ✓ (N/A — constructor)
- [x] `render_notifications()` — docstring + inline on expire/dismiss logic ✓
- [x] `render_title_bar()` — docstring ✓ (N/A — trivial composition)
- [x] `render_auth_row()` — docstring ✓ (N/A — trivial composition)
- [x] `render_screen_notifications()` — docstring ✓ (N/A — trivial wrapper)
- [x] `perform_reset_all()` — docstring + inline on best-effort vs must-succeed ✓
- [x] `maybe_warn_lockout()` — docstring + inline on guard/remaining attempts ✓

### keestart/src/app/slot_manager.rs
- [x] All entities documented ✓ (not modified in this session)
