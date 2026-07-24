# KeeStart Coding Style Checklist

Each entity needs:
- **Docstring** (/// or //!) explaining WHAT and WHY
- **Inline comments** (//) on every logical code block explaining HOW

Legend: `[ ]` = not started, `[~]` = partially done (docstring OR inline comments exist, not both), `[x]` = complete (both exist)

---

## keestart-core

### keestart-core/src/lib.rs
- [x] Module docstring ✓

### keestart-core/src/autostart.rs
- [x] Module docstring ✓
- [x] `pub enum AutostartError` — docstring + each variant ✓
- [x] `register()` / `deregister()` / `is_registered()` — docstrings ✓
- [~] Windows `mod platform` — `register()`/`deregister()`/`is_registered()` need inline comments
- [~] macOS `mod platform` — `plist_path()`, `register()`, `deregister()`, `is_registered()` need inline comments
- [~] Linux `mod platform` — `desktop_entry_path()`, `register()`, `deregister()`, `is_registered()` need inline comments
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
- [x] All 17 entities documented ✓ (14 public + 4 tighten_* functions)

### keestart-core/src/kdbx.rs
- [x] All 22 public entities documented ✓
- [ ] `Store::get_custom_data_string()` — no docstring (private helper)
- [ ] `Store::set_custom_data_string()` — no docstring (private helper)
- [ ] `Store::clear_custom_data()` — no docstring (private helper)
- [ ] `path_to_string()` — no docstring (private helper)

### keestart-core/src/keepassxc.rs
- [x] Module docstring ✓
- [x] `KeepassxcError` — docstring + each variant ✓
- [x] `resolve_path()` — docstring ✓
- [x] `resolve_path_with()` — docstring + inline ✓
- [x] `known_install_locations()` (3 platforms) — docstrings ✓
- [x] `validate()` — docstring ✓
- [x] `spawn()` — exhaustive docstring + inline step comments ✓
- [x] `lock()` — docstring ✓
- [x] `lock_with_timeout()` — docstring + inline loop comments ✓
- [x] `is_running()` — (platform functions, well-scoped)
- [x] `is_running_by_pid()` — inline comments ✓
- [x] `same_executable()` — inline comments ✓
- [x] `graceful_terminate()` — inline comments ✓
- [x] `request_close()` — docstring ✓
- [x] `request_graceful_close()` — platform docstrings ✓

### keestart-core/src/mac_secure_enclave.rs
- [x] Module docstring (extensive) ✓
- [x] `MacSecureEnclaveProtector` — docstring + fields ✓
- [x] `MacSecureEnclaveProtector::new()` — docstring ✓
- [x] `capability()` — inline comments ✓
- [x] `provision()` — inline comments ✓
- [x] `wrap()` — inline comments ✓
- [x] `unwrap()` — inline comments ✓
- [x] `delete()` — inline comments ✓
- [x] `get_or_create_cached_key()` — inline comments ✓
- [x] `create_sep_key()` — docstring ✓
- [x] `make_key_options()` — (simple builder, self-documenting)
- [x] `build_access_control()` — inline comments ✓
- [x] `find_key()` / `delete_key()` — (self-documenting search)
- [x] `classify_sep_error()` — inline comments ✓

### keestart-core/src/windows_hello.rs
- [x] Module docstring (detailed design rationale) ✓
- [x] `WindowsHelloProtector` — docstring ✓
- [x] All `Protector` trait methods — docstrings + inline ✓
- [x] `sign_challenge()` / `allow_foreground_steal()` / `derive_cipher()` — docstrings + inline ✓
- [x] `bytes_to_ibuffer()` / `ibuffer_to_bytes()` / `decode_hex()` / `status_to_result()` / `to_backend_error()` — docstrings ✓

### keestart-core/src/handover.rs
- [x] All entities documented ✓

---

## keestart/src — Binary crate

### keestart/src/main.rs
- [x] All 6 entities fully documented ✓

### keestart/src/protector.rs
- [x] All entities documented ✓

### keestart/src/macos_cert.rs
- [x] All 21 functions + 1 enum documented ✓

### keestart/build.rs
- [x] Module + `main()` documented ✓
- [x] `gen_icns()` / `gen_ico()` — docstrings ✓
- [~] `gen_icns()` — size loop needs inline comments on resize/serialization
- [~] `gen_ico()` — encode_as_png error path needs inline comment

### keestart/post_build.rs
- [x] Module + `run()` documented ✓
- [x] `copy_dir_recursively()` — docstring ✓
- [~] `copy_dir_recursively()` — no inline comments on recursion
- [~] `find_team_id()` — no docstring, no inline comments

---

## keestart/src/app — GUI modules (12 files)

All 12 GUI modules are **100% complete** — every entity has both docstrings and inline comments.
