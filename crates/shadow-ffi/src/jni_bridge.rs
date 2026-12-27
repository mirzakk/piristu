//! Controlled Android JNI C-ABI Boundary (`jni 0.22.5` — Zero-Defect Hardened).
//!
//! ZERO-DEFECT HARDENING:
//! 1. **Panic-Safe `catch_unwind` on EVERY JNI Entrypoint:** Rust panics NEVER unwind across
//!    `extern "system"` C-ABI boundaries into ART!
//! 2. **Fail-Closed Poisoned `GLOBAL_CONTROLLER` Mutex:** If any internal panic poisons the mutex,
//!    all normal JNI commands fail closed (`POISONED_STATE`) instead of operating on partially
//!    mutated state; ONLY emergency `panic_wipe_now` / `trigger_locked_panic_wipe` / `lock_vault`
//!    commands are permitted to recover the lock to shred keys and reset the controller!
//! 3. **Zero-UB `nativeSanitizeMediaFd`:** Uses symbolic `libc::PR_SET_NO_NEW_PRIVS` &
//!    `libc::PR_SET_DUMPABLE`, rejects `input_fd == output_fd`, closes single valid FDs on error,
//!    and wraps both `raw` and `clean` media buffers in `Zeroizing`!
//! 4. **Zero-String-Leak ByteArray JNI Entrypoints** for Vault 3-slot init, FIDO2 unlock,
//!    StrongBox Hardware Key Destructor callback, and `ParcelFileDescriptor` CDR streaming.

#![allow(unsafe_code)]

use crate::ShadowFfiController;
use jni::EnvUnowned;
use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::sys::{jboolean, jint, jlong};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

static GLOBAL_CONTROLLER: Mutex<Option<Arc<ShadowFfiController>>> = Mutex::new(None);
static CONTROLLER_POISONED: AtomicBool = AtomicBool::new(false);

const POISONED_ERR_JSON: &str = r#"{"status":"error","code":"POISONED_STATE","message":"Rust core mutex poisoned; fail-closed until emergency lock or panic wipe"}"#;

fn is_emergency_wipe_or_lock_cmd(cmd_json: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(cmd_json) else {
        return false;
    };
    matches!(
        v.get("cmd").and_then(|c| c.as_str()),
        Some("panic_wipe_now" | "trigger_locked_panic_wipe" | "lock_vault" | "lock_and_zeroize")
    )
}

fn controller() -> Result<Arc<ShadowFfiController>, &'static str> {
    if CONTROLLER_POISONED.load(Ordering::Acquire) {
        return Err(POISONED_ERR_JSON);
    }
    let mut guard = match GLOBAL_CONTROLLER.lock() {
        Ok(g) => g,
        Err(_) => {
            CONTROLLER_POISONED.store(true, Ordering::Release);
            return Err(POISONED_ERR_JSON);
        }
    };
    if let Some(ref existing) = *guard {
        return Ok(Arc::clone(existing));
    }
    let _ = shadow_memlock::harden_process_memory();
    match ShadowFfiController::new() {
        Ok(ctrl) => {
            let arc = Arc::new(ctrl);
            *guard = Some(Arc::clone(&arc));
            Ok(arc)
        }
        Err(_) => {
            Err(r#"{"status":"error","code":"INIT_FAILED","message":"Rust core init failed"}"#)
        }
    }
}

fn dispatch_with_poison_guard(cmd_json: &str) -> String {
    if CONTROLLER_POISONED.load(Ordering::Acquire) {
        if !is_emergency_wipe_or_lock_cmd(cmd_json) {
            return POISONED_ERR_JSON.to_string();
        }
        let mut guard = GLOBAL_CONTROLLER
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let reply = if let Some(ref existing) = *guard {
            catch_unwind(AssertUnwindSafe(|| existing.dispatch_json(cmd_json)))
                .unwrap_or_else(|_| panic_json_fallback())
        } else {
            POISONED_ERR_JSON.to_string()
        };
        // Drop potentially corrupted controller instance after emergency lock/wipe!
        *guard = None;
        GLOBAL_CONTROLLER.clear_poison();
        CONTROLLER_POISONED.store(false, Ordering::Release);
        return reply;
    }
    match controller() {
        Ok(ctrl) => ctrl.dispatch_json(cmd_json),
        Err(err_json) => err_json.to_string(),
    }
}

fn jstring_to_zeroizing(
    env: &mut jni::Env<'_>,
    s: &JString<'_>,
) -> Result<Zeroizing<String>, jni::errors::Error> {
    if s.is_null() {
        return Ok(Zeroizing::new(String::new()));
    }
    Ok(Zeroizing::new(s.try_to_string(env)?))
}

fn jbytes_to_zeroizing(
    env: &mut jni::Env<'_>,
    arr: &JByteArray<'_>,
) -> Result<Zeroizing<Vec<u8>>, jni::errors::Error> {
    if arr.is_null() {
        return Ok(Zeroizing::new(Vec::new()));
    }
    Ok(Zeroizing::new(env.convert_byte_array(arr)?))
}

fn panic_json_fallback() -> String {
    CONTROLLER_POISONED.store(true, Ordering::Release);
    r#"{"status":"error","code":"PANIC_CAUGHT","message":"internal panic caught safely at JNI boundary"}"#
        .to_string()
}

/// JNI export for `org.shadow.app.bridge.ShadowCoreBridge.nativeDispatchJson(String): String`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeDispatchJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    command_json: JString<'caller>,
) -> JString<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<JString<'caller>, jni::errors::Error> {
        let cmd_str = jstring_to_zeroizing(env, &command_json)?;
        let reply = catch_unwind(AssertUnwindSafe(|| dispatch_with_poison_guard(&cmd_str)))
            .unwrap_or_else(|_| panic_json_fallback());
        JString::from_str(env, reply)
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Register a Kotlin `Runnable` callback invoked synchronously from Rust whenever a panic wipe
/// or dead-man shred fires (physically destroying Android StrongBox key & pepper, `MIS-05`)!
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeRegisterHardwareKeyDestructor<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    runnable: JObject<'caller>,
) -> jboolean {
    let outcome = unowned_env.with_env(|env| -> Result<jboolean, jni::errors::Error> {
        if runnable.is_null() {
            return Ok(false);
        }
        let jvm = env.get_java_vm()?;
        let global_cb = env.new_global_ref(runnable)?;
        let hook: shadow_vault::HardwareKeyDestructor = Arc::new(move || {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                let _ = jvm.attach_current_thread(|cb_env| -> Result<(), jni::errors::Error> {
                    let _ = cb_env.call_method(
                        global_cb.as_obj(),
                        jni::jni_str!("run"),
                        jni::jni_sig!("()V"),
                        &[],
                    );
                    Ok(())
                });
            }));
        });
        let ok = catch_unwind(AssertUnwindSafe(|| {
            controller()
                .ok()
                .is_some_and(|ctrl| ctrl.register_hardware_key_destructor(hook).is_ok())
        }))
        .unwrap_or(false);
        Ok(ok)
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Zero-String-Leak JNI export for `ShadowCoreBridge.nativeUnlockVaultBytes(...)`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeUnlockVaultBytes<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    vault_dir: JString<'caller>,
    pin_bytes: JByteArray<'caller>,
    hardware_pepper: JByteArray<'caller>,
    fast_kdf_dev: jboolean,
) -> JString<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<JString<'caller>, jni::errors::Error> {
        let dir = jstring_to_zeroizing(env, &vault_dir)?;
        let pin = jbytes_to_zeroizing(env, &pin_bytes)?;
        let hw = jbytes_to_zeroizing(env, &hardware_pepper)?;

        let reply = catch_unwind(AssertUnwindSafe(|| match controller() {
            Ok(ctrl) => ctrl.unlock_vault_raw_bytes(&dir, &pin, &hw, fast_kdf_dev),
            Err(err_json) => err_json.to_string(),
        }))
        .unwrap_or_else(|_| panic_json_fallback());
        JString::from_str(env, reply)
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Zero-String-Leak JNI export for `ShadowCoreBridge.nativeUnlockVaultWithFido2Bytes(...)` (`FUT-12`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeUnlockVaultWithFido2Bytes<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    vault_dir: JString<'caller>,
    pin_bytes: JByteArray<'caller>,
    hardware_pepper: JByteArray<'caller>,
    fido2_secret: JByteArray<'caller>,
    fast_kdf_dev: jboolean,
) -> JString<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<JString<'caller>, jni::errors::Error> {
        let dir = jstring_to_zeroizing(env, &vault_dir)?;
        let pin = jbytes_to_zeroizing(env, &pin_bytes)?;
        let hw = jbytes_to_zeroizing(env, &hardware_pepper)?;
        let f2 = jbytes_to_zeroizing(env, &fido2_secret)?;
        let f2_opt = if f2.is_empty() {
            None
        } else {
            Some(f2.as_slice())
        };
        let reply = catch_unwind(AssertUnwindSafe(|| match controller() {
            Ok(ctrl) => {
                ctrl.unlock_vault_with_fido2_raw_bytes(&dir, &pin, &hw, f2_opt, fast_kdf_dev)
            }
            Err(err_json) => err_json.to_string(),
        }))
        .unwrap_or_else(|_| panic_json_fallback());
        JString::from_str(env, reply)
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Zero-String-Leak JNI export for `ShadowCoreBridge.nativeInitializeVaultBytes(...)` (2-slot compat).
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeInitializeVaultBytes<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    vault_dir: JString<'caller>,
    real_pin: JByteArray<'caller>,
    duress_pin: JByteArray<'caller>,
    panic_pin: JByteArray<'caller>,
    hardware_pepper: JByteArray<'caller>,
    fast_kdf_dev: jboolean,
) -> JString<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<JString<'caller>, jni::errors::Error> {
        let dir = jstring_to_zeroizing(env, &vault_dir)?;
        let real_b = jbytes_to_zeroizing(env, &real_pin)?;
        let duress_b = jbytes_to_zeroizing(env, &duress_pin)?;
        let panic_b = jbytes_to_zeroizing(env, &panic_pin)?;
        let hw_b = jbytes_to_zeroizing(env, &hardware_pepper)?;

        let duress_opt = (!duress_b.is_empty()).then_some(duress_b.as_slice());
        let panic_opt = (!panic_b.is_empty()).then_some(panic_b.as_slice());

        let reply = catch_unwind(AssertUnwindSafe(|| match controller() {
            Ok(ctrl) => ctrl.initialize_vault_raw_bytes(
                &dir,
                &real_b,
                duress_opt,
                panic_opt,
                &hw_b,
                fast_kdf_dev,
            ),
            Err(err_json) => err_json.to_string(),
        }))
        .unwrap_or_else(|_| panic_json_fallback());
        JString::from_str(env, reply)
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Zero-String-Leak 3-Slot (`Real`, `DuressDecoy`, `HiddenSecondary`) + FIDO2 + Dead-Man TTL JNI init (`MIS-06`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeInitializeVault3SlotsBytes<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    vault_dir: JString<'caller>,
    real_pin: JByteArray<'caller>,
    duress_pin: JByteArray<'caller>,
    hidden_pin: JByteArray<'caller>,
    panic_pin: JByteArray<'caller>,
    hardware_pepper: JByteArray<'caller>,
    fido2_secret: JByteArray<'caller>,
    deadman_ttl_secs: jlong,
    fast_kdf_dev: jboolean,
) -> JString<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<JString<'caller>, jni::errors::Error> {
        let dir = jstring_to_zeroizing(env, &vault_dir)?;
        let real_b = jbytes_to_zeroizing(env, &real_pin)?;
        let duress_b = jbytes_to_zeroizing(env, &duress_pin)?;
        let hidden_b = jbytes_to_zeroizing(env, &hidden_pin)?;
        let panic_b = jbytes_to_zeroizing(env, &panic_pin)?;
        let hw_b = jbytes_to_zeroizing(env, &hardware_pepper)?;
        let f2_b = jbytes_to_zeroizing(env, &fido2_secret)?;

        let duress_opt = (!duress_b.is_empty()).then_some(duress_b.as_slice());
        let hidden_opt = (!hidden_b.is_empty()).then_some(hidden_b.as_slice());
        let panic_opt = (!panic_b.is_empty()).then_some(panic_b.as_slice());
        let f2_opt = (!f2_b.is_empty()).then_some(f2_b.as_slice());
        let ttl_opt = if deadman_ttl_secs > 0 {
            Some(crate::normalize_deadman_ttl(deadman_ttl_secs as u64))
        } else {
            None
        };

        let reply = catch_unwind(AssertUnwindSafe(|| match controller() {
            Ok(ctrl) => ctrl.initialize_vault_3slots_raw_bytes(
                &dir,
                &real_b,
                duress_opt,
                hidden_opt,
                panic_opt,
                &hw_b,
                f2_opt,
                ttl_opt,
                fast_kdf_dev,
            ),
            Err(err_json) => err_json.to_string(),
        }))
        .unwrap_or_else(|_| panic_json_fallback());
        JString::from_str(env, reply)
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// VLN-29 + FFI-01 + FAZ 4 FIX: Zero-UB, Zero-FD-Leak, Zero-Binder-Limit `ParcelFileDescriptor` streaming CDR!
/// - Removes legacy 1 MiB Binder `nativeSanitizeMediaBytes` path completely!
/// - Applies process-level hardening (`PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`)
///   inside the `isolatedProcess="true"` worker BEFORE touching untrusted media bytes!
/// - Rejects `input_fd == output_fd` BEFORE wrapping in `File::from_raw_fd` (defeats double-close UB!).
/// - Closes any single valid FD when the other FD is negative (defeats FD leak!).
/// - Wraps both `raw` and `clean` buffers in `Zeroizing` + `catch_unwind`!
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_service_IsolatedCdrService_nativeSanitizeMediaFd<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    input_fd: jint,
    output_fd: jint,
    filename: JString<'caller>,
) -> jlong {
    let outcome = unowned_env.with_env(|env| -> Result<jlong, jni::errors::Error> {
        let fname = jstring_to_zeroizing(env, &filename)?;
        #[cfg(unix)]
        {
            use std::io::{Read, Write};
            use std::os::unix::io::FromRawFd;

            // Process-level hardening inside isolatedProcess="true" sandbox before touching untrusted bytes!
            let _ = shadow_memlock::harden_process_memory();
            #[cfg(any(target_os = "linux", target_os = "android"))]
            unsafe {
                let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            }

            // FFI-01 FIX: Close single valid FD if the other is negative, AND reject identical FDs!
            if input_fd < 0 || output_fd < 0 || input_fd == output_fd {
                if input_fd >= 0 {
                    // SAFETY: Ownership of detached FD was transferred by caller; closing once prevents leak.
                    let _ = unsafe { std::fs::File::from_raw_fd(input_fd) };
                }
                if output_fd >= 0 && output_fd != input_fd {
                    // SAFETY: Distinct valid FD owned by caller; closing once prevents leak.
                    let _ = unsafe { std::fs::File::from_raw_fd(output_fd) };
                }
                return Ok(-1);
            }
            // SAFETY: Both FDs are >= 0, distinct, and freshly detached via `ParcelFileDescriptor.detachFd()`.
            let in_file = unsafe { std::fs::File::from_raw_fd(input_fd) };
            let mut out_file = unsafe { std::fs::File::from_raw_fd(output_fd) };

            let out_len = catch_unwind(AssertUnwindSafe(move || {
                let mut raw = Zeroizing::new(Vec::new());
                let mut limited = in_file.take(64 * 1024 * 1024 + 1);
                if limited.read_to_end(&mut raw).is_err() || raw.len() > 64 * 1024 * 1024 {
                    return -1i64;
                }
                match ShadowFfiController::sanitize_media_isolated(&raw, &fname) {
                    Ok((_mime, clean)) => {
                        let clean_z = Zeroizing::new(clean);
                        if out_file.write_all(&clean_z).is_err() || out_file.flush().is_err() {
                            return -1i64;
                        }
                        clean_z.len() as jlong
                    }
                    Err(_) => -1i64,
                }
            }))
            .unwrap_or(-1);
            Ok(out_len)
        }
        #[cfg(not(unix))]
        {
            let _ = (input_fd, output_fd, fname);
            Ok(-1)
        }
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Zero-String-Leak JNI attachment upload directly from a zeroizable JVM `ByteArray`!
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeSendFileAttachmentBytes<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    conversation_id_hex: JString<'caller>,
    raw_bytes: JByteArray<'caller>,
    filename: JString<'caller>,
    caption: JString<'caller>,
) -> JString<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<JString<'caller>, jni::errors::Error> {
        let cid = jstring_to_zeroizing(env, &conversation_id_hex)?;
        let raw = jbytes_to_zeroizing(env, &raw_bytes)?;
        let fname = jstring_to_zeroizing(env, &filename)?;
        let cap_z = jstring_to_zeroizing(env, &caption)?;
        let cap_opt = if cap_z.is_empty() {
            None
        } else {
            Some(cap_z.to_string())
        };
        let reply = catch_unwind(AssertUnwindSafe(|| match controller() {
            Ok(ctrl) => ctrl.send_file_attachment_raw_bytes(&cid, &raw, &fname, cap_opt),
            Err(err_json) => err_json.to_string(),
        }))
        .unwrap_or_else(|_| panic_json_fallback());
        JString::from_str(env, reply)
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Zero-Key-Leakage & Zero-String-Leak JNI attachment download returning a raw `ByteArray` directly!
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeDownloadAttachmentByMessageIdBytes<
    'caller,
>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    conversation_id_hex: JString<'caller>,
    message_id_hex: JString<'caller>,
) -> JByteArray<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<JByteArray<'caller>, jni::errors::Error> {
        let cid = jstring_to_zeroizing(env, &conversation_id_hex)?;
        let mid = jstring_to_zeroizing(env, &message_id_hex)?;
        let result = catch_unwind(AssertUnwindSafe(|| match controller() {
            Ok(ctrl) => ctrl.download_attachment_by_message_id_raw_bytes(&cid, &mid),
            Err(_) => Err(shadow_types::ShadowError::VaultAuthFailed),
        }));
        match result {
            Ok(Ok(bytes)) => {
                let bytes_z = Zeroizing::new(bytes);
                env.byte_array_from_slice(&bytes_z)
            }
            _ => env.byte_array_from_slice(&[]),
        }
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}
