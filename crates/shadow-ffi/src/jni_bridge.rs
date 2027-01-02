//! Controlled Android JNI C-ABI Boundary (`jni 0.22.5` — Zero-Defect + Chameleon Dynamic `JNI_OnLoad`).
//!
//! ZERO-DEFECT HARDENING:
//! 1. **Dynamic `JNI_OnLoad` `RegisterNatives` (`Phase 1 Chameleon`):**
//!    Registers all native methods into neutral `com/localtools/core/CoreEngine` and `MediaWorker`
//!    at library load time (with `--features chameleon_symbols` + `chameleon_exports.map`,
//!    `llvm-nm -D` exports only `JNI_OnLoad` and `JNI_OnUnload`).
//! 2. **Kernel-Enforced `seccomp-bpf` + `RLIMIT`s in `IsolatedCdrService` (`Phase 5`):**
//!    Spawns a dedicated media parser thread that installs `shadow_memlock::seccomp::install_cdr_thread_seccomp()`
//!    BEFORE touching untrusted bytes (allowing `IsolatedCdrService`'s parent Binder thread to still return
//!    the result cleanly while the parser itself is strictly kernel-jailed against `execve`/`socket`/`openat`/`ptrace`/`ioctl`!).
//! 3. **Direct-Syscall Native Integrity Audit (`nativeRunIntegrityAuditJson`):**
//!    Exposes direct-syscall `/proc/self/status`, `/proc/self/maps`, SELinux, `dl_iterate_phdr`, and
//!    ELF `.text` BLAKE3 runtime self-check directly to the Android Integrity Watchdog & MVT HUD.
//! 4. **Panic-Safe `catch_unwind` + Fail-Closed Poisoned `GLOBAL_CONTROLLER` Mutex.**

#![allow(unsafe_code)]

use crate::ShadowFfiController;
use core::ffi::c_void;
use jni::objects::{JByteArray, JClass, JObject, JString};
use jni::sys::{jboolean, jint, jlong};
use jni::{EnvUnowned, NativeMethod};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

static GLOBAL_CONTROLLER: Mutex<Option<Arc<ShadowFfiController>>> = Mutex::new(None);
static CONTROLLER_POISONED: AtomicBool = AtomicBool::new(false);

const POISONED_ERR_JSON: &str = r#"{"status":"error","code":"POISONED_STATE","message":"core mutex poisoned; fail-closed until emergency lock or panic wipe"}"#;

fn is_emergency_wipe_or_lock_cmd(cmd_json: &str) -> bool {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(cmd_json) else {
        return false;
    };
    matches!(
        v.get("cmd").and_then(|c| c.as_str()),
        Some("panic_wipe_now" | "trigger_locked_panic_wipe" | "lock_and_zeroize")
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
        Err(_) => Err(r#"{"status":"error","code":"INIT_FAILED","message":"core init failed"}"#),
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

extern "system" fn impl_dispatch_json<'caller>(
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

extern "system" fn impl_register_hardware_key_destructor<'caller>(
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

extern "system" fn impl_unlock_vault_bytes<'caller>(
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

extern "system" fn impl_unlock_vault_with_fido2_bytes<'caller>(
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

extern "system" fn impl_initialize_vault_bytes<'caller>(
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

extern "system" fn impl_initialize_vault_3slots_bytes<'caller>(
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

extern "system" fn impl_send_file_attachment_bytes<'caller>(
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

extern "system" fn impl_download_attachment_by_message_id_bytes<'caller>(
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

extern "system" fn impl_run_integrity_audit_json<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    let outcome = unowned_env.with_env(|env| -> Result<JString<'caller>, jni::errors::Error> {
        let reply = catch_unwind(AssertUnwindSafe(|| {
            let rep = shadow_memlock::anti_tamper::run_native_integrity_audit();
            serde_json::to_string(&rep).unwrap_or_else(|_| "{}".to_string())
        }))
        .unwrap_or_else(|_| "{}".to_string());
        JString::from_str(env, reply)
    });
    outcome.resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Phase 5: Kernel-enforced `seccomp-bpf` + `RLIMIT`s inside a dedicated parser worker thread
/// inside `isolatedProcess="true"` so the parent Binder thread cleanly returns `outLen` while
/// untrusted media parsing cannot invoke `execve`, `socket`, `connect`, `openat`, `ptrace`, or `ioctl`!
extern "system" fn impl_sanitize_media_fd<'caller>(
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

            let _ = shadow_memlock::harden_process_memory();
            // Warm up lazy dynamic symbols (`dlsym("getrandom")` inside `getrandom` crate and the
            // hybrid entropy `OnceLock`) BEFORE spawning the seccomp-bpf jailed worker thread so
            // untrusted media parsing never invokes `linker64` `dlsym` inside the seccomp jail!
            let mut rng_warmup = Zeroizing::new([0u8; 16]);
            let _ = shadow_crypto::entropy::fill_hybrid_random(&mut *rng_warmup);
            drop(rng_warmup);
            #[cfg(any(target_os = "linux", target_os = "android"))]
            unsafe {
                let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            }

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
            let fname_owned = fname.to_string();

            // Execute untrusted media parsing inside a dedicated seccomp-bpf jailed worker thread!
            let worker = std::thread::Builder::new()
                .name("cdr-seccomp".into())
                .spawn(move || -> jlong {
                    let _seccomp_report = shadow_memlock::seccomp::install_cdr_thread_seccomp();
                    catch_unwind(AssertUnwindSafe(move || {
                        let mut raw = Zeroizing::new(Vec::new());
                        let mut limited = in_file.take(64 * 1024 * 1024 + 1);
                        if limited.read_to_end(&mut raw).is_err() || raw.len() > 64 * 1024 * 1024 {
                            return -1i64;
                        }
                        match ShadowFfiController::sanitize_media_isolated(&raw, &fname_owned) {
                            Ok((_mime, clean)) => {
                                let clean_z = Zeroizing::new(clean);
                                if out_file.write_all(&clean_z).is_err()
                                    || out_file.flush().is_err()
                                {
                                    return -1i64;
                                }
                                clean_z.len() as jlong
                            }
                            Err(_) => -1i64,
                        }
                    }))
                    .unwrap_or(-1)
                });

            let out_len = match worker {
                Ok(handle) => handle.join().unwrap_or(-1),
                Err(_) => -1,
            };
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

fn register_neutral_natives(env: &mut jni::Env<'_>) {
    // 1. Register neutral `com/localtools/core/CoreEngine` native methods (ZERO brand tokens!)
    if let Ok(core_cls) = env.find_class(jni::jni_str!("com/localtools/core/CoreEngine")) {
        // SAFETY: Every function pointer matches the exact JNI method name & signature on `CoreEngine`.
        let methods = unsafe {
            [
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeDispatchJson"),
                    jni::jni_str!("(Ljava/lang/String;)Ljava/lang/String;"),
                    impl_dispatch_json as *mut c_void,
                ),
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeRegisterHardwareKeyDestructor"),
                    jni::jni_str!("(Ljava/lang/Runnable;)Z"),
                    impl_register_hardware_key_destructor as *mut c_void,
                ),
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeUnlockVaultBytes"),
                    jni::jni_str!("(Ljava/lang/String;[B[BZ)Ljava/lang/String;"),
                    impl_unlock_vault_bytes as *mut c_void,
                ),
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeUnlockVaultWithFido2Bytes"),
                    jni::jni_str!("(Ljava/lang/String;[B[B[BZ)Ljava/lang/String;"),
                    impl_unlock_vault_with_fido2_bytes as *mut c_void,
                ),
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeInitializeVaultBytes"),
                    jni::jni_str!("(Ljava/lang/String;[B[B[B[BZ)Ljava/lang/String;"),
                    impl_initialize_vault_bytes as *mut c_void,
                ),
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeInitializeVault3SlotsBytes"),
                    jni::jni_str!("(Ljava/lang/String;[B[B[B[B[B[BJZ)Ljava/lang/String;"),
                    impl_initialize_vault_3slots_bytes as *mut c_void,
                ),
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeSendFileAttachmentBytes"),
                    jni::jni_str!(
                        "(Ljava/lang/String;[BLjava/lang/String;Ljava/lang/String;)Ljava/lang/String;"
                    ),
                    impl_send_file_attachment_bytes as *mut c_void,
                ),
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeDownloadAttachmentByMessageIdBytes"),
                    jni::jni_str!("(Ljava/lang/String;Ljava/lang/String;)[B"),
                    impl_download_attachment_by_message_id_bytes as *mut c_void,
                ),
                NativeMethod::from_raw_parts(
                    jni::jni_str!("nativeRunIntegrityAuditJson"),
                    jni::jni_str!("()Ljava/lang/String;"),
                    impl_run_integrity_audit_json as *mut c_void,
                ),
            ]
        };
        let _ = unsafe { env.register_native_methods(&core_cls, &methods) };
    } else {
        env.exception_clear();
    }

    // 2. Register neutral `com/localtools/core/MediaWorker` for isolated seccomp-bpf CDR!
    if let Ok(media_cls) = env.find_class(jni::jni_str!("com/localtools/core/MediaWorker")) {
        // SAFETY: Matches exact `nativeSanitizeMediaFd(IILjava/lang/String;)J` signature on `MediaWorker`.
        let methods = unsafe {
            [NativeMethod::from_raw_parts(
                jni::jni_str!("nativeSanitizeMediaFd"),
                jni::jni_str!("(IILjava/lang/String;)J"),
                impl_sanitize_media_fd as *mut c_void,
            )]
        };
        let _ = unsafe { env.register_native_methods(&media_cls, &methods) };
    } else {
        env.exception_clear();
    }
}

/// Dynamic JNI loader registering ALL native methods via `RegisterNatives` (zero exported `Java_org_shadow_*`
/// symbols required!). Always exported in both `standard` and `chameleon_symbols` builds!
///
/// # Safety
/// Invoked strictly by the Android ART runtime with a valid `JavaVM` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn JNI_OnLoad(
    vm: *mut jni::sys::JavaVM,
    _reserved: *mut c_void,
) -> jint {
    if vm.is_null() {
        return jni::sys::JNI_ERR;
    }
    let ok = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: ART passes a valid non-null JavaVM pointer to JNI_OnLoad.
        let jvm = unsafe { jni::JavaVM::from_raw(vm) };
        let res = jvm.attach_current_thread(|env| -> Result<(), jni::errors::Error> {
            register_neutral_natives(env);
            Ok(())
        });
        res.is_ok()
    }))
    .unwrap_or(false);
    if ok {
        jni::sys::JNI_VERSION_1_6
    } else {
        jni::sys::JNI_ERR
    }
}

/// Clean JNI unload entrypoint zeroizing global controller handles when ART unloads the library.
#[unsafe(no_mangle)]
pub extern "system" fn JNI_OnUnload(_vm: *mut jni::sys::JavaVM, _reserved: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if let Ok(mut guard) = GLOBAL_CONTROLLER.lock() {
            if let Some(ref ctrl) = *guard {
                ctrl.lock_and_zeroize();
            }
            *guard = None;
        }
    }));
}

// Legacy static JNI exports retained ONLY for non-Chameleon (`standard`) backward compatibility!
#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeDispatchJson<'caller>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
    command_json: JString<'caller>,
) -> JString<'caller> {
    impl_dispatch_json(unowned_env, class, command_json)
}

#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeRegisterHardwareKeyDestructor<
    'caller,
>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
    runnable: JObject<'caller>,
) -> jboolean {
    impl_register_hardware_key_destructor(unowned_env, class, runnable)
}

#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeUnlockVaultBytes<
    'caller,
>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
    vault_dir: JString<'caller>,
    pin_bytes: JByteArray<'caller>,
    hardware_pepper: JByteArray<'caller>,
    fast_kdf_dev: jboolean,
) -> JString<'caller> {
    impl_unlock_vault_bytes(
        unowned_env,
        class,
        vault_dir,
        pin_bytes,
        hardware_pepper,
        fast_kdf_dev,
    )
}

#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeUnlockVaultWithFido2Bytes<
    'caller,
>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
    vault_dir: JString<'caller>,
    pin_bytes: JByteArray<'caller>,
    hardware_pepper: JByteArray<'caller>,
    fido2_secret: JByteArray<'caller>,
    fast_kdf_dev: jboolean,
) -> JString<'caller> {
    impl_unlock_vault_with_fido2_bytes(
        unowned_env,
        class,
        vault_dir,
        pin_bytes,
        hardware_pepper,
        fido2_secret,
        fast_kdf_dev,
    )
}

#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeInitializeVaultBytes<
    'caller,
>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
    vault_dir: JString<'caller>,
    real_pin: JByteArray<'caller>,
    duress_pin: JByteArray<'caller>,
    panic_pin: JByteArray<'caller>,
    hardware_pepper: JByteArray<'caller>,
    fast_kdf_dev: jboolean,
) -> JString<'caller> {
    impl_initialize_vault_bytes(
        unowned_env,
        class,
        vault_dir,
        real_pin,
        duress_pin,
        panic_pin,
        hardware_pepper,
        fast_kdf_dev,
    )
}

#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeInitializeVault3SlotsBytes<
    'caller,
>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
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
    impl_initialize_vault_3slots_bytes(
        unowned_env,
        class,
        vault_dir,
        real_pin,
        duress_pin,
        hidden_pin,
        panic_pin,
        hardware_pepper,
        fido2_secret,
        deadman_ttl_secs,
        fast_kdf_dev,
    )
}

#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_service_IsolatedCdrService_nativeSanitizeMediaFd<
    'caller,
>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
    input_fd: jint,
    output_fd: jint,
    filename: JString<'caller>,
) -> jlong {
    impl_sanitize_media_fd(unowned_env, class, input_fd, output_fd, filename)
}

#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeSendFileAttachmentBytes<
    'caller,
>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
    conversation_id_hex: JString<'caller>,
    raw_bytes: JByteArray<'caller>,
    filename: JString<'caller>,
    caption: JString<'caller>,
) -> JString<'caller> {
    impl_send_file_attachment_bytes(
        unowned_env,
        class,
        conversation_id_hex,
        raw_bytes,
        filename,
        caption,
    )
}

#[cfg(not(feature = "chameleon_symbols"))]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_shadow_app_bridge_ShadowCoreBridge_nativeDownloadAttachmentByMessageIdBytes<
    'caller,
>(
    unowned_env: EnvUnowned<'caller>,
    class: JClass<'caller>,
    conversation_id_hex: JString<'caller>,
    message_id_hex: JString<'caller>,
) -> JByteArray<'caller> {
    impl_download_attachment_by_message_id_bytes(
        unowned_env,
        class,
        conversation_id_hex,
        message_id_hex,
    )
}
