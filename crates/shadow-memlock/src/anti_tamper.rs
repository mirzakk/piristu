//! Direct-Syscall Native Anti-Tamper, Frida/Rootkit Maps Scanner & `.text` ELF BLAKE3 Integrity Monitor.
//!
//! Bypasses Java/ART and `libc` PLT/GOT function hooks on Linux/Android (`aarch64` `svc #0` &
//! `x86_64` `syscall`, plus direct `SYS_openat`/`SYS_read`/`SYS_close` on `arm32`) to inspect:
//! 1. `/proc/self/status` (`TracerPid != 0` ptrace attachment)
//! 2. `/sys/fs/selinux/enforce` (SELinux permissive downgrade)
//! 3. `/proc/self/maps` & `dl_iterate_phdr` (Frida, GumJS, LSPosed, Zygisk, Magisk, Substrate, `/data/local/tmp/*.so`)
//! 4. Runtime BLAKE3 self-hash of our own loaded ELF executable segment vs. boot baseline (catches inline hook trampolines!)

use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "linux", target_os = "android"))]
use std::sync::OnceLock;

/// Structured report emitted by `run_native_integrity_audit()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeIntegrityReport {
    pub direct_syscalls_used: bool,
    pub tracer_pid: i32,
    pub tracer_attached: bool,
    pub selinux_permissive: bool,
    pub suspicious_maps_found: bool,
    pub injected_library_found: bool,
    pub code_segment_verified: bool,
    pub code_segment_tampered: bool,
    pub code_segment_bytes: usize,
    pub findings: Vec<String>,
}

impl NativeIntegrityReport {
    pub fn has_tamper(&self) -> bool {
        self.tracer_attached
            || self.selinux_permissive
            || self.suspicious_maps_found
            || self.injected_library_found
            || self.code_segment_tampered
    }
}

const SUSPICIOUS_TOKENS: &[&str] = &[
    "frida",
    "gum-js",
    "linjector",
    "lsposed",
    "edxposed",
    "xposed",
    "zygisk",
    "magisk",
    "substrate",
    "riru",
    "shamiko",
    "libhook",
    "/data/local/tmp/",
    "/data/adb/",
];

/// Pure parser for `/proc/self/status` `TracerPid:` line (unit-tested on all platforms).
pub fn parse_tracer_pid(proc_status: &str) -> i32 {
    for line in proc_status.lines() {
        if let Some(rest) = line.strip_prefix("TracerPid:") {
            return rest.trim().parse::<i32>().unwrap_or(0);
        }
    }
    0
}

/// Pure scanner for `/proc/self/maps` detecting injected spyware/instrumentation libraries.
pub fn scan_maps_for_tamper(maps_text: &str) -> Vec<String> {
    let mut hits = Vec::new();
    for line in maps_text.lines() {
        let lower = line.to_ascii_lowercase();
        for &tok in SUSPICIOUS_TOKENS {
            if lower.contains(tok) {
                let path = line.split_whitespace().last().unwrap_or(tok);
                let tag = format!("maps:{tok}:{path}");
                if !hits.contains(&tag) && hits.len() < 16 {
                    hits.push(tag);
                }
                break;
            }
        }
    }
    hits
}

/// Pure classifier for `dl_iterate_phdr` shared-object paths.
pub fn is_suspicious_library_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    SUSPICIOUS_TOKENS.iter().any(|&tok| lower.contains(tok))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_native {
    use super::*;
    use std::ffi::CStr;

    static BASELINE_TEXT_HASH: OnceLock<Option<([u8; 32], usize)>> = OnceLock::new();

    const AT_FDCWD: isize = -100;
    const O_RDONLY: isize = 0;

    #[cfg(target_arch = "aarch64")]
    unsafe fn raw_openat_ro(path_cstr: *const u8) -> isize {
        let ret: isize;
        unsafe {
            core::arch::asm!(
                "svc #0",
                in("x8") 56usize, // __NR_openat
                inout("x0") AT_FDCWD => ret,
                in("x1") path_cstr,
                in("x2") O_RDONLY,
                in("x3") 0usize,
                options(nostack)
            );
        }
        ret
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn raw_read(fd: isize, buf: *mut u8, count: usize) -> isize {
        let ret: isize;
        unsafe {
            core::arch::asm!(
                "svc #0",
                in("x8") 63usize, // __NR_read
                inout("x0") fd => ret,
                in("x1") buf,
                in("x2") count,
                options(nostack)
            );
        }
        ret
    }

    #[cfg(target_arch = "aarch64")]
    unsafe fn raw_close(fd: isize) -> isize {
        let ret: isize;
        unsafe {
            core::arch::asm!(
                "svc #0",
                in("x8") 57usize, // __NR_close
                inout("x0") fd => ret,
                options(nostack)
            );
        }
        ret
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn raw_openat_ro(path_cstr: *const u8) -> isize {
        let ret: isize;
        unsafe {
            core::arch::asm!(
                "syscall",
                inout("rax") 257isize => ret, // __NR_openat
                in("rdi") AT_FDCWD,
                in("rsi") path_cstr,
                in("rdx") O_RDONLY,
                in("r10") 0usize,
                out("rcx") _,
                out("r11") _,
                options(nostack)
            );
        }
        ret
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn raw_read(fd: isize, buf: *mut u8, count: usize) -> isize {
        let ret: isize;
        unsafe {
            core::arch::asm!(
                "syscall",
                inout("rax") 0isize => ret, // __NR_read
                in("rdi") fd,
                in("rsi") buf,
                in("rdx") count,
                out("rcx") _,
                out("r11") _,
                options(nostack)
            );
        }
        ret
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn raw_close(fd: isize) -> isize {
        let ret: isize;
        unsafe {
            core::arch::asm!(
                "syscall",
                inout("rax") 3isize => ret, // __NR_close
                in("rdi") fd,
                out("rcx") _,
                out("r11") _,
                options(nostack)
            );
        }
        ret
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    unsafe fn raw_openat_ro(path_cstr: *const u8) -> isize {
        unsafe {
            libc::syscall(
                libc::SYS_openat,
                AT_FDCWD as libc::c_long,
                path_cstr as *const libc::c_char,
                O_RDONLY as libc::c_long,
                0 as libc::c_long,
            ) as isize
        }
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    unsafe fn raw_read(fd: isize, buf: *mut u8, count: usize) -> isize {
        unsafe { libc::syscall(libc::SYS_read, fd as libc::c_long, buf, count) as isize }
    }

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    unsafe fn raw_close(fd: isize) -> isize {
        unsafe { libc::syscall(libc::SYS_close, fd as libc::c_long) as isize }
    }

    /// Read up to `max_bytes` from a NUL-terminated path via direct kernel syscalls (bypasses `libc::open/read` hooks!).
    fn direct_read_proc_file(path_nul: &[u8], max_bytes: usize) -> Option<String> {
        if path_nul.last() != Some(&0) {
            return None;
        }
        // SAFETY: `path_nul` is NUL-terminated; raw syscalls write strictly within `chunk`.
        let fd = unsafe { raw_openat_ro(path_nul.as_ptr()) };
        if fd < 0 {
            return None;
        }
        let mut out = Vec::with_capacity(4096.min(max_bytes));
        let mut chunk = [0u8; 4096];
        while out.len() < max_bytes {
            let want = (max_bytes - out.len()).min(chunk.len());
            let n = unsafe { raw_read(fd, chunk.as_mut_ptr(), want) };
            if n <= 0 {
                break;
            }
            out.extend_from_slice(&chunk[..(n as usize)]);
        }
        unsafe {
            let _ = raw_close(fd);
        }
        Some(String::from_utf8_lossy(&out).into_owned())
    }

    struct PhdrScanCtx {
        self_addr: usize,
        injected_hits: Vec<String>,
        self_exec_hash: Option<([u8; 32], usize)>,
    }

    unsafe extern "C" fn phdr_callback(
        info: *mut libc::dl_phdr_info,
        _size: libc::size_t,
        data: *mut libc::c_void,
    ) -> libc::c_int {
        if info.is_null() || data.is_null() {
            return 0;
        }
        // SAFETY: Provided by kernel/dynamic linker inside `dl_iterate_phdr`.
        let ctx = unsafe { &mut *(data as *mut PhdrScanCtx) };
        let inf = unsafe { &*info };

        if !inf.dlpi_name.is_null() {
            let cstr = unsafe { CStr::from_ptr(inf.dlpi_name) };
            if let Ok(name) = cstr.to_str()
                && !name.is_empty()
                && is_suspicious_library_path(name)
                && ctx.injected_hits.len() < 16
            {
                let tag = format!("dl:{name}");
                if !ctx.injected_hits.contains(&tag) {
                    ctx.injected_hits.push(tag);
                }
            }
        }

        // Hash our own ELF's executable PT_LOAD segment (`PF_X = 1`, `PT_LOAD = 1`) to detect inline hooks!
        const ELF_PT_LOAD: u32 = 1;
        const ELF_PF_X: u32 = 1;
        if ctx.self_exec_hash.is_none() && !inf.dlpi_phdr.is_null() && inf.dlpi_phnum > 0 {
            let base = inf.dlpi_addr as usize;
            let phdrs =
                unsafe { core::slice::from_raw_parts(inf.dlpi_phdr, inf.dlpi_phnum as usize) };
            for ph in phdrs {
                if ph.p_type == ELF_PT_LOAD && (ph.p_flags & ELF_PF_X) != 0 && ph.p_filesz > 0 {
                    let start = base.wrapping_add(ph.p_vaddr as usize);
                    let len = ph.p_filesz as usize;
                    let end = start.saturating_add(len);
                    if ctx.self_addr >= start && ctx.self_addr < end && len <= 64 * 1024 * 1024 {
                        // SAFETY: `start..start+len` is our own live mapped executable ELF PT_LOAD segment.
                        let slice = unsafe { core::slice::from_raw_parts(start as *const u8, len) };
                        let digest = blake3::hash(slice);
                        ctx.self_exec_hash = Some((*digest.as_bytes(), len));
                        break;
                    }
                }
            }
        }
        0
    }

    pub fn run_audit() -> NativeIntegrityReport {
        let mut findings = Vec::new();

        // 1. Direct-syscall /proc/self/status TracerPid
        let tracer_pid = direct_read_proc_file(b"/proc/self/status\0", 8192)
            .map(|s| parse_tracer_pid(&s))
            .unwrap_or(0);
        let tracer_attached = tracer_pid != 0;
        if tracer_attached {
            findings.push(format!("direct_syscall:tracer_pid={tracer_pid}"));
        }

        // 2. Direct-syscall /sys/fs/selinux/enforce
        let selinux_permissive = direct_read_proc_file(b"/sys/fs/selinux/enforce\0", 64)
            .map(|s| s.trim() == "0")
            .unwrap_or(false);
        if selinux_permissive {
            findings.push("direct_syscall:selinux_permissive=0".to_string());
        }

        // 3. Direct-syscall /proc/self/maps scan (up to 1 MiB)
        let map_hits = direct_read_proc_file(b"/proc/self/maps\0", 1024 * 1024)
            .map(|s| scan_maps_for_tamper(&s))
            .unwrap_or_default();
        let suspicious_maps_found = !map_hits.is_empty();
        findings.extend(map_hits);

        // 4. dl_iterate_phdr scan + runtime BLAKE3 check of our own ELF executable `.text` segment
        let mut ctx = PhdrScanCtx {
            self_addr: run_audit as *const () as usize,
            injected_hits: Vec::new(),
            self_exec_hash: None,
        };
        // SAFETY: Standard POSIX/Bionic `dl_iterate_phdr` walking loaded ELF headers.
        unsafe {
            libc::dl_iterate_phdr(
                Some(phdr_callback),
                (&mut ctx as *mut PhdrScanCtx).cast::<libc::c_void>(),
            );
        }
        let injected_library_found = !ctx.injected_hits.is_empty();
        findings.extend(ctx.injected_hits);

        let baseline = *BASELINE_TEXT_HASH.get_or_init(|| ctx.self_exec_hash);
        let (code_segment_verified, code_segment_tampered, code_segment_bytes) =
            match (baseline, ctx.self_exec_hash) {
                (Some((base_h, base_len)), Some((cur_h, cur_len))) => {
                    let tampered = base_h != cur_h || base_len != cur_len;
                    if tampered {
                        findings.push("elf_text:runtime_blake3_mismatch".to_string());
                    }
                    (true, tampered, cur_len)
                }
                _ => (false, false, 0),
            };

        NativeIntegrityReport {
            direct_syscalls_used: true,
            tracer_pid,
            tracer_attached,
            selinux_permissive,
            suspicious_maps_found,
            injected_library_found,
            code_segment_verified,
            code_segment_tampered,
            code_segment_bytes,
            findings,
        }
    }
}

/// Run the native direct-syscall integrity & ELF `.text` BLAKE3 audit.
pub fn run_native_integrity_audit() -> NativeIntegrityReport {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux_native::run_audit()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        NativeIntegrityReport {
            direct_syscalls_used: false,
            tracer_pid: 0,
            tracer_attached: false,
            selinux_permissive: false,
            suspicious_maps_found: false,
            injected_library_found: false,
            code_segment_verified: false,
            code_segment_tampered: false,
            code_segment_bytes: 0,
            findings: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers_detect_ptrace_and_frida_lsposed_injections() {
        assert_eq!(parse_tracer_pid("Name:\tpiristu\nTracerPid:\t0\n"), 0);
        assert_eq!(parse_tracer_pid("Name:\tpiristu\nTracerPid:\t4192\n"), 4192);

        let clean_maps = "7f0000-7f1000 r-xp 00000000 fd:00 12 /system/lib64/libc.so\n";
        assert!(scan_maps_for_tamper(clean_maps).is_empty());

        let dirty_maps = "7f0000-7f1000 r-xp 00000000 fd:00 12 /data/local/tmp/frida-agent-64.so\n\
                          7f2000-7f3000 r-xp 00000000 fd:00 13 /data/adb/modules/zygisk_lsposed/lib.so\n";
        let hits = scan_maps_for_tamper(dirty_maps);
        assert_eq!(hits.len(), 2);
        assert!(is_suspicious_library_path("/data/local/tmp/libimplant.so"));
        assert!(!is_suspicious_library_path("/system/lib64/libm.so"));
    }

    #[test]
    fn native_integrity_audit_runs_cleanly_and_verifies_text_on_linux() {
        let rep = run_native_integrity_audit();
        assert!(!rep.code_segment_tampered);
        #[cfg(target_os = "linux")]
        {
            assert!(rep.direct_syscalls_used);
            assert!(rep.code_segment_verified);
            assert!(rep.code_segment_bytes > 0);
        }
    }
}
