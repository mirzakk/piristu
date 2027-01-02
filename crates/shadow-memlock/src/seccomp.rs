//! Kernel-Enforced `seccomp-bpf` Strict Syscall Allowlist for `IsolatedCdrService` Media Parsing.
//!
//! Designed for **ALL Android 9–16 (API 28–36)** devices across `aarch64`, `armv7` (ARM EABI), and `x86_64`:
//! - Enforces `PR_SET_NO_NEW_PRIVS = 1` + `PR_SET_DUMPABLE = 0` + `RLIMIT_CORE = 0`.
//! - Installs a minimal BPF program (`SECCOMP_MODE_FILTER`) on the dedicated CDR parser worker thread
//!   validating the exact `AUDIT_ARCH_*` and allowing ONLY memory/pipe/futex/clock/exit syscalls.
//! - Any forbidden syscall (`execve`, `execveat`, `socket`, `connect`, `openat`, `ptrace`, `ioctl`,
//!   `io_uring_setup`, `fork`, `clone`) terminates immediately with `SECCOMP_RET_KILL_PROCESS`
//!   (Linux 4.14+ / Android 10–16), automatically falling back to `SECCOMP_RET_KILL_THREAD` on older
//!   Android 9 Linux 4.9 kernels where `KILL_PROCESS` returns `EINVAL`.

use serde::{Deserialize, Serialize};

/// Telemetry returned after attempting to install the CDR `seccomp-bpf` sandbox on the current thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompInstallReport {
    pub supported: bool,
    pub installed: bool,
    pub kill_process_mode: bool,
    pub rlimits_applied: bool,
    pub allowed_syscalls_count: usize,
}

#[cfg(any(target_os = "linux", target_os = "android", test))]
mod bpf_prog {
    pub(crate) const BPF_LD: u16 = 0x00;
    pub(crate) const BPF_W: u16 = 0x00;
    pub(crate) const BPF_ABS: u16 = 0x20;
    pub(crate) const BPF_JMP: u16 = 0x05;
    pub(crate) const BPF_JEQ: u16 = 0x10;
    pub(crate) const BPF_K: u16 = 0x00;
    pub(crate) const BPF_RET: u16 = 0x06;

    pub(crate) const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
    pub(crate) const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    pub(crate) const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

    // `struct seccomp_data` offsets (little-endian: aarch64, x86_64, arm):
    // `nr` @ 0 (u32), `arch` @ 4 (u32), `args[0]` low32 @ 16, `args[0]` high32 @ 20
    pub(crate) const OFFSET_NR: u32 = 0;
    pub(crate) const OFFSET_ARCH: u32 = 4;
    pub(crate) const OFFSET_ARG0_LO: u32 = 16;
    pub(crate) const OFFSET_ARG0_HI: u32 = 20;

    /// Android Bionic Scudo / jemalloc labels anonymous heap mappings via `prctl(PR_SET_VMA, ...)`,
    /// and Android's `linker64` queries read-only `prctl(PR_GET_DUMPABLE)` (3).
    /// All OTHER `prctl` operations (including `PR_SET_DUMPABLE = 4`) remain strictly killed with
    /// `SECCOMP_RET_KILL_PROCESS`!
    pub(crate) const PR_SET_VMA: u32 = 0x5356_4D41;
    pub(crate) const PR_GET_DUMPABLE: u32 = 3;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) struct SockFilter {
        pub(crate) code: u16,
        pub(crate) jt: u8,
        pub(crate) jf: u8,
        pub(crate) k: u32,
    }

    const fn bpf_stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    const fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    pub(crate) fn build_filter(
        expected_arch: u32,
        sys_prctl: u32,
        allow: &[u32],
        kill_action: u32,
    ) -> Vec<SockFilter> {
        let total = allow.len();
        debug_assert!(total <= 250);
        let mut prog = Vec::with_capacity(total + 12);

        // [0..2] Validate architecture strictly (prevents x32 / compat-syscall confusion!)
        prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, expected_arch, 1, 0));
        prog.push(bpf_stmt(BPF_RET | BPF_K, kill_action));

        // [3] Load syscall number
        prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));

        // [4..10] Surgical `SYS_prctl` gate: ONLY permit `arg0 == PR_SET_VMA` (0x53564D41) for
        // Android Bionic Scudo/jemalloc heap naming OR read-only `PR_GET_DUMPABLE` (3);
        // kill ALL other `prctl` operations immediately!
        // Index layout:
        //   [4] JEQ sys_prctl ? [5] : [11]
        //   [5] LD arg0_hi
        //   [6] JEQ 0 ? [7] : [10] (kill)
        //   [7] LD arg0_lo
        //   [8] JEQ PR_SET_VMA ? [12 + total] (allow) : [9]
        //   [9] JEQ PR_GET_DUMPABLE ? [12 + total] (allow) : [10] (kill)
        //   [10] RET kill_action
        //   [11 .. 11 + total - 1] allowlist checks
        //   [11 + total] RET kill_action
        //   [12 + total] RET SECCOMP_RET_ALLOW
        let jump_from_8_to_allow = (total + 3) as u8;
        let jump_from_9_to_allow = (total + 2) as u8;
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sys_prctl, 0, 6));
        prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_HI));
        prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3));
        prog.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG0_LO));
        prog.push(bpf_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            PR_SET_VMA,
            jump_from_8_to_allow,
            0,
        ));
        prog.push(bpf_jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            PR_GET_DUMPABLE,
            jump_from_9_to_allow,
            0,
        ));
        prog.push(bpf_stmt(BPF_RET | BPF_K, kill_action));

        // [11 .. 11 + total - 1] Compare against every allowed syscall -> jump to ALLOW at [12 + total]
        for (idx, &nr) in allow.iter().enumerate() {
            let jump_to_allow = (total - idx) as u8;
            prog.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, jump_to_allow, 0));
        }

        // [11 + total] Default deny: kill immediately
        prog.push(bpf_stmt(BPF_RET | BPF_K, kill_action));
        // [12 + total] Allow target
        prog.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
        prog
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_bpf {
    use super::SeccompInstallReport;
    use super::bpf_prog::{
        SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SockFilter, build_filter,
    };

    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    #[cfg(target_arch = "aarch64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64

    #[cfg(target_arch = "x86_64")]
    const EXPECTED_AUDIT_ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64

    #[cfg(target_arch = "arm")]
    const EXPECTED_AUDIT_ARCH: u32 = 0x4000_0028; // AUDIT_ARCH_ARM

    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "arm")))]
    const EXPECTED_AUDIT_ARCH: u32 = 0;

    fn allowed_cdr_syscalls() -> &'static [u32] {
        #[cfg(target_arch = "aarch64")]
        {
            &[
                libc::SYS_read as u32,
                libc::SYS_write as u32,
                libc::SYS_writev as u32,
                libc::SYS_close as u32,
                libc::SYS_fstat as u32,
                libc::SYS_lseek as u32,
                libc::SYS_mmap as u32,
                libc::SYS_mprotect as u32,
                libc::SYS_munmap as u32,
                libc::SYS_mremap as u32,
                libc::SYS_brk as u32,
                libc::SYS_madvise as u32,
                libc::SYS_futex as u32,
                libc::SYS_rt_sigreturn as u32,
                libc::SYS_rt_sigprocmask as u32,
                libc::SYS_sigaltstack as u32,
                libc::SYS_clock_gettime as u32,
                libc::SYS_getrandom as u32,
                libc::SYS_sched_yield as u32,
                libc::SYS_getpid as u32,
                libc::SYS_gettid as u32,
                libc::SYS_tgkill as u32,
                libc::SYS_exit as u32,
                libc::SYS_exit_group as u32,
            ]
        }
        #[cfg(target_arch = "x86_64")]
        {
            &[
                libc::SYS_read as u32,
                libc::SYS_write as u32,
                libc::SYS_writev as u32,
                libc::SYS_close as u32,
                libc::SYS_fstat as u32,
                libc::SYS_lseek as u32,
                libc::SYS_mmap as u32,
                libc::SYS_mprotect as u32,
                libc::SYS_munmap as u32,
                libc::SYS_mremap as u32,
                libc::SYS_brk as u32,
                libc::SYS_madvise as u32,
                libc::SYS_futex as u32,
                libc::SYS_rt_sigreturn as u32,
                libc::SYS_rt_sigprocmask as u32,
                libc::SYS_sigaltstack as u32,
                libc::SYS_clock_gettime as u32,
                libc::SYS_getrandom as u32,
                libc::SYS_sched_yield as u32,
                libc::SYS_getpid as u32,
                libc::SYS_gettid as u32,
                libc::SYS_tgkill as u32,
                libc::SYS_exit as u32,
                libc::SYS_exit_group as u32,
            ]
        }
        #[cfg(target_arch = "arm")]
        {
            &[
                libc::SYS_read as u32,
                libc::SYS_write as u32,
                libc::SYS_writev as u32,
                libc::SYS_close as u32,
                libc::SYS_fstat64 as u32,
                libc::SYS_fstat as u32,
                libc::SYS_lseek as u32,
                140, // ARM EABI __NR__llseek (not exported in Android libc)
                libc::SYS_mmap2 as u32,
                libc::SYS_mprotect as u32,
                libc::SYS_munmap as u32,
                libc::SYS_mremap as u32,
                libc::SYS_brk as u32,
                libc::SYS_madvise as u32,
                libc::SYS_futex as u32,
                422, // ARM EABI __NR_futex_time64 (Android 11+ 32-bit Bionic)
                libc::SYS_rt_sigreturn as u32,
                libc::SYS_sigreturn as u32,
                libc::SYS_rt_sigprocmask as u32,
                libc::SYS_sigaltstack as u32,
                libc::SYS_clock_gettime as u32,
                403, // ARM EABI __NR_clock_gettime64 (Android 11+ 32-bit Bionic)
                libc::SYS_getrandom as u32,
                libc::SYS_sched_yield as u32,
                libc::SYS_getpid as u32,
                libc::SYS_gettid as u32,
                libc::SYS_tgkill as u32,
                libc::SYS_exit as u32,
                libc::SYS_exit_group as u32,
            ]
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "arm")))]
        {
            &[]
        }
    }

    fn apply_cdr_rlimits() -> bool {
        // SAFETY: Standard POSIX setrlimit calls capping core dumps, CPU seconds, and max file write size.
        // We intentionally do NOT clamp RLIMIT_AS below 64-bit Android ART's pre-reserved virtual heap
        // (which causes immediate ENOMEM in isolatedProcess); instead RLIMIT_CORE=0, RLIMIT_CPU=15s,
        // and RLIMIT_FSIZE=32MiB strictly contain CPU bombs and storage exhaustion.
        unsafe {
            let core_lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let cpu_lim = libc::rlimit {
                rlim_cur: 15,
                rlim_max: 15,
            };
            let fsize_lim = libc::rlimit {
                rlim_cur: 32 * 1024 * 1024,
                rlim_max: 32 * 1024 * 1024,
            };
            let c1 = libc::setrlimit(libc::RLIMIT_CORE, &core_lim) == 0;
            let c2 = libc::setrlimit(libc::RLIMIT_CPU, &cpu_lim) == 0;
            let c3 = libc::setrlimit(libc::RLIMIT_FSIZE, &fsize_lim) == 0;
            c1 && c2 && c3
        }
    }

    pub fn install_cdr_thread_seccomp() -> SeccompInstallReport {
        let allow = allowed_cdr_syscalls();
        if EXPECTED_AUDIT_ARCH == 0 || allow.is_empty() {
            return SeccompInstallReport {
                supported: false,
                installed: false,
                kill_process_mode: false,
                rlimits_applied: false,
                allowed_syscalls_count: 0,
            };
        }

        let rlimits_applied = apply_cdr_rlimits();

        // SAFETY: Standard Linux/Android prctl calls setting NO_NEW_PRIVS, DUMPABLE=0, and BPF seccomp.
        unsafe {
            let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return SeccompInstallReport {
                    supported: true,
                    installed: false,
                    kill_process_mode: false,
                    rlimits_applied,
                    allowed_syscalls_count: allow.len(),
                };
            }

            // Try SECCOMP_RET_KILL_PROCESS first (Linux 4.14+ / Android 10–16)
            let filter_proc = build_filter(
                EXPECTED_AUDIT_ARCH,
                libc::SYS_prctl as u32,
                allow,
                SECCOMP_RET_KILL_PROCESS,
            );
            let prog_proc = SockFprog {
                len: filter_proc.len() as u16,
                filter: filter_proc.as_ptr(),
            };
            if libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &prog_proc as *const SockFprog,
            ) == 0
            {
                return SeccompInstallReport {
                    supported: true,
                    installed: true,
                    kill_process_mode: true,
                    rlimits_applied,
                    allowed_syscalls_count: allow.len() + 1,
                };
            }

            // Fallback to SECCOMP_RET_KILL_THREAD for older Android 9 (Linux 4.9) kernels!
            let filter_thr = build_filter(
                EXPECTED_AUDIT_ARCH,
                libc::SYS_prctl as u32,
                allow,
                SECCOMP_RET_KILL_THREAD,
            );
            let prog_thr = SockFprog {
                len: filter_thr.len() as u16,
                filter: filter_thr.as_ptr(),
            };
            let ok = libc::prctl(
                libc::PR_SET_SECCOMP,
                SECCOMP_MODE_FILTER,
                &prog_thr as *const SockFprog,
            ) == 0;
            SeccompInstallReport {
                supported: true,
                installed: ok,
                kill_process_mode: false,
                rlimits_applied,
                allowed_syscalls_count: allow.len() + 1,
            }
        }
    }
}

/// Install the strict CDR media-parser `seccomp-bpf` allowlist on the CURRENT thread only.
/// Always run untrusted media decoding inside a dedicated worker thread so parent Binder/IPC threads
/// remain able to return results before process recycle.
pub fn install_cdr_thread_seccomp() -> SeccompInstallReport {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux_bpf::install_cdr_thread_seccomp()
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        SeccompInstallReport {
            supported: false,
            installed: false,
            kill_process_mode: false,
            rlimits_applied: false,
            allowed_syscalls_count: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seccomp::bpf_prog::{
        BPF_ABS, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, OFFSET_ARCH, OFFSET_ARG0_HI,
        OFFSET_ARG0_LO, OFFSET_NR, PR_GET_DUMPABLE, PR_SET_VMA, SECCOMP_RET_ALLOW,
        SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SockFilter, build_filter,
    };

    fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32, arg0: u64) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < prog.len() {
            let ins = prog[pc];
            match ins.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match ins.k {
                        OFFSET_NR => nr,
                        OFFSET_ARCH => arch,
                        OFFSET_ARG0_LO => (arg0 & 0xffff_ffff) as u32,
                        OFFSET_ARG0_HI => (arg0 >> 32) as u32,
                        other => panic!("unexpected seccomp_data offset {other}"),
                    };
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let delta = if acc == ins.k { ins.jt } else { ins.jf } as usize;
                    pc += 1 + delta;
                }
                c if c == (BPF_RET | BPF_K) => return ins.k,
                other => panic!("unexpected BPF opcode {other:#x}"),
            }
        }
        panic!("BPF program fell off end without RET");
    }

    #[test]
    fn bpf_filter_permits_only_allowlist_and_pr_set_vma() {
        const ARCH_X86_64: u32 = 0xC000_003E;
        const SYS_PRCTL: u32 = 157;
        let allow = [0u32, 1, 9, 11, 202, 231]; // read, write, mmap, munmap, futex, exit_group
        let prog = build_filter(ARCH_X86_64, SYS_PRCTL, &allow, SECCOMP_RET_KILL_PROCESS);

        // Wrong arch -> KILL even for allowed syscall
        assert_eq!(eval_bpf(&prog, 0x4000_0003, 0, 0), SECCOMP_RET_KILL_PROCESS);
        // Every allowlisted syscall -> ALLOW
        for &nr in &allow {
            assert_eq!(eval_bpf(&prog, ARCH_X86_64, nr, 0), SECCOMP_RET_ALLOW);
        }
        // Android Bionic Scudo prctl(PR_SET_VMA) and read-only prctl(PR_GET_DUMPABLE) -> ALLOW
        assert_eq!(
            eval_bpf(&prog, ARCH_X86_64, SYS_PRCTL, u64::from(PR_SET_VMA)),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(&prog, ARCH_X86_64, SYS_PRCTL, u64::from(PR_GET_DUMPABLE)),
            SECCOMP_RET_ALLOW
        );
        // Any other prctl (e.g., PR_SET_DUMPABLE=4, or corrupted high bits!) -> KILL
        assert_eq!(
            eval_bpf(&prog, ARCH_X86_64, SYS_PRCTL, 4),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            eval_bpf(
                &prog,
                ARCH_X86_64,
                SYS_PRCTL,
                (1u64 << 32) | u64::from(PR_SET_VMA)
            ),
            SECCOMP_RET_KILL_PROCESS
        );
        // Dangerous syscalls (socket=41, execve=59, openat=257, ptrace=101) -> KILL
        for forbidden in [41u32, 59, 101, 257] {
            assert_eq!(
                eval_bpf(&prog, ARCH_X86_64, forbidden, 0),
                SECCOMP_RET_KILL_PROCESS
            );
        }
        // Android 9 (Linux 4.9) KILL_THREAD fallback returns SECCOMP_RET_KILL_THREAD on denied syscalls
        let prog_thr = build_filter(ARCH_X86_64, SYS_PRCTL, &allow, SECCOMP_RET_KILL_THREAD);
        assert_eq!(
            eval_bpf(&prog_thr, ARCH_X86_64, 59, 0),
            SECCOMP_RET_KILL_THREAD
        );
        assert_eq!(
            eval_bpf(&prog_thr, ARCH_X86_64, SYS_PRCTL, u64::from(PR_SET_VMA)),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn seccomp_report_is_well_formed_on_host_and_enforced_on_linux() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // Verify inside a forked child so installing seccomp never affects sibling test threads!
            // SAFETY: Standard POSIX fork/waitpid in test binary.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                // First verify a dedicated worker thread can install seccomp, allocate heap (PR_SET_VMA),
                // read clock/random, and exit cleanly without SIGSYS!
                let worker_ok = std::thread::Builder::new()
                    .name("cdr-seccomp".into())
                    .spawn(|| -> bool {
                        let rep = install_cdr_thread_seccomp();
                        if !rep.installed {
                            return false;
                        }
                        let mut v = Vec::with_capacity(256 * 1024);
                        v.resize(128 * 1024, 0x5Au8);
                        let _ = std::time::Instant::now();
                        v.len() == 128 * 1024
                    })
                    .and_then(|h| h.join().map_err(|_| std::io::Error::other("join")))
                    .unwrap_or(false);
                if !worker_ok {
                    unsafe { libc::_exit(43) };
                }

                let rep = install_cdr_thread_seccomp();
                if !rep.installed {
                    unsafe { libc::_exit(42) };
                }
                // Allowed syscall (getpid) must succeed, then disallowed socket() must be killed with SIGSYS!
                let _ = unsafe { libc::getpid() };
                let _ = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
                // Should NEVER be reached!
                unsafe { libc::_exit(99) };
            } else {
                let mut status: libc::c_int = 0;
                let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
                assert_eq!(waited, pid);
                assert!(
                    libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGSYS,
                    "expected child killed by SIGSYS from seccomp-bpf, got status={status:#x}"
                );
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let rep = install_cdr_thread_seccomp();
            assert!(!rep.supported);
            assert!(!rep.installed);
        }
    }
}
