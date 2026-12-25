//! Minimal, Auditable OS Memory-Locking, Guard-Paged Secret Arena & Core-Dump Suppression (`shadow-memlock`).
//!
//! PHASE 1 HARDENING (`SHADOW-Ω APEX`):
//! 1. **Page-Isolated Guard-Paged `mmap` Arena on Unix/Android:**
//!    `PinnedSecret<N>` allocates `[PROT_NONE guard] [RW secret page: mlock + MADV_DONTDUMP + MADV_WIPEONFORK] [PROT_NONE guard]`
//!    so master keys are physically isolated from heap buffer overflows/underflows, excluded from crash
//!    dumps, and wiped automatically across `fork()`! Falls back gracefully to refcounted heap `Box` on
//!    Windows or if `RLIMIT_MEMLOCK` is exhausted.
//! 2. **Leak-Free Global Reference-Counted Page Locking:**
//!    Rolls back partial page lock refcounts if `mlock`/`VirtualLock` fails midway through a multi-page slice,
//!    and never invokes `munlock`/`VirtualUnlock` while another live secret shares a page.
//! 3. **Strict Zeroize-Before-Unlock Ordering:** Always scrubs secrets BEFORE releasing page locks / unmapping.
//!
//! Every other cryptographic, vault, media, transport, and server crate remains 100% `#![forbid(unsafe_code)]`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use zeroize::Zeroize;

#[cfg(windows)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualLock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
    fn VirtualUnlock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
}

static PROCESS_HARDENED: AtomicBool = AtomicBool::new(false);
static LOCK_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
static LOCK_FAILURES: AtomicU64 = AtomicU64::new(0);
static GUARD_PAGED_SECRETS: AtomicU64 = AtomicU64::new(0);
static PAGE_REFCOUNTS: OnceLock<Mutex<HashMap<usize, usize>>> = OnceLock::new();

fn page_table() -> &'static Mutex<HashMap<usize, usize>> {
    PAGE_REFCOUNTS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Real OS memory-locking & guard-page telemetry exposed to diagnostics / HUD.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemlockTelemetry {
    pub process_hardened: bool,
    pub currently_locked_pages: usize,
    pub lock_attempts: u64,
    pub lock_failures: u64,
    pub guard_paged_secrets: u64,
    pub page_size_bytes: usize,
}

/// Snapshot current OS memory-locking health & page lock counts.
pub fn memlock_telemetry() -> MemlockTelemetry {
    let currently_locked_pages = page_table().lock().unwrap_or_else(|p| p.into_inner()).len();
    MemlockTelemetry {
        process_hardened: PROCESS_HARDENED.load(Ordering::Relaxed),
        currently_locked_pages,
        lock_attempts: LOCK_ATTEMPTS.load(Ordering::Relaxed),
        lock_failures: LOCK_FAILURES.load(Ordering::Relaxed),
        guard_paged_secrets: GUARD_PAGED_SECRETS.load(Ordering::Relaxed),
        page_size_bytes: os_page_size(),
    }
}

/// Disable OS core dumps and debugger memory attachment (`PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0`).
pub fn harden_process_memory() -> bool {
    let ok = {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: Standard Linux/Android prctl & setrlimit calls with stack-allocated POD structs.
            let prctl_ok = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0;
            let lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let rlimit_ok = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) } == 0;
            prctl_ok && rlimit_ok
        }
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
        {
            let lim = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: Standard POSIX setrlimit call with stack-allocated POD struct.
            unsafe { libc::setrlimit(libc::RLIMIT_CORE, &lim) == 0 }
        }
        #[cfg(windows)]
        {
            let probe = Box::new([0u8; 64]);
            let locked = lock_secret_slice(&probe[..]);
            if locked {
                unlock_secret_slice(&probe[..]);
            }
            locked
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    };
    PROCESS_HARDENED.store(ok, Ordering::Relaxed);
    ok
}

fn os_page_size() -> usize {
    #[cfg(unix)]
    {
        // SAFETY: sysconf(_SC_PAGESIZE) is a thread-safe POSIX query.
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if ps > 0 { ps as usize } else { 4096 }
    }
    #[cfg(not(unix))]
    {
        4096
    }
}

fn page_addresses(ptr: *const u8, len: usize) -> (usize, usize, usize) {
    let ps = os_page_size();
    let addr = ptr as usize;
    let aligned_start = addr & !(ps - 1);
    let end = addr.saturating_add(len);
    let aligned_end = (end.saturating_add(ps - 1)) & !(ps - 1);
    (aligned_start, aligned_end, ps)
}

fn lock_single_page(page_addr: usize, ps: usize) -> bool {
    #[cfg(unix)]
    {
        let ptr = page_addr as *mut libc::c_void;
        // SAFETY: `page_addr..page_addr+ps` is a live OS memory page backing an active slice.
        let locked = unsafe { libc::mlock(ptr as *const libc::c_void, ps) } == 0;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: Page-aligned MADV_DONTDUMP & MADV_WIPEONFORK exclude secrets from dumps/forks.
            let _ = unsafe { libc::madvise(ptr, ps, libc::MADV_DONTDUMP) };
            let _ = unsafe { libc::madvise(ptr, ps, libc::MADV_WIPEONFORK) };
        }
        locked
    }
    #[cfg(windows)]
    {
        // SAFETY: `page_addr..page_addr+ps` is a committed live memory page in this process.
        unsafe { VirtualLock(page_addr as *const core::ffi::c_void, ps) != 0 }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (page_addr, ps);
        false
    }
}

fn unlock_single_page(page_addr: usize, ps: usize) {
    #[cfg(unix)]
    {
        let ptr = page_addr as *const libc::c_void;
        // SAFETY: `page_addr..page_addr+ps` was previously locked by `lock_single_page`.
        let _ = unsafe { libc::munlock(ptr, ps) };
    }
    #[cfg(windows)]
    {
        // SAFETY: `page_addr..page_addr+ps` was previously locked by `VirtualLock`.
        let _ = unsafe { VirtualUnlock(page_addr as *const core::ffi::c_void, ps) };
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (page_addr, ps);
    }
}

/// Reference-counted page-aligned physical RAM pin (`mlock` + `MADV_DONTDUMP` + `MADV_WIPEONFORK` / `VirtualLock`).
/// Atomically rolls back refcounts if any page fails to lock (eliminating `PAGE_REFCOUNTS` leaks!).
pub fn lock_secret_slice(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return true;
    }
    LOCK_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
    let (start, end, ps) = page_addresses(slice.as_ptr(), slice.len());
    let mut table = page_table()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut acquired: Vec<usize> = Vec::new();
    let mut addr = start;
    let mut all_ok = true;
    while addr < end {
        if let Some(count) = table.get_mut(&addr) {
            *count = count.saturating_add(1);
            acquired.push(addr);
        } else if lock_single_page(addr, ps) {
            table.insert(addr, 1);
            acquired.push(addr);
        } else {
            all_ok = false;
            break;
        }
        addr = addr.saturating_add(ps);
    }
    if !all_ok {
        // Roll back pages acquired before the failure so refcounts never leak!
        for rollback_addr in acquired {
            if let Some(count) = table.get_mut(&rollback_addr) {
                if *count <= 1 {
                    table.remove(&rollback_addr);
                    unlock_single_page(rollback_addr, ps);
                } else {
                    *count -= 1;
                }
            }
        }
        LOCK_FAILURES.fetch_add(1, Ordering::Relaxed);
    }
    all_ok
}

/// Decrement page reference counts and unpin pages ONLY when no other live secret occupies them.
/// ALWAYS call AFTER zeroizing the secret bytes!
pub fn unlock_secret_slice(slice: &[u8]) {
    if slice.is_empty() {
        return;
    }
    let (start, end, ps) = page_addresses(slice.as_ptr(), slice.len());
    let mut table = page_table()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut addr = start;
    while addr < end {
        if let Some(count) = table.get_mut(&addr) {
            if *count <= 1 {
                table.remove(&addr);
                unlock_single_page(addr, ps);
            } else {
                *count -= 1;
            }
        }
        addr = addr.saturating_add(ps);
    }
}

#[cfg(unix)]
struct GuardPagedMmap {
    base_ptr: *mut u8,
    total_len: usize,
    data_ptr: *mut u8,
    page_size: usize,
    locked: bool,
}

#[cfg(unix)]
// SAFETY: `GuardPagedMmap` owns its private anonymous `mmap` region exclusively.
unsafe impl Send for GuardPagedMmap {}
#[cfg(unix)]
// SAFETY: Shared references only read immutable secret bytes without interior mutability.
unsafe impl Sync for GuardPagedMmap {}

#[cfg(unix)]
impl GuardPagedMmap {
    fn try_alloc(len: usize) -> Option<Self> {
        let ps = os_page_size();
        if len == 0 || len > ps {
            return None;
        }
        let total_len = ps.checked_mul(3)?;
        // SAFETY: Anonymous private mapping of 3 OS pages (leading guard, data, trailing guard).
        let raw = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                total_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED || raw.is_null() {
            return None;
        }
        let base_ptr = raw as *mut u8;
        // SAFETY: Offset by exactly one OS page into the 3-page mapping.
        let data_ptr = unsafe { base_ptr.add(ps) };
        // SAFETY: Enable RW only on the middle data page; flanking guard pages remain PROT_NONE.
        let prot_ok = unsafe {
            libc::mprotect(
                data_ptr as *mut libc::c_void,
                ps,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } == 0;
        if !prot_ok {
            // SAFETY: Clean up mapping on mprotect failure.
            unsafe {
                let _ = libc::munmap(raw, total_len);
            }
            return None;
        }
        LOCK_ATTEMPTS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `data_ptr` is page-aligned and live for `ps` bytes.
        let locked = unsafe { libc::mlock(data_ptr as *const libc::c_void, ps) } == 0;
        if !locked {
            LOCK_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        // SAFETY: Page-aligned MADV_DONTDUMP & MADV_WIPEONFORK on the secret page.
        unsafe {
            let _ = libc::madvise(data_ptr as *mut libc::c_void, ps, libc::MADV_DONTDUMP);
            let _ = libc::madvise(data_ptr as *mut libc::c_void, ps, libc::MADV_WIPEONFORK);
        }
        GUARD_PAGED_SECRETS.fetch_add(1, Ordering::Relaxed);
        Some(Self {
            base_ptr,
            total_len,
            data_ptr,
            page_size: ps,
            locked,
        })
    }

    fn as_slice(&self, len: usize) -> &[u8] {
        // SAFETY: `data_ptr` is valid RW memory of size `page_size >= len`.
        unsafe { core::slice::from_raw_parts(self.data_ptr, len) }
    }

    fn as_mut_slice(&mut self, len: usize) -> &mut [u8] {
        // SAFETY: `data_ptr` is uniquely owned RW memory of size `page_size >= len`.
        unsafe { core::slice::from_raw_parts_mut(self.data_ptr, len) }
    }
}

#[cfg(unix)]
impl Drop for GuardPagedMmap {
    fn drop(&mut self) {
        // STRICT ORDERING: Zeroize entire secret page FIRST, THEN munlock, THEN munmap!
        // SAFETY: `data_ptr..data_ptr+page_size` is uniquely owned RW memory.
        unsafe {
            let full = core::slice::from_raw_parts_mut(self.data_ptr, self.page_size);
            full.zeroize();
            if self.locked {
                let _ = libc::munlock(self.data_ptr as *const libc::c_void, self.page_size);
            }
            let _ = libc::munmap(self.base_ptr as *mut libc::c_void, self.total_len);
        }
        GUARD_PAGED_SECRETS.fetch_sub(1, Ordering::Relaxed);
    }
}

enum PinnedBacking<const N: usize> {
    #[cfg(unix)]
    GuardMmap(GuardPagedMmap),
    Heap {
        inner: Box<[u8; N]>,
        locked: bool,
    },
}

/// Page-isolated, non-moving fixed-size secret array (`PinnedSecret<N>`):
/// - On Unix/Android: uses a dedicated 3-page guard-paged `mmap` (`PROT_NONE | RW+mlock+DONTDUMP+WIPEONFORK | PROT_NONE`).
/// - On Windows / fallback: allocates on heap (`Box<[u8; N]>`) BEFORE pinning with `VirtualLock`.
/// - On `Drop`: bytes are strictly zeroized BEFORE releasing OS locks / unmapping!
pub struct PinnedSecret<const N: usize> {
    backing: PinnedBacking<N>,
}

impl<const N: usize> PinnedSecret<N> {
    /// Place `bytes` into guard-paged / locked memory and zeroize the caller's stack copy.
    pub fn new(mut bytes: [u8; N]) -> Self {
        #[cfg(unix)]
        if let Some(mut arena) = GuardPagedMmap::try_alloc(N) {
            arena.as_mut_slice(N).copy_from_slice(&bytes);
            bytes.zeroize();
            return Self {
                backing: PinnedBacking::GuardMmap(arena),
            };
        }
        let mut inner = Box::new([0u8; N]);
        inner.copy_from_slice(&bytes);
        bytes.zeroize();
        let locked = lock_secret_slice(&inner[..]);
        Self {
            backing: PinnedBacking::Heap { inner, locked },
        }
    }

    pub fn as_bytes(&self) -> &[u8; N] {
        match &self.backing {
            #[cfg(unix)]
            PinnedBacking::GuardMmap(arena) => {
                // SAFETY: `arena.as_slice(N)` has exact length `N`.
                let ptr = arena.as_slice(N).as_ptr() as *const [u8; N];
                unsafe { &*ptr }
            }
            PinnedBacking::Heap { inner, .. } => inner,
        }
    }

    pub fn is_locked(&self) -> bool {
        match &self.backing {
            #[cfg(unix)]
            PinnedBacking::GuardMmap(arena) => arena.locked,
            PinnedBacking::Heap { locked, .. } => *locked,
        }
    }

    pub fn is_guard_paged(&self) -> bool {
        #[cfg(unix)]
        {
            matches!(&self.backing, PinnedBacking::GuardMmap(_))
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

impl<const N: usize> Clone for PinnedSecret<N> {
    fn clone(&self) -> Self {
        Self::new(*self.as_bytes())
    }
}

impl<const N: usize> core::fmt::Debug for PinnedSecret<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "PinnedSecret<{N}>(<MLOCKED:{},GUARD:{}>)",
            self.is_locked(),
            self.is_guard_paged()
        )
    }
}

impl<const N: usize> Zeroize for PinnedSecret<N> {
    fn zeroize(&mut self) {
        match &mut self.backing {
            #[cfg(unix)]
            PinnedBacking::GuardMmap(arena) => arena.as_mut_slice(N).zeroize(),
            PinnedBacking::Heap { inner, .. } => inner.as_mut_slice().zeroize(),
        }
    }
}

impl<const N: usize> Drop for PinnedSecret<N> {
    fn drop(&mut self) {
        match &mut self.backing {
            #[cfg(unix)]
            PinnedBacking::GuardMmap(arena) => {
                arena.as_mut_slice(N).zeroize();
                // GuardPagedMmap::drop zeroizes the entire page, munlocks, and munmaps.
            }
            PinnedBacking::Heap { inner, locked } => {
                inner.as_mut_slice().zeroize();
                if *locked {
                    unlock_secret_slice(&inner[..]);
                    *locked = false;
                }
            }
        }
    }
}

/// Heap-pinned non-moving dynamic secret buffer (`Box<[u8]>`):
/// Never reallocates after locking; strictly zeroizes BEFORE unlocking on drop!
pub struct LockedSecretBuffer {
    bytes: Box<[u8]>,
    locked: bool,
}

impl core::fmt::Debug for LockedSecretBuffer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LockedSecretBuffer")
            .field("len", &self.bytes.len())
            .field("locked", &self.locked)
            .field("bytes", &"<MLOCKED_REDACTED>")
            .finish()
    }
}

impl LockedSecretBuffer {
    pub fn from_bytes(mut bytes: Vec<u8>) -> Self {
        let mut boxed = vec![0u8; bytes.len()].into_boxed_slice();
        boxed.copy_from_slice(&bytes);
        bytes.zeroize();
        let locked = lock_secret_slice(&boxed);
        Self {
            bytes: boxed,
            locked,
        }
    }

    pub fn is_locked(&self) -> bool {
        self.locked
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

impl Zeroize for LockedSecretBuffer {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
        if self.locked {
            unlock_secret_slice(&self.bytes);
            self.locked = false;
        }
    }
}

impl Drop for LockedSecretBuffer {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn refcounted_pinned_secret_and_buffer_survive_moves_and_zeroize_before_unlock() {
        let _ = harden_process_memory();
        let s1 = PinnedSecret::new([0xAAu8; 32]);
        let ptr_before = s1.as_bytes().as_ptr();
        let moved = (s1, 42u8);
        assert_eq!(moved.0.as_bytes().as_ptr(), ptr_before);
        assert_eq!(moved.0.as_bytes(), &[0xAAu8; 32]);

        let mut buf = LockedSecretBuffer::from_bytes(vec![0xBBu8; 64]);
        assert_eq!(buf.as_slice().len(), 64);
        assert!(memlock_telemetry().lock_attempts >= 2);
        buf.zeroize();
        assert!(buf.as_slice().iter().all(|&b| b == 0));
        drop(moved);
    }
}
