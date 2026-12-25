pub mod hw_enclave;
pub mod ai_shield;
pub mod pqc_seal;
pub mod abanto_bin;
pub mod adm_mgr;
pub mod domain;
pub mod gdi_mgr;

use ai_shield::{AiBehavioralShield, BehavioralVerdict, DomainBehaviorProfile};
use hw_enclave::{HardwareEnclaveContext, HardwareSecurityEnclaveManager, TeeHardwareCaps};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

pub struct AiShieldCell {
    lock: AtomicBool,
    inner: UnsafeCell<AiBehavioralShield>,
}

// SAFETY: Access to `AiBehavioralShield` is serialized via `AtomicBool` spinlock.
unsafe impl Sync for AiShieldCell {}

impl AiShieldCell {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(AiBehavioralShield::new()),
        }
    }

    #[inline]
    pub fn with_lock<R>(&self, f: impl FnOnce(&mut AiBehavioralShield) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

pub static AI_SHIELD: AiShieldCell = AiShieldCell::new();

#[inline]
pub fn shield_register_domain(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.register_domain(domain_id));
}

#[inline]
pub fn shield_record_syscall(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.record_syscall(domain_id));
}

#[inline]
pub fn shield_record_capability_violation(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.record_capability_violation(domain_id));
}

#[inline]
pub fn shield_record_page_fault(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.record_page_fault(domain_id));
}

#[inline]
pub fn shield_record_ring_drop(domain_id: u64) {
    AI_SHIELD.with_lock(|s| s.record_ring_drop(domain_id));
}

#[inline]
pub fn shield_evaluate_and_adapt(
    domain_id: u64,
    is_interactive_ui: bool,
) -> (BehavioralVerdict, u32) {
    AI_SHIELD.with_lock(|s| s.evaluate_and_adapt(domain_id, is_interactive_ui))
}

#[inline]
pub fn shield_domain_snapshot(domain_id: u64) -> Option<DomainBehaviorProfile> {
    AI_SHIELD.with_lock(|s| s.get_domain_snapshot(domain_id))
}

pub struct HwEnclaveCell {
    lock: AtomicBool,
    inner: UnsafeCell<HardwareSecurityEnclaveManager>,
}

// SAFETY: Access to `HardwareSecurityEnclaveManager` is serialized via `AtomicBool` spinlock.
unsafe impl Sync for HwEnclaveCell {}

impl HwEnclaveCell {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            inner: UnsafeCell::new(HardwareSecurityEnclaveManager::new()),
        }
    }

    #[inline]
    pub fn with_lock<R>(&self, f: impl FnOnce(&mut HardwareSecurityEnclaveManager) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let res = unsafe { f(&mut *self.inner.get()) };
        self.lock.store(false, Ordering::Release);
        res
    }
}

pub static HW_ENCLAVE: HwEnclaveCell = HwEnclaveCell::new();

pub fn enclave_init_hardware() -> TeeHardwareCaps {
    HW_ENCLAVE.with_lock(|m| {
        m.init_hardware();
        m.hw_caps
    })
}

#[inline]
pub fn enclave_provision_domain(
    domain_id: u64,
    stack_base: u64,
    stack_bytes: u32,
    ring_base: u64,
    ring_bytes: u32,
) -> HardwareEnclaveContext {
    HW_ENCLAVE.with_lock(|m| {
        m.provision_domain_enclave(domain_id, stack_base, stack_bytes, ring_base, ring_bytes)
    })
}

#[inline]
pub fn enclave_protect_phys_page(phys_addr: u64) -> u64 {
    HW_ENCLAVE.with_lock(|m| m.protect_phys_page(phys_addr))
}

#[inline]
pub fn enclave_sev_mask() -> u64 {
    HW_ENCLAVE.with_lock(|m| m.hw_caps.sev_encryption_mask())
}

#[inline]
pub fn enclave_get_domain(domain_id: u64) -> Option<HardwareEnclaveContext> {
    HW_ENCLAVE.with_lock(|m| m.get_enclave(domain_id))
}
