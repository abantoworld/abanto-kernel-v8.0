//! Tier-1 SMP Multi-Core Wakeup & Per-Core Scheduler Queues (x86_64 Limine SMP)

use crate::arch::cpu::{
    load_ap_gdt_tss_idt_and_syscall, CpuSyscallScratch, GdtTable, TaskStateSegment,
};
use crate::boot::limine::{SmpInfo, SMP_REQUEST};
use crate::hw::nic;
use crate::mm::frame::{alloc_contiguous_frames, hhdm_offset};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub const MAX_CPUS: usize = 64;
const PER_CORE_QUEUE_CAP: usize = 16;

#[repr(C)]
pub struct PerCoreRunQueue {
    pub lock: AtomicBool,
    pub head: usize,
    pub tail: usize,
    pub count: usize,
    pub domain_slots: [u64; PER_CORE_QUEUE_CAP],
    pub dispatched_count: AtomicU64,
}

impl PerCoreRunQueue {
    pub const fn new() -> Self {
        Self {
            lock: AtomicBool::new(false),
            head: 0,
            tail: 0,
            count: 0,
            domain_slots: [0; PER_CORE_QUEUE_CAP],
            dispatched_count: AtomicU64::new(0),
        }
    }

    pub fn enqueue(&mut self, domain_id: u64) -> bool {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let ok = if self.count < PER_CORE_QUEUE_CAP {
            self.domain_slots[self.tail] = domain_id;
            self.tail = (self.tail + 1) % PER_CORE_QUEUE_CAP;
            self.count += 1;
            true
        } else {
            false
        };
        self.lock.store(false, Ordering::Release);
        ok
    }

    pub fn dequeue(&mut self) -> Option<u64> {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        let item = if self.count > 0 {
            let val = self.domain_slots[self.head];
            self.head = (self.head + 1) % PER_CORE_QUEUE_CAP;
            self.count -= 1;
            self.dispatched_count.fetch_add(1, Ordering::Relaxed);
            Some(val)
        } else {
            None
        };
        self.lock.store(false, Ordering::Release);
        item
    }
}

#[repr(C, align(64))]
pub struct PerCpuBlock {
    pub cpu_index: u32,
    pub lapic_id: u32,
    pub online: AtomicBool,
    pub is_bsp: bool,
    pub rsp0_top: u64,
    pub tss: TaskStateSegment,
    pub gdt: GdtTable,
    pub syscall_scratch: CpuSyscallScratch,
    pub run_queue: PerCoreRunQueue,
}

impl PerCpuBlock {
    pub const fn empty() -> Self {
        Self {
            cpu_index: 0,
            lapic_id: 0,
            online: AtomicBool::new(false),
            is_bsp: false,
            rsp0_top: 0,
            tss: TaskStateSegment::new(),
            gdt: GdtTable { entries: [0; 7] },
            syscall_scratch: CpuSyscallScratch {
                kernel_rsp: 0,
                saved_user_rsp: 0,
            },
            run_queue: PerCoreRunQueue::new(),
        }
    }
}

static mut PER_CPU: [PerCpuBlock; MAX_CPUS] = [const { PerCpuBlock::empty() }; MAX_CPUS];
static ONLINE_CPUS: AtomicU32 = AtomicU32::new(1);
static TOTAL_CPUS: AtomicUsize = AtomicUsize::new(1);

pub fn online_cpu_count() -> u32 {
    ONLINE_CPUS.load(Ordering::Acquire)
}

pub fn enqueue_on_core(cpu_idx: usize, domain_id: u64) -> bool {
    let total = TOTAL_CPUS.load(Ordering::Acquire);
    if total == 0 {
        return false;
    }
    let idx = cpu_idx % total;
    unsafe { PER_CPU[idx].run_queue.enqueue(domain_id) }
}

/// Wakes all AP cores reported by UEFI/Limine SMP and initializes per-core GDT/TSS/RunQueues.
pub fn init_smp_cores() -> u32 {
    let Some(smp) = SMP_REQUEST.get_response() else {
        unsafe {
            PER_CPU[0].cpu_index = 0;
            PER_CPU[0].online.store(true, Ordering::Release);
            PER_CPU[0].is_bsp = true;
        }
        return 1;
    };

    let bsp_lapic = smp.bsp_lapic_id;
    let cpus = smp.cpu_ptrs();
    let count = cpus.len().min(MAX_CPUS);
    TOTAL_CPUS.store(count.max(1), Ordering::Release);

    let hhdm = hhdm_offset();
    let mut ap_expected = 0u32;

    for (idx, &cpu_ptr) in cpus.iter().take(count).enumerate() {
        if cpu_ptr.is_null() {
            continue;
        }
        let info = unsafe { &mut *cpu_ptr };
        unsafe {
            PER_CPU[idx].cpu_index = idx as u32;
            PER_CPU[idx].lapic_id = info.lapic_id;
            PER_CPU[idx].is_bsp = info.lapic_id == bsp_lapic;
        }

        if info.lapic_id == bsp_lapic {
            unsafe {
                PER_CPU[idx].online.store(true, Ordering::Release);
            }
            continue;
        }

        // Allocate 16 KiB dedicated kernel stack (4 frames) for this AP core
        if let Some(stack_phys) = alloc_contiguous_frames(4) {
            let stack_top = hhdm + stack_phys + (4 * 4096);
            unsafe {
                PER_CPU[idx].rsp0_top = stack_top;
                PER_CPU[idx].syscall_scratch.kernel_rsp = stack_top;
            }
            info.extra_argument.store(idx as u64, Ordering::Release);
            info.goto_address.store(ap_core_entry as *const () as u64, Ordering::Release);
            ap_expected += 1;
        }
    }

    // Bounded wait for AP cores to report online
    let target_online = 1 + ap_expected;
    for _ in 0..2_000_000 {
        if ONLINE_CPUS.load(Ordering::Acquire) >= target_online {
            break;
        }
        core::hint::spin_loop();
    }

    ONLINE_CPUS.load(Ordering::Acquire)
}

extern "C" fn ap_core_entry(smp_info: *const SmpInfo) -> ! {
    let idx = if smp_info.is_null() {
        1
    } else {
        unsafe { (*smp_info).extra_argument.load(Ordering::Acquire) as usize }
    }
    .min(MAX_CPUS - 1);

    unsafe {
        let block = &mut PER_CPU[idx];
        load_ap_gdt_tss_idt_and_syscall(
            &mut block.gdt,
            &mut block.tss,
            &mut block.syscall_scratch,
            block.rsp0_top,
        );
        block.online.store(true, Ordering::Release);
    }
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);

    // Per-AP Tier-1 work & hardware offloaded polling loop
    loop {
        let has_work = unsafe { PER_CPU[idx].run_queue.dequeue().is_some() };
        if idx == 1 {
            // Dedicate AP #1 (when available) to low-latency NIC TX/RX DMA ring pumping
            nic::kick_and_poll_nic();
        }
        if !has_work {
            #[cfg(all(target_arch = "x86_64", not(kani)))]
            unsafe {
                core::arch::asm!("pause", options(nomem, nostack));
            }
        }
    }
}
