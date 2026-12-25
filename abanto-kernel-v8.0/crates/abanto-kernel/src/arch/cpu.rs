//! x86_64 GDT, 64-bit TSS, IDT, SYSCALL/SYSRET Context-Switch Trampoline, and Ring-3 Entry

use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

pub const IRQ_BIT_TIMER: u64 = 1 << 0;
pub const IRQ_BIT_INPUT: u64 = 1 << 1;

static TIMER_IRQ_TICKS: AtomicU64 = AtomicU64::new(0);
static IRQ_PENDING_MASK: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
pub fn timer_irq_ticks() -> u64 {
    TIMER_IRQ_TICKS.load(Ordering::Relaxed)
}

#[inline(always)]
pub fn irq_pending_mask() -> u64 {
    IRQ_PENDING_MASK.load(Ordering::Acquire)
}

#[inline(always)]
pub fn take_irq_pending(bits: u64) -> bool {
    (IRQ_PENDING_MASK.fetch_and(!bits, Ordering::AcqRel) & bits) != 0
}

#[inline(always)]
pub fn clear_irq_pending() {
    IRQ_PENDING_MASK.store(0, Ordering::Release);
}

#[inline(always)]
pub fn signal_irq_wake(bits: u64) {
    IRQ_PENDING_MASK.fetch_or(bits, Ordering::Release);
}

/// Atomically enables interrupts for a single `hlt` cycle and disables them on wake.
///
/// # Safety
/// Must be called from Ring-0 with interrupts disabled (`IF=0`).
#[inline(always)]
pub unsafe fn halt_until_irq() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        // On x86_64, `sti` defers interrupt delivery until after the following instruction,
        // so `sti; hlt` avoids the lost-wakeup race.
        core::arch::asm!("sti", "hlt", "cli", options(nomem, nostack));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    core::hint::spin_loop();
}

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
pub const USER_DS: u16 = 0x18 | 3;
pub const USER_CS: u16 = 0x20 | 3;
pub const TSS_SEL: u16 = 0x28;

const KERNEL_STACK_SIZE: usize = 32 * 1024;
#[repr(C, align(16))]
struct AlignedKernelStack([u8; KERNEL_STACK_SIZE]);
static mut KERNEL_RSP0_STACK: AlignedKernelStack = AlignedKernelStack([0; KERNEL_STACK_SIZE]);
static mut DF_IST_STACK: AlignedKernelStack = AlignedKernelStack([0; KERNEL_STACK_SIZE]);

#[repr(C)]
pub struct CpuSyscallScratch {
    pub kernel_rsp: u64,
    pub saved_user_rsp: u64,
}

#[no_mangle]
pub static mut CPU_SYSCALL_SCRATCH: CpuSyscallScratch = CpuSyscallScratch {
    kernel_rsp: 0,
    saved_user_rsp: 0,
};

/// Full register frame saved on the kernel stack during `SYSCALL` and restored on `SYSRETQ`.
/// Allows transparent Ring-3 domain context switching across isolated CR3 spaces.
#[repr(C)]
#[derive(Copy, Clone)]
pub struct SyscallFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64, // User RFLAGS
    pub rcx: u64, // User RIP
    pub r9: u64,
    pub r8: u64,
    pub r10: u64, // Syscall arg3
    pub rdx: u64, // Syscall arg2
    pub rsi: u64, // Syscall arg1
    pub rdi: u64, // Syscall arg0 (and initial handoff ptr)
    pub rax: u64, // Syscall number / return value
    pub user_rsp: u64,
}

impl SyscallFrame {
    pub const ZERO: Self = Self {
        r15: 0,
        r14: 0,
        r13: 0,
        r12: 0,
        rbp: 0,
        rbx: 0,
        r11: 0x202,
        rcx: 0,
        r9: 0,
        r8: 0,
        r10: 0,
        rdx: 0,
        rsi: 0,
        rdi: 0,
        rax: 0,
        user_rsp: 0,
    };
}

#[repr(C, packed)]
struct DescriptorTablePtr {
    limit: u16,
    base: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct TaskStateSegment {
    _reserved1: u32,
    pub rsp0: u64,
    pub rsp1: u64,
    pub rsp2: u64,
    _reserved2: u64,
    pub ist: [u64; 7],
    _reserved3: u64,
    _reserved4: u16,
    pub iomap_base: u16,
}

impl TaskStateSegment {
    pub const fn new() -> Self {
        Self {
            _reserved1: 0,
            rsp0: 0,
            rsp1: 0,
            rsp2: 0,
            _reserved2: 0,
            ist: [0; 7],
            _reserved3: 0,
            _reserved4: 0,
            iomap_base: size_of::<Self>() as u16,
        }
    }
}

#[repr(C, align(16))]
pub struct GdtTable {
    pub entries: [u64; 7],
}

static mut TSS: TaskStateSegment = TaskStateSegment::new();
static mut GDT: GdtTable = GdtTable { entries: [0; 7] };

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    fn set_handler(&mut self, handler_addr: u64, ist: u8, dpl3: bool) {
        self.offset_low = handler_addr as u16;
        self.selector = KERNEL_CS;
        self.ist = ist & 0x7;
        self.type_attr = if dpl3 { 0xEE } else { 0x8E };
        self.offset_mid = (handler_addr >> 16) as u16;
        self.offset_high = (handler_addr >> 32) as u32;
        self.zero = 0;
    }
}

#[repr(C, align(16))]
struct IdtTable {
    entries: [IdtEntry; 256],
}

static mut IDT: IdtTable = IdtTable {
    entries: [IdtEntry::missing(); 256],
};

#[inline(always)]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let low = value as u32;
        let high = (value >> 32) as u32;
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = (msr, value);
}

#[inline(always)]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let low: u32;
        let high: u32;
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags)
        );
        ((high as u64) << 32) | (low as u64)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = msr;
        0
    }
}

pub fn init_gdt_tss_idt_and_syscall() {
    unsafe {
        let stack_top =
            (core::ptr::addr_of!(KERNEL_RSP0_STACK) as u64 + KERNEL_STACK_SIZE as u64) & !0xFu64;
        let df_ist_top =
            (core::ptr::addr_of!(DF_IST_STACK) as u64 + KERNEL_STACK_SIZE as u64) & !0xFu64;
        TSS.rsp0 = stack_top;
        TSS.ist[0] = df_ist_top;
        CPU_SYSCALL_SCRATCH.kernel_rsp = stack_top;

        GDT.entries[0] = 0;
        GDT.entries[1] = 0x00AF_9A00_0000_FFFF; // Kernel CS 64 (0x08)
        GDT.entries[2] = 0x00CF_9200_0000_FFFF; // Kernel DS    (0x10)
        GDT.entries[3] = 0x00CF_F200_0000_FFFF; // User DS      (0x18)
        GDT.entries[4] = 0x00AF_FA00_0000_FFFF; // User CS 64   (0x20)

        let tss_addr = core::ptr::addr_of!(TSS) as u64;
        let tss_limit = (size_of::<TaskStateSegment>() - 1) as u64;
        let tss_low = (tss_limit & 0xFFFF)
            | ((tss_addr & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_addr >> 24) & 0xFF) << 56);
        let tss_high = tss_addr >> 32;
        GDT.entries[5] = tss_low;
        GDT.entries[6] = tss_high;

        let gdtr = DescriptorTablePtr {
            limit: (size_of::<GdtTable>() - 1) as u16,
            base: core::ptr::addr_of!(GDT) as u64,
        };

        #[cfg(all(target_arch = "x86_64", not(kani)))]
        {
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push {kcs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ax, {kds}",
                "mov ds, ax",
                "mov es, ax",
                "mov ss, ax",
                "ltr {tss:x}",
                gdtr = in(reg) &gdtr,
                kcs = const KERNEL_CS as u64,
                kds = const KERNEL_DS,
                tss = in(reg) TSS_SEL,
                out("rax") _,
            );
        }

        IDT.entries[6].set_handler(ud_handler as *const () as u64, 0, false);
        IDT.entries[8].set_handler(df_handler as *const () as u64, 1, false);
        IDT.entries[13].set_handler(gp_handler as *const () as u64, 0, false);
        IDT.entries[14].set_handler(pf_handler as *const () as u64, 0, false);

        // Remap legacy 8259A PIC to vectors 0x20..0x2F and unmask only IRQ0 (timer),
        // IRQ1 (keyboard), IRQ2 (slave cascade), and IRQ12 (pointer) for event-driven wake.
        remap_and_mask_pic();
        let master_irq = pic_master_irq_handler as *const () as u64;
        let slave_irq = pic_slave_irq_handler as *const () as u64;
        let mut vec = 32usize;
        while vec < 40 {
            IDT.entries[vec].set_handler(master_irq, 0, false);
            vec += 1;
        }
        while vec < 48 {
            IDT.entries[vec].set_handler(slave_irq, 0, false);
            vec += 1;
        }
        IDT.entries[32].set_handler(irq0_timer_handler as *const () as u64, 0, false);
        IDT.entries[33].set_handler(irq1_input_handler as *const () as u64, 0, false);
        IDT.entries[44].set_handler(irq12_input_handler as *const () as u64, 0, false);

        let idtr = DescriptorTablePtr {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: core::ptr::addr_of!(IDT) as u64,
        };

        #[cfg(all(target_arch = "x86_64", not(kani)))]
        core::arch::asm!("lidt [{idtr}]", idtr = in(reg) &idtr);

        const IA32_EFER: u32 = 0xC000_0080;
        const IA32_STAR: u32 = 0xC000_0081;
        const IA32_LSTAR: u32 = 0xC000_0082;
        const IA32_FMASK: u32 = 0xC000_0084;
        const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

        #[cfg(all(target_arch = "x86_64", not(kani)))]
        {
            let mut cr4: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
            let cleared = cr4 & !((1u64 << 20) | (1u64 << 21));
            if cleared != cr4 {
                core::arch::asm!("mov cr4, {}", in(reg) cleared, options(nomem, nostack));
            }
        }

        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | 1 | (1 << 11));
        let star = ((0x0010u64) << 48) | ((KERNEL_CS as u64) << 32);
        wrmsr(IA32_STAR, star);
        wrmsr(IA32_LSTAR, syscall_trampoline as *const () as u64);
        wrmsr(IA32_FMASK, 0x200);
        wrmsr(IA32_KERNEL_GS_BASE, core::ptr::addr_of!(CPU_SYSCALL_SCRATCH) as u64);
        crate::mm::paging::init_pat_wc();
    }
}

/// Initializes a dedicated GDT, 64-bit TSS, IDT reference, and SYSCALL MSRs on an AP core.
///
/// # Safety
/// Caller must supply unique per-core `gdt`, `tss`, `scratch`, and valid `rsp0_top`.
pub unsafe fn load_ap_gdt_tss_idt_and_syscall(
    gdt: &mut GdtTable,
    tss: &mut TaskStateSegment,
    scratch: &mut CpuSyscallScratch,
    rsp0_top: u64,
) {
    unsafe {
        tss.rsp0 = rsp0_top;
        tss.ist[0] = rsp0_top;
        scratch.kernel_rsp = rsp0_top;

        gdt.entries[0] = 0;
        gdt.entries[1] = 0x00AF_9A00_0000_FFFF;
        gdt.entries[2] = 0x00CF_9200_0000_FFFF;
        gdt.entries[3] = 0x00CF_F200_0000_FFFF;
        gdt.entries[4] = 0x00AF_FA00_0000_FFFF;

        let tss_addr = tss as *const TaskStateSegment as u64;
        let tss_limit = (size_of::<TaskStateSegment>() - 1) as u64;
        gdt.entries[5] = (tss_limit & 0xFFFF)
            | ((tss_addr & 0x00FF_FFFF) << 16)
            | (0x89u64 << 40)
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_addr >> 24) & 0xFF) << 56);
        gdt.entries[6] = tss_addr >> 32;

        let gdtr = DescriptorTablePtr {
            limit: (size_of::<GdtTable>() - 1) as u16,
            base: gdt as *const GdtTable as u64,
        };
        let idtr = DescriptorTablePtr {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: core::ptr::addr_of!(IDT) as u64,
        };

        #[cfg(all(target_arch = "x86_64", not(kani)))]
        {
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push {kcs}",
                "lea rax, [rip + 2f]",
                "push rax",
                "retfq",
                "2:",
                "mov ax, {kds}",
                "mov ds, ax",
                "mov es, ax",
                "mov ss, ax",
                "ltr {tss:x}",
                "lidt [{idtr}]",
                gdtr = in(reg) &gdtr,
                idtr = in(reg) &idtr,
                kcs = const KERNEL_CS as u64,
                kds = const KERNEL_DS,
                tss = in(reg) TSS_SEL,
                out("rax") _,
            );
        }

        const IA32_EFER: u32 = 0xC000_0080;
        const IA32_STAR: u32 = 0xC000_0081;
        const IA32_LSTAR: u32 = 0xC000_0082;
        const IA32_FMASK: u32 = 0xC000_0084;
        const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

        #[cfg(all(target_arch = "x86_64", not(kani)))]
        {
            let mut cr4: u64;
            core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
            let cleared = cr4 & !((1u64 << 20) | (1u64 << 21));
            if cleared != cr4 {
                core::arch::asm!("mov cr4, {}", in(reg) cleared, options(nomem, nostack));
            }
        }

        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | 1 | (1 << 11));
        wrmsr(IA32_STAR, ((0x0010u64) << 48) | ((KERNEL_CS as u64) << 32));
        wrmsr(IA32_LSTAR, syscall_trampoline as *const () as u64);
        wrmsr(IA32_FMASK, 0x200);
        wrmsr(IA32_KERNEL_GS_BASE, scratch as *const CpuSyscallScratch as u64);
    }
}

#[repr(C)]
pub struct InterruptFrame {
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

extern "x86-interrupt" fn ud_handler(frame: InterruptFrame) {
    let dom_id = crate::proc::domain::active_domain_id();
    if dom_id != 0 {
        crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
    }
    crate::kprintln!("[FAULT #UD] domain={} rip={:#x} cs={:#x}", dom_id, frame.rip, frame.cs);
    halt_forever();
}

unsafe fn remap_and_mask_pic() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        use crate::arch::serial::outb;
        outb(0x20, 0x11); // ICW1: initialize master PIC + expect ICW4
        outb(0xA0, 0x11); // ICW1: initialize slave PIC + expect ICW4
        outb(0x21, 0x20); // ICW2: master vector offset = 0x20 (32)
        outb(0xA1, 0x28); // ICW2: slave vector offset  = 0x28 (40)
        outb(0x21, 0x04); // ICW3: slave wired on IRQ2
        outb(0xA1, 0x02); // ICW3: slave cascade identity
        outb(0x21, 0x01); // ICW4: 8086/88 mode
        outb(0xA1, 0x01);
        outb(0x21, 0xF8); // Unmask IRQ0 (timer), IRQ1 (keyboard), IRQ2 (cascade); mask rest
        outb(0xA1, 0xEF); // Unmask IRQ12 (slave line 4, pointer); mask rest
    }
}

extern "x86-interrupt" fn irq0_timer_handler(_frame: InterruptFrame) {
    TIMER_IRQ_TICKS.fetch_add(1, Ordering::Relaxed);
    IRQ_PENDING_MASK.fetch_or(IRQ_BIT_TIMER, Ordering::Release);
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0x20, 0x20);
    }
}

extern "x86-interrupt" fn irq1_input_handler(_frame: InterruptFrame) {
    IRQ_PENDING_MASK.fetch_or(IRQ_BIT_INPUT, Ordering::Release);
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0x20, 0x20);
    }
}

extern "x86-interrupt" fn irq12_input_handler(_frame: InterruptFrame) {
    IRQ_PENDING_MASK.fetch_or(IRQ_BIT_INPUT, Ordering::Release);
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0xA0, 0x20);
        crate::arch::serial::outb(0x20, 0x20);
    }
}

extern "x86-interrupt" fn pic_master_irq_handler(_frame: InterruptFrame) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0x20, 0x20);
    }
}

extern "x86-interrupt" fn pic_slave_irq_handler(_frame: InterruptFrame) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        crate::arch::serial::outb(0xA0, 0x20);
        crate::arch::serial::outb(0x20, 0x20);
    }
}

extern "x86-interrupt" fn df_handler(frame: InterruptFrame, err: u64) -> ! {
    crate::kprintln!(
        "[FAULT #DF] err={:#x} rip={:#x} cs={:#x} rsp={:#x}",
        err,
        frame.rip,
        frame.cs,
        frame.rsp
    );
    halt_forever();
}

extern "x86-interrupt" fn gp_handler(frame: InterruptFrame, err: u64) {
    let dom_id = crate::proc::domain::active_domain_id();
    if dom_id != 0 {
        crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
    }
    crate::kprintln!(
        "[FAULT #GP] domain={} err={:#x} rip={:#x} cs={:#x}",
        dom_id,
        err,
        frame.rip,
        frame.cs
    );
    halt_forever();
}

extern "x86-interrupt" fn pf_handler(frame: InterruptFrame, err: u64) {
    let mut cr2: u64 = 0;
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack));
    }
    let dom_id = crate::proc::domain::active_domain_id();
    if dom_id != 0 {
        crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
        crate::proc::shield_record_page_fault(dom_id);
        let (verdict, _) = crate::proc::shield_evaluate_and_adapt(dom_id, false);
        crate::kprintln!(
            "[FAULT #PF] domain={} verdict={:?} cr2={:#x} err={:#x} rip={:#x} cs={:#x}",
            dom_id,
            verdict,
            cr2,
            err,
            frame.rip,
            frame.cs
        );
    } else {
        crate::kprintln!(
            "[FAULT #PF] cr2={:#x} err={:#x} rip={:#x} cs={:#x}",
            cr2,
            err,
            frame.rip,
            frame.cs
        );
    }
    halt_forever();
}

#[inline(always)]
pub fn halt_forever() -> ! {
    loop {
        #[cfg(all(target_arch = "x86_64", not(kani)))]
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
        #[cfg(not(all(target_arch = "x86_64", not(kani))))]
        core::hint::spin_loop();
    }
}

/// Naked `SYSCALL` entry trampoline saving a complete `SyscallFrame`,
/// invoking `kernel_syscall_dispatch(&mut SyscallFrame) -> next_cr3`, switching CR3 if needed,
/// and executing `sysretq` into the active Ring-3 domain.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[naked]
pub unsafe extern "C" fn syscall_trampoline() {
    unsafe {
        core::arch::naked_asm!(
            "swapgs",
            "mov gs:[8], rsp",
            "mov rsp, gs:[0]",
            "push qword ptr gs:[8]", // user_rsp
            "push rax",
            "push rdi",
            "push rsi",
            "push rdx",
            "push r10",
            "push r8",
            "push r9",
            "push rcx",               // user RIP
            "push r11",               // user RFLAGS
            "push rbx",
            "push rbp",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            "mov rdi, rsp",           // arg0 = &mut SyscallFrame
            "call {dispatch}",        // returns target CR3 physical address in rax (0 = keep current)
            "test rax, rax",
            "jz 2f",
            "mov rcx, cr3",
            "cmp rax, rcx",
            "je 2f",
            "mov cr3, rax",
            "2:",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "pop r11",
            "pop rcx",
            "pop r9",
            "pop r8",
            "pop r10",
            "pop rdx",
            "pop rsi",
            "pop rdi",
            "pop rax",
            "pop rsp",
            "swapgs",
            "sysretq",
            dispatch = sym crate::proc::domain::kernel_syscall_dispatch,
        );
    }
}

#[cfg(not(all(target_arch = "x86_64", not(kani))))]
pub unsafe extern "C" fn syscall_trampoline() {}

/// Transitions CPU from Ring-0 into the initial Ring-3 domain via `iretq`.
///
/// # Safety
/// Caller must ensure `pml4_phys`, `entry_rip`, `user_rsp`, and `handoff_vaddr` are mapped
/// with `USER_ACCESSIBLE` permissions inside `pml4_phys`.
pub unsafe fn enter_ring3(
    pml4_phys: u64,
    entry_rip: u64,
    user_rsp: u64,
    handoff_vaddr: u64,
) -> ! {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!(
            "cli",
            "mov cr3, r12",
            "mov ax, {uds}",
            "mov ds, ax",
            "mov es, ax",
            "push {uds_q}",
            "push r14",
            "push 0x202",
            "push {ucs_q}",
            "push r13",
            "mov rdi, r15",
            "xor rax, rax",
            "xor rbx, rbx",
            "xor rcx, rcx",
            "xor rdx, rdx",
            "xor rsi, rsi",
            "xor rbp, rbp",
            "xor r12, r12",
            "xor r13, r13",
            "xor r14, r14",
            "xor r15, r15",
            "iretq",
            in("r12") pml4_phys,
            in("r13") entry_rip,
            in("r14") user_rsp,
            in("r15") handoff_vaddr,
            uds = const USER_DS,
            uds_q = const USER_DS as u64,
            ucs_q = const USER_CS as u64,
            options(noreturn)
        );
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (pml4_phys, entry_rip, user_rsp, handoff_vaddr);
        halt_forever();
    }
}
