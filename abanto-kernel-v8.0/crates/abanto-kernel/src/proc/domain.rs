//! Ring-3 Domain Isolation, Capability Table, Zero-Copy IPC & Syscall Dispatcher

use crate::arch::cpu::{
    enter_ring3, halt_forever, halt_until_irq, irq_pending_mask, take_irq_pending, timer_irq_ticks,
    SyscallFrame, IRQ_BIT_INPUT, IRQ_BIT_TIMER,
};
use crate::arch::serial::write_bytes;
use crate::arch::smp;
use crate::hw::{gpu, nic, nvme, xhci};
use crate::mm::frame::{alloc_frame, hhdm_offset};
use crate::mm::frame::hhdm_offset as _hhdm;
use crate::mm::paging::{AddressSpace, FLAG_NO_EXECUTE, FLAG_PRESENT, FLAG_USER, FLAG_WRITABLE};
use crate::proc::adm_mgr;
use abanto_abi::capability::{CapabilityKind, CapabilityRights, CapabilityToken};
use abanto_abi::gdi::{GdiOp, GdiRequest, ADM_GDI_DATA_MAX, ADM_GDI_DATA_VA, ADM_GDI_REQ_VA};
use abanto_abi::handoff::{BootHandoffBlock, HardwareInventoryHeader, ProcessRole, MAX_HANDOFF_CAPS};
use abanto_abi::module_lifecycle::{
    AbantoUri, AdmCatalogResponse, AdmLifecycleRequest, AdmModuleListResponse, VfsOpKind,
    VfsOpRequest, ADM_LIST_CATALOG, ADM_VFS_DATA_MAX, ADM_VFS_REQ_VA, PKG_KIND_ADM, PKG_KIND_AEP,
    URI_SCHEME_ABANTO, URI_SCHEME_USB0,
};
use abanto_abi::net_socket::{NetSocketRequest, ADM_NET_DATA_MAX, ADM_NET_REQ_VA};
use abanto_abi::syscall::{SyscallError, SyscallNumber};
use abanto_abi::PAGE_SIZE_4K;
use core::mem::size_of;
use core::sync::atomic::{AtomicU64, Ordering};

const ADM_SANDBOX_SENTINEL: usize = usize::MAX;

pub const MAX_DOMAINS: usize = 8;
const IPC_RING_SLOTS: usize = 16;
const IPC_MSG_MAX: usize = 256;

#[derive(Copy, Clone, Eq, PartialEq)]
pub enum DomainState {
    Empty,
    Runnable,
    WaitingInput,
    Exited,
    Quarantined,
}

#[derive(Copy, Clone)]
struct IpcMessage {
    len: usize,
    data: [u8; IPC_MSG_MAX],
}

impl IpcMessage {
    const EMPTY: Self = Self {
        len: 0,
        data: [0u8; IPC_MSG_MAX],
    };
}

struct IpcMailbox {
    queue: [IpcMessage; IPC_RING_SLOTS],
    head: usize,
    tail: usize,
    count: usize,
}

impl IpcMailbox {
    const fn new() -> Self {
        Self {
            queue: [IpcMessage::EMPTY; IPC_RING_SLOTS],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if self.count >= IPC_RING_SLOTS || bytes.len() > IPC_MSG_MAX {
            return Err(());
        }
        self.queue[self.tail].len = bytes.len();
        self.queue[self.tail].data[..bytes.len()].copy_from_slice(bytes);
        self.tail = (self.tail + 1) % IPC_RING_SLOTS;
        self.count += 1;
        Ok(())
    }

    fn pop(&mut self, dst: &mut [u8]) -> Option<usize> {
        if self.count == 0 {
            return None;
        }
        let msg = &self.queue[self.head];
        let copy_len = msg.len.min(dst.len());
        dst[..copy_len].copy_from_slice(&msg.data[..copy_len]);
        self.head = (self.head + 1) % IPC_RING_SLOTS;
        self.count -= 1;
        Some(copy_len)
    }
}

pub struct DomainControlBlock {
    pub id: u64,
    pub role: ProcessRole,
    pub state: DomainState,
    pub space: AddressSpace,
    pub frame: SyscallFrame,
    pub handoff_vaddr: u64,
    pub caps: [CapabilityToken; MAX_HANDOFF_CAPS],
    pub cap_count: usize,
    pub quantum_ticks: u32,
    pub enclave: crate::proc::hw_enclave::HardwareEnclaveContext,
}

impl DomainControlBlock {
    const EMPTY: Self = Self {
        id: 0,
        role: ProcessRole::Unknown,
        state: DomainState::Empty,
        space: AddressSpace { pml4_phys: 0 },
        frame: SyscallFrame::ZERO,
        handoff_vaddr: 0,
        caps: [CapabilityToken::EMPTY; MAX_HANDOFF_CAPS],
        cap_count: 0,
        quantum_ticks: crate::proc::ai_shield::AiBehavioralShield::BASE_QUANTUM_TICKS,
        enclave: crate::proc::hw_enclave::HardwareEnclaveContext::empty(),
    };
}

#[derive(Copy, Clone)]
enum AdmExecPhase {
    Idle,
    RunningInit {
        caller_idx: usize,
        slot_idx: usize,
    },
    RunningUnloadForRemove {
        caller_idx: usize,
        slot_idx: usize,
    },
    RunningUnloadForUpdate {
        caller_idx: usize,
        slot_idx: usize,
        was_running: bool,
        new_phys: u64,
        new_len: usize,
        new_pages: usize,
        name: [u8; 32],
        name_len: u8,
        path: [u8; 96],
        path_len: u8,
    },
    RunningVfsDispatch {
        caller_idx: usize,
        slot_idx: usize,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
    RunningPowerControl {
        caller_idx: usize,
        mode: u64,
    },
    RunningNetDispatch {
        caller_idx: usize,
        slot_idx: usize,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
    RunningGdiDispatch {
        caller_idx: usize,
        slot_idx: usize,
        op_raw: u32,
        slot_hint: usize,
        has_slot_hint: bool,
        req_user_va: u64,
        data_user_va: u64,
        data_cap: u32,
    },
}

static mut DOMAINS: [DomainControlBlock; MAX_DOMAINS] = [const { DomainControlBlock::EMPTY }; MAX_DOMAINS];
static mut ACTIVE_DOMAIN_IDX: usize = 0;
static mut DOMAIN_COUNT: usize = 0;
static mut IPC_MAILBOX: IpcMailbox = IpcMailbox::new();
static mut ADM_EXEC_DCB: DomainControlBlock = DomainControlBlock::EMPTY;
static mut ADM_EXEC_PHASE: AdmExecPhase = AdmExecPhase::Idle;
static mut SYSCALL_LIST_SCRATCH: AdmModuleListResponse = AdmModuleListResponse::EMPTY;
static mut SYSCALL_CAT_SCRATCH: AdmCatalogResponse = AdmCatalogResponse::EMPTY;
static mut SYSCALL_VFS_DATA_SCRATCH: [u8; ADM_VFS_DATA_MAX] = [0u8; ADM_VFS_DATA_MAX];
static mut SYSCALL_NET_DATA_SCRATCH: [u8; ADM_NET_DATA_MAX] = [0u8; ADM_NET_DATA_MAX];
static mut SYSCALL_GDI_DATA_SCRATCH: [u8; ADM_GDI_DATA_MAX] = [0u8; ADM_GDI_DATA_MAX];
static NEXT_CAP_HANDLE: AtomicU64 = AtomicU64::new(100);
static KERNEL_TICKS: AtomicU64 = AtomicU64::new(1);

pub fn register_domain(
    role: ProcessRole,
    space: AddressSpace,
    entry_rip: u64,
    stack_top: u64,
    handoff_vaddr: u64,
    hw_info: HardwareInventoryHeader,
    gpu_ring: Option<(u64, usize)>,
    input_ring_phys: Option<u64>,
    net_ring: Option<(u64, usize)>,
    has_nvme: bool,
) -> Result<usize, &'static str> {
    unsafe {
        let idx = DOMAIN_COUNT;
        if idx >= MAX_DOMAINS {
            return Err("Max domains exceeded");
        }
        let domain_id = (idx + 1) as u64;
        crate::proc::shield_register_domain(domain_id);

        let handoff_phys = alloc_frame().ok_or("OOM handoff page")?;
        space
            .map_4k(
                handoff_vaddr,
                handoff_phys,
                FLAG_PRESENT | FLAG_USER | FLAG_NO_EXECUTE,
            )
            .map_err(|_| "Failed mapping handoff block")?;

        let mut handoff = BootHandoffBlock::new(role, domain_id);
        handoff.hardware = hw_info;

        let mut caps = [CapabilityToken::EMPTY; MAX_HANDOFF_CAPS];
        let mut cap_count = 0usize;

        // 1. Console capability
        let console_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
        let console_rights = CapabilityRights::CONSOLE_IO;
        caps[cap_count] = CapabilityToken {
            handle: console_handle,
            kind: CapabilityKind::ConsolePort,
            _pad: 0,
            rights: console_rights,
            base_vaddr: 0,
            byte_len: 0,
            kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, console_handle, CapabilityKind::ConsolePort, console_rights),
        };
        cap_count += 1;

        // 2. IPC Endpoint capability
        let ipc_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
        let ipc_rights = CapabilityRights(CapabilityRights::IPC_SEND.0 | CapabilityRights::IPC_RECV.0);
        caps[cap_count] = CapabilityToken {
            handle: ipc_handle,
            kind: CapabilityKind::IpcEndpoint,
            _pad: 0,
            rights: ipc_rights,
            base_vaddr: 0,
            byte_len: 0,
            kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, ipc_handle, CapabilityKind::IpcEndpoint, ipc_rights),
        };
        cap_count += 1;

        // 3. Shared AsutraInputRing capability
        if let Some(in_phys) = input_ring_phys {
            let input_vaddr = 0x0000_0030_0000_0000u64;
            space
                .map_4k(
                    input_vaddr,
                    in_phys,
                    FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                )
                .map_err(|_| "Failed mapping AsutraInputRing")?;
            let input_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let input_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::INPUT_READ.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: input_handle,
                kind: CapabilityKind::InputEventRing,
                _pad: 0,
                rights: input_rights,
                base_vaddr: input_vaddr,
                byte_len: PAGE_SIZE_4K as u64,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, input_handle, CapabilityKind::InputEventRing, input_rights),
            };
            cap_count += 1;
        }

        // 4. Role-exclusive hardware capabilities (`NvmeNamespace` + `NetDeviceRing` for `abanto-os.aos`)
        if matches!(role, ProcessRole::AbantoOs) {
            if has_nvme {
                let nvme_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let nvme_rights = CapabilityRights(
                    CapabilityRights::NVME_BLOCK_IO.0
                        | CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::TIME_TRAVEL_SNAP.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: nvme_handle,
                    kind: CapabilityKind::NvmeNamespace,
                    _pad: 0,
                    rights: nvme_rights,
                    base_vaddr: 0,
                    byte_len: 0,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, nvme_handle, CapabilityKind::NvmeNamespace, nvme_rights),
                };
                cap_count += 1;
            }

            if let Some((net_phys, net_pages)) = net_ring {
                let net_vaddr = 0x0000_0040_0000_0000u64;
                for p in 0..net_pages {
                    space
                        .map_4k(
                            net_vaddr + (p * PAGE_SIZE_4K) as u64,
                            net_phys + (p * PAGE_SIZE_4K) as u64,
                            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                        )
                        .map_err(|_| "Failed mapping AsutraNetRing")?;
                }
                let net_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let net_rights = CapabilityRights(
                    CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::NET_IO.0
                        | CapabilityRights::MESH_ROUTE.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: net_handle,
                    kind: CapabilityKind::NetDeviceRing,
                    _pad: 0,
                    rights: net_rights,
                    base_vaddr: net_vaddr,
                    byte_len: (net_pages * PAGE_SIZE_4K) as u64,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, net_handle, CapabilityKind::NetDeviceRing, net_rights),
                };
                cap_count += 1;
            }
        }

        // 5. GPU Command Ring capability exclusive to `asutra-gui.aui`
        if matches!(role, ProcessRole::AsutraGui) {
            if let Some((ring_phys, ring_pages)) = gpu_ring {
                let ring_vaddr = 0x0000_0020_0000_0000u64;
                for p in 0..ring_pages {
                    space
                        .map_4k(
                            ring_vaddr + (p * PAGE_SIZE_4K) as u64,
                            ring_phys + (p * PAGE_SIZE_4K) as u64,
                            FLAG_PRESENT | FLAG_USER | FLAG_WRITABLE | FLAG_NO_EXECUTE,
                        )
                        .map_err(|_| "Failed mapping AsutraCommandRing")?;
                }
                let gpu_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let gpu_rights = CapabilityRights(
                    CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::GPU_RING_SUBMIT.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: gpu_handle,
                    kind: CapabilityKind::GpuCommandRing,
                    _pad: 0,
                    rights: gpu_rights,
                    base_vaddr: ring_vaddr,
                    byte_len: (ring_pages * PAGE_SIZE_4K) as u64,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, gpu_handle, CapabilityKind::GpuCommandRing, gpu_rights),
                };
                cap_count += 1;
            }
            if cap_count < MAX_HANDOFF_CAPS {
                let gdi_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
                let gdi_rights = CapabilityRights(
                    CapabilityRights::READ.0
                        | CapabilityRights::WRITE.0
                        | CapabilityRights::GDI_DISPATCH.0,
                );
                caps[cap_count] = CapabilityToken {
                    handle: gdi_handle,
                    kind: CapabilityKind::GdiDevice,
                    _pad: 0,
                    rights: gdi_rights,
                    base_vaddr: 0,
                    byte_len: 0,
                    kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(
                        domain_id,
                        gdi_handle,
                        CapabilityKind::GdiDevice,
                        gdi_rights,
                    ),
                };
                cap_count += 1;
            }
        }

        // 6. Dynamic `.adm` Hot-Plug Module Manager capability for BOTH `abanto-os` and `asutra-gui`
        if matches!(role, ProcessRole::AbantoOs | ProcessRole::AsutraGui) && cap_count < MAX_HANDOFF_CAPS {
            let mod_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let mod_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::MODULE_ADMIN.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: mod_handle,
                kind: CapabilityKind::ModuleManager,
                _pad: 0,
                rights: mod_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, mod_handle, CapabilityKind::ModuleManager, mod_rights),
            };
            cap_count += 1;
        }

        // 7. Hot-Swappable VFS Endpoint capability routed to active `abantofs.adm` driver
        if matches!(role, ProcessRole::AbantoOs | ProcessRole::AsutraGui) && cap_count < MAX_HANDOFF_CAPS {
            let fs_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let fs_rights = CapabilityRights(
                CapabilityRights::READ.0 | CapabilityRights::WRITE.0 | CapabilityRights::FS_VFS_OP.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: fs_handle,
                kind: CapabilityKind::FsVfsEndpoint,
                _pad: 0,
                rights: fs_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, fs_handle, CapabilityKind::FsVfsEndpoint, fs_rights),
            };
            cap_count += 1;
        }

        // 8. ACPI PowerControl capability routed to active `acpi_power.adm` driver
        if matches!(role, ProcessRole::AbantoOs | ProcessRole::AsutraGui) && cap_count < MAX_HANDOFF_CAPS {
            let pwr_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let pwr_rights = CapabilityRights::POWER_CONTROL;
            caps[cap_count] = CapabilityToken {
                handle: pwr_handle,
                kind: CapabilityKind::PowerControl,
                _pad: 0,
                rights: pwr_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(domain_id, pwr_handle, CapabilityKind::PowerControl, pwr_rights),
            };
            cap_count += 1;
        }

        // 9. Future-proof Socket API capability routed to active `netstack.adm` Ring-3 driver
        if matches!(role, ProcessRole::AbantoOs | ProcessRole::AsutraGui) && cap_count < MAX_HANDOFF_CAPS {
            let sock_handle = NEXT_CAP_HANDLE.fetch_add(1, Ordering::Relaxed);
            let sock_rights = CapabilityRights(
                CapabilityRights::READ.0
                    | CapabilityRights::WRITE.0
                    | CapabilityRights::NET_SOCKET.0,
            );
            caps[cap_count] = CapabilityToken {
                handle: sock_handle,
                kind: CapabilityKind::NetSocketEndpoint,
                _pad: 0,
                rights: sock_rights,
                base_vaddr: 0,
                byte_len: 0,
                kernel_seal: crate::proc::pqc_seal::pqc_mint_capability_seal(
                    domain_id,
                    sock_handle,
                    CapabilityKind::NetSocketEndpoint,
                    sock_rights,
                ),
            };
            cap_count += 1;
        }

        handoff.capability_count = cap_count as u32;
        handoff.capabilities = caps;

        let handoff_dst = (hhdm_offset() + handoff_phys) as *mut BootHandoffBlock;
        core::ptr::write_volatile(handoff_dst, handoff);

        let mut frame = SyscallFrame::ZERO;
        frame.rcx = entry_rip;
        frame.r11 = 0x202;
        frame.user_rsp = stack_top;
        frame.rdi = handoff_vaddr;

        let stack_bytes = (32 * 1024) as u32;
        let stack_base = (stack_top.saturating_add(8)).saturating_sub(stack_bytes as u64);
        let (ring_base, ring_bytes) = if let Some((_, gpu_pages)) = gpu_ring {
            (0x0000_0020_0000_0000u64, (gpu_pages * PAGE_SIZE_4K) as u32)
        } else if let Some((_, net_pages)) = net_ring {
            (0x0000_0040_0000_0000u64, (net_pages * PAGE_SIZE_4K) as u32)
        } else if input_ring_phys.is_some() {
            (0x0000_0030_0000_0000u64, PAGE_SIZE_4K as u32)
        } else {
            (handoff_vaddr, PAGE_SIZE_4K as u32)
        };
        let enclave = crate::proc::enclave_provision_domain(
            domain_id,
            stack_base,
            stack_bytes,
            ring_base,
            ring_bytes,
        );

        DOMAINS[idx] = DomainControlBlock {
            id: domain_id,
            role,
            state: DomainState::Runnable,
            space,
            frame,
            handoff_vaddr,
            caps,
            cap_count,
            quantum_ticks: crate::proc::ai_shield::AiBehavioralShield::BASE_QUANTUM_TICKS,
            enclave,
        };
        DOMAIN_COUNT += 1;
        let _ = smp::enqueue_on_core(idx, domain_id);
        Ok(idx)
    }
}

pub fn active_domain_id() -> u64 {
    unsafe {
        let idx = ACTIVE_DOMAIN_IDX;
        if idx == ADM_SANDBOX_SENTINEL {
            ADM_EXEC_DCB.id
        } else if idx < DOMAIN_COUNT {
            DOMAINS[idx].id
        } else {
            0
        }
    }
}

pub fn start_first_domain() -> ! {
    unsafe {
        if DOMAIN_COUNT == 0 {
            crate::kprintln!("[KERNEL] No runnable Ring-3 domains loaded; halting.");
            halt_forever();
        }
        ACTIVE_DOMAIN_IDX = 0;
        let dom = &mut DOMAINS[0];
        let is_ui = matches!(dom.role, ProcessRole::AsutraGui);
        let (verdict, quantum) = crate::proc::shield_evaluate_and_adapt(dom.id, is_ui);
        if verdict == crate::proc::ai_shield::BehavioralVerdict::Quarantined {
            dom.quantum_ticks = 0;
            dom.state = DomainState::Quarantined;
            crate::kprintln!("[AI-SHIELD] Initial domain {} quarantined; halting.", dom.id);
            halt_forever();
        }
        dom.quantum_ticks = quantum;
        crate::kprintln!(
            "[RING3] Entering {:?} cr3={:#x} rip={:#x} rsp={:#x} handoff={:#x}",
            dom.role,
            dom.space.pml4_phys,
            dom.frame.rcx,
            dom.frame.user_rsp,
            dom.handoff_vaddr
        );
        enter_ring3(
            dom.space.pml4_phys,
            dom.frame.rcx,
            dom.frame.user_rsp,
            dom.handoff_vaddr,
        );
    }
}

fn validate_cap(dom: &DomainControlBlock, handle: u64, kind: CapabilityKind, required: CapabilityRights) -> Result<(), SyscallError> {
    for i in 0..dom.cap_count {
        let cap = &dom.caps[i];
        if cap.handle == handle {
            if cap.kind != kind {
                return Err(SyscallError::InvalidCapability);
            }
            if !crate::proc::pqc_seal::pqc_verify_capability_seal(
                dom.id,
                cap.handle,
                cap.kind,
                cap.rights,
                cap.kernel_seal,
            ) {
                crate::proc::shield_record_capability_violation(dom.id);
                return Err(SyscallError::InvalidCapability);
            }
            if !cap.rights.contains(required) {
                return Err(SyscallError::PermissionDenied);
            }
            return Ok(());
        }
    }
    Err(SyscallError::InvalidCapability)
}

fn read_user_slice<'a>(dom: &DomainControlBlock, user_vaddr: u64, len: usize, out_buf: &'a mut [u8]) -> Result<&'a [u8], SyscallError> {
    if len == 0 {
        return Ok(&out_buf[..0]);
    }
    if len > out_buf.len() || user_vaddr >= 0x0000_8000_0000_0000 {
        return Err(SyscallError::InvalidPointer);
    }
    let hhdm = hhdm_offset();
    for i in 0..len {
        let va = user_vaddr.checked_add(i as u64).ok_or(SyscallError::InvalidPointer)?;
        let phys = dom.space.translate(va).ok_or(SyscallError::InvalidPointer)?;
        out_buf[i] = unsafe { core::ptr::read_volatile((hhdm + phys) as *const u8) };
    }
    Ok(&out_buf[..len])
}

fn write_user_bytes(dom: &DomainControlBlock, user_vaddr: u64, src: &[u8]) -> Result<(), SyscallError> {
    if user_vaddr >= 0x0000_8000_0000_0000 {
        return Err(SyscallError::InvalidPointer);
    }
    let hhdm = hhdm_offset();
    for (i, &b) in src.iter().enumerate() {
        let va = user_vaddr.checked_add(i as u64).ok_or(SyscallError::InvalidPointer)?;
        let phys = dom.space.translate(va).ok_or(SyscallError::InvalidPointer)?;
        unsafe { core::ptr::write_volatile((hhdm + phys) as *mut u8, b) };
    }
    Ok(())
}

#[no_mangle]
pub extern "C" fn kernel_syscall_dispatch(frame: &mut SyscallFrame) -> u64 {
    KERNEL_TICKS.fetch_add(1, Ordering::Relaxed);
    let polled_inputs = if take_irq_pending(IRQ_BIT_INPUT) {
        let count = xhci::poll_all_input_sources();
        if count > 0 {
            unsafe { wake_waiting_domains() };
        }
        count
    } else {
        0
    };

    let num = frame.rax;
    let arg0 = frame.rdi;
    let arg1 = frame.rsi;
    let arg2 = frame.rdx;
    let arg3 = frame.r10;

    unsafe {
        let cur_idx = ACTIVE_DOMAIN_IDX;
        let dom = if cur_idx == ADM_SANDBOX_SENTINEL {
            &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB)
        } else {
            &mut DOMAINS[cur_idx]
        };
        crate::proc::shield_record_syscall(dom.id);

        let Some(syscall) = SyscallNumber::from_u64(num) else {
            frame.rax = SyscallError::InvalidSyscall as i64 as u64;
            return 0;
        };

        match syscall {
            SyscallNumber::ConsoleWrite => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::ConsolePort, CapabilityRights::CONSOLE_IO) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; 512];
                let len = (arg2 as usize).min(kbuf.len());
                match read_user_slice(dom, arg1, len, &mut kbuf) {
                    Ok(slice) => {
                        write_bytes(slice);
                        frame.rax = slice.len() as u64;
                    }
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::GpuSubmit => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::GpuCommandRing, CapabilityRights::GPU_RING_SUBMIT) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let processed = gpu::drain_command_ring();
                frame.rax = processed as u64;
                0
            }
            SyscallNumber::NvmeReadBlocks => {
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::NvmeNamespace,
                    CapabilityRights(CapabilityRights::NVME_BLOCK_IO.0 | CapabilityRights::READ.0),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; 4096];
                let sectors = (arg3 as u16).clamp(1, 8);
                match nvme::read_primary_sectors(arg1, sectors, kbuf.as_mut_ptr(), kbuf.len()) {
                    Ok(read_bytes) => match write_user_bytes(dom, arg2, &kbuf[..read_bytes]) {
                        Ok(()) => frame.rax = read_bytes as u64,
                        Err(e) => frame.rax = e as i64 as u64,
                    },
                    Err(_) => frame.rax = SyscallError::HardwareFault as i64 as u64,
                }
                0
            }
            SyscallNumber::NvmeWriteBlocks => {
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::NvmeNamespace,
                    CapabilityRights(CapabilityRights::NVME_BLOCK_IO.0 | CapabilityRights::WRITE.0),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; 4096];
                let sectors = (arg3 as u16).clamp(1, 8);
                let byte_len = ((sectors as usize) * 512).min(4096);
                match read_user_slice(dom, arg2, byte_len, &mut kbuf) {
                    Ok(slice) => match nvme::write_primary_sectors(arg1, sectors, slice.as_ptr(), slice.len()) {
                        Ok(written) => frame.rax = written as u64,
                        Err(_) => frame.rax = SyscallError::HardwareFault as i64 as u64,
                    },
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::InputPoll => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::InputEventRing, CapabilityRights::INPUT_READ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let count = xhci::poll_all_input_sources();
                if count > 0 {
                    wake_waiting_domains();
                }
                frame.rax = count as u64;
                0
            }
            SyscallNumber::InjectKeyEvent => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::InputEventRing, CapabilityRights::WRITE) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let ring_phys = xhci::input_ring_phys();
                if ring_phys == 0 {
                    frame.rax = SyscallError::QueueEmpty as i64 as u64;
                    return 0;
                }
                let ascii_raw = (arg2 & 0xFF) as u8;
                let ascii = if matches!(ascii_raw, b'\n' | b'\r' | 0x08 | 0x7F | b'\t' | 0x1B)
                    || (0x20..=0x7E).contains(&ascii_raw)
                {
                    ascii_raw
                } else {
                    0
                };
                let modifiers = (arg3 & 0xFF) as u8;
                let pressed = ((arg3 >> 8) & 1) != 0;
                let mut ev = abanto_abi::input_ring::AsutraInputEvent::EMPTY;
                ev.kind = if pressed {
                    abanto_abi::input_ring::InputEventKind::KeyPress as u16
                } else {
                    abanto_abi::input_ring::InputEventKind::KeyRelease as u16
                };
                ev.hid_usage = (arg1 & 0xFFFF) as u16;
                ev.ascii = ascii;
                ev.modifiers = modifiers;
                let ring = &*((hhdm_offset() + ring_phys) as *const abanto_abi::input_ring::AsutraInputRing);
                frame.rax = if ring.push_event(ev).is_ok() {
                    1
                } else {
                    SyscallError::DeviceBusy as i64 as u64
                };
                0
            }
            SyscallNumber::NetKick => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::NetDeviceRing, CapabilityRights::NET_IO) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                frame.rax = nic::kick_and_poll_nic() as u64;
                0
            }
            SyscallNumber::IpcSend => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::IpcEndpoint, CapabilityRights::IPC_SEND) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; IPC_MSG_MAX];
                let len = (arg2 as usize).min(kbuf.len());
                match read_user_slice(dom, arg1, len, &mut kbuf) {
                    Ok(slice) => {
                        if (*core::ptr::addr_of_mut!(IPC_MAILBOX)).push(slice).is_ok() {
                            wake_waiting_domains();
                            frame.rax = slice.len() as u64;
                        } else {
                            crate::proc::shield_record_ring_drop(dom.id);
                            frame.rax = SyscallError::DeviceBusy as i64 as u64;
                        }
                    }
                    Err(e) => frame.rax = e as i64 as u64,
                }
                0
            }
            SyscallNumber::IpcRecv => {
                if let Err(e) = validate_cap(dom, arg0, CapabilityKind::IpcEndpoint, CapabilityRights::IPC_RECV) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut kbuf = [0u8; IPC_MSG_MAX];
                let max_len = (arg2 as usize).min(kbuf.len());
                if let Some(n) = (*core::ptr::addr_of_mut!(IPC_MAILBOX)).pop(&mut kbuf[..max_len]) {
                    match write_user_bytes(dom, arg1, &kbuf[..n]) {
                        Ok(()) => frame.rax = n as u64,
                        Err(e) => frame.rax = e as i64 as u64,
                    }
                } else {
                    frame.rax = SyscallError::QueueEmpty as i64 as u64;
                }
                0
            }
            SyscallNumber::ModuleInstall => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::MODULE_ADMIN,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<AdmLifecycleRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const AdmLifecycleRequest);
                let req_path = &req.path[..(req.path_len as usize).min(96)];
                if !req_path.is_empty() && AbantoUri::parse(req_path).is_err() {
                    crate::kprintln!("[APM] InvalidUriScheme on install (only abanto:// or usb0:// allowed)");
                    frame.rax = SyscallError::InvalidUriScheme as i64 as u64;
                    return 0;
                }
                let (buf_phys, buf_len, buf_pages) = match adm_mgr::resolve_and_copy_adm_binary(&dom.space, &req) {
                    Ok(v) => v,
                    Err(msg) => {
                        crate::kprintln!("[ADM] Install resolve failed: {}", msg);
                        frame.rax = if msg == "InvalidUriScheme" {
                            SyscallError::InvalidUriScheme as i64 as u64
                        } else {
                            SyscallError::NotFound as i64 as u64
                        };
                        return 0;
                    }
                };
                let name = &req.name[..(req.name_len as usize).min(32)];
                let path = &req.path[..(req.path_len as usize).min(96)];
                let sb_res = adm_mgr::prepare_install_from_phys(buf_phys, buf_len, name, path, None);
                adm_mgr::free_temp_adm_buffer(buf_phys, buf_pages);
                match sb_res {
                    Ok(sb) => {
                        if !sb.needs_immediate_exec {
                            frame.rax = (sb.slot_idx + 1) as u64;
                            0
                        } else {
                            DOMAINS[cur_idx].frame = *frame;
                            setup_adm_sandbox_dcb(&sb);
                            ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                                caller_idx: cur_idx,
                                slot_idx: sb.slot_idx,
                            };
                            ACTIVE_DOMAIN_IDX = ADM_SANDBOX_SENTINEL;
                            *frame = ADM_EXEC_DCB.frame;
                            sb.space.pml4_phys
                        }
                    }
                    Err(msg) => {
                        crate::kprintln!("[APM] REJECTED install: {}", msg);
                        frame.rax = SyscallError::InvalidBinary as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::ModuleUpdate => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::MODULE_ADMIN,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<AdmLifecycleRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const AdmLifecycleRequest);
                let req_path = &req.path[..(req.path_len as usize).min(96)];
                if !req_path.is_empty() && AbantoUri::parse(req_path).is_err() {
                    crate::kprintln!("[APM] InvalidUriScheme on update (only abanto:// or usb0:// allowed)");
                    frame.rax = SyscallError::InvalidUriScheme as i64 as u64;
                    return 0;
                }
                let Some(old_slot) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                    frame.rax = SyscallError::NotFound as i64 as u64;
                    return 0;
                };
                let (new_phys, new_len, new_pages) = match adm_mgr::resolve_and_copy_adm_binary(&dom.space, &req) {
                    Ok(v) => v,
                    Err(msg) => {
                        crate::kprintln!("[ADM] Update resolve failed: {}", msg);
                        frame.rax = if msg == "InvalidUriScheme" {
                            SyscallError::InvalidUriScheme as i64 as u64
                        } else {
                            SyscallError::NotFound as i64 as u64
                        };
                        return 0;
                    }
                };
                let old_kind = adm_mgr::slot_pkg_kind(old_slot);
                let was_running = adm_mgr::slot_was_running(old_slot);
                // Verify replacement binary integrity BEFORE unloading active package
                let new_slice = core::slice::from_raw_parts((_hhdm() + new_phys) as *const u8, new_len);
                match adm_mgr::validate_package_binary(new_slice) {
                    Ok(new_kind) if new_kind == old_kind => {}
                    Ok(_) => {
                        adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                        crate::kprintln!("[APM] REJECTED update: cannot mix ADM8 driver & AEP8 app types");
                        frame.rax = SyscallError::InvalidBinary as i64 as u64;
                        return 0;
                    }
                    Err(msg) => {
                        adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                        crate::kprintln!("[APM] REJECTED update binary: {}", msg);
                        frame.rax = SyscallError::InvalidBinary as i64 as u64;
                        return 0;
                    }
                }
                match adm_mgr::prepare_unload(old_slot) {
                    Ok(unload_sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        setup_adm_sandbox_dcb(&unload_sb);
                        ADM_EXEC_PHASE = AdmExecPhase::RunningUnloadForUpdate {
                            caller_idx: cur_idx,
                            slot_idx: old_slot,
                            was_running,
                            new_phys,
                            new_len,
                            new_pages,
                            name: req.name,
                            name_len: req.name_len,
                            path: req.path,
                            path_len: req.path_len,
                        };
                        ACTIVE_DOMAIN_IDX = ADM_SANDBOX_SENTINEL;
                        *frame = ADM_EXEC_DCB.frame;
                        unload_sb.space.pml4_phys
                    }
                    Err(msg) => {
                        adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                        crate::kprintln!("[APM] Update unload prep failed: {}", msg);
                        frame.rax = SyscallError::DeviceBusy as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::ModuleRemove => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::MODULE_ADMIN,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<AdmLifecycleRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const AdmLifecycleRequest);
                let Some(slot_idx) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                    frame.rax = SyscallError::NotFound as i64 as u64;
                    return 0;
                };
                match adm_mgr::prepare_unload(slot_idx) {
                    Ok(unload_sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        setup_adm_sandbox_dcb(&unload_sb);
                        ADM_EXEC_PHASE = AdmExecPhase::RunningUnloadForRemove {
                            caller_idx: cur_idx,
                            slot_idx,
                        };
                        ACTIVE_DOMAIN_IDX = ADM_SANDBOX_SENTINEL;
                        *frame = ADM_EXEC_DCB.frame;
                        unload_sb.space.pml4_phys
                    }
                    Err(_) => {
                        frame.rax = SyscallError::DeviceBusy as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::ModuleList => {
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::READ,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                if arg3 == ADM_LIST_CATALOG {
                    let needed = size_of::<AdmCatalogResponse>();
                    if (arg2 as usize) < needed {
                        frame.rax = SyscallError::InvalidPointer as i64 as u64;
                        return 0;
                    }
                    let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_CAT_SCRATCH);
                    adm_mgr::fill_catalog_response(scratch);
                    let raw = core::slice::from_raw_parts(scratch as *const _ as *const u8, needed);
                    match write_user_bytes(dom, arg1, raw) {
                        Ok(()) => frame.rax = scratch.count as u64,
                        Err(e) => frame.rax = e as i64 as u64,
                    }
                } else {
                    let needed = size_of::<AdmModuleListResponse>();
                    if (arg2 as usize) < needed {
                        frame.rax = SyscallError::InvalidPointer as i64 as u64;
                        return 0;
                    }
                    let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_LIST_SCRATCH);
                    adm_mgr::fill_active_list_response(scratch);
                    let raw = core::slice::from_raw_parts(scratch as *const _ as *const u8, needed);
                    match write_user_bytes(dom, arg1, raw) {
                        Ok(()) => frame.rax = scratch.count as u64,
                        Err(e) => frame.rax = e as i64 as u64,
                    }
                }
                0
            }
            SyscallNumber::PackageRun => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::ModuleManager,
                    CapabilityRights::MODULE_ADMIN,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<AdmLifecycleRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const AdmLifecycleRequest);
                let req_path = &req.path[..(req.path_len as usize).min(96)];
                if !req_path.is_empty() && AbantoUri::parse(req_path).is_err() {
                    crate::kprintln!("[AEP] InvalidUriScheme on run (only abanto:// or usb0:// allowed)");
                    frame.rax = SyscallError::InvalidUriScheme as i64 as u64;
                    return 0;
                }
                let Some(slot_idx) = adm_mgr::find_active_slot_by_name_or_path(&req) else {
                    frame.rax = SyscallError::NotFound as i64 as u64;
                    return 0;
                };
                match adm_mgr::prepare_run_aep(slot_idx) {
                    Ok(run_sb) => {
                        if !setup_adm_sandbox_dcb(&run_sb) {
                            crate::kprintln!(
                                "[AI-SHIELD] Quarantined AEP sandbox slot #{} rejected",
                                run_sb.slot_idx + 1
                            );
                            frame.rax = SyscallError::PermissionDenied as i64 as u64;
                            return 0;
                        }
                        DOMAINS[cur_idx].frame = *frame;
                        ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                            caller_idx: cur_idx,
                            slot_idx: run_sb.slot_idx,
                        };
                        ACTIVE_DOMAIN_IDX = ADM_SANDBOX_SENTINEL;
                        *frame = ADM_EXEC_DCB.frame;
                        run_sb.space.pml4_phys
                    }
                    Err(msg) => {
                        crate::kprintln!("[AEP] Launch rejected: {}", msg);
                        frame.rax = SyscallError::PermissionDenied as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::VfsDispatch => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::FsVfsEndpoint,
                    CapabilityRights(
                        CapabilityRights::READ.0
                            | CapabilityRights::WRITE.0
                            | CapabilityRights::FS_VFS_OP.0,
                    ),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<VfsOpRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const VfsOpRequest);
                let is_admin_disk_op =
                    req.op == VfsOpKind::Status as u32
                        || req.op == VfsOpKind::Format as u32
                        || req.op == VfsOpKind::VerifyDisk as u32;
                if !is_admin_disk_op
                    && req.uri_scheme != URI_SCHEME_ABANTO
                    && req.uri_scheme != URI_SCHEME_USB0
                {
                    frame.rax = SyscallError::InvalidUriScheme as i64 as u64;
                    return 0;
                }
                let data_user_va = req.data_ptr;
                let data_cap = (req.data_cap as usize).min(ADM_VFS_DATA_MAX) as u32;
                let in_len = if data_user_va != 0 && req.data_len > 0 {
                    (req.data_len as usize).min(ADM_VFS_DATA_MAX)
                } else {
                    0
                };
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_VFS_DATA_SCRATCH);
                if in_len > 0 {
                    if let Err(e) = read_user_slice(dom, data_user_va, in_len, &mut scratch[..in_len]) {
                        frame.rax = e as i64 as u64;
                        return 0;
                    }
                }
                match adm_mgr::prepare_vfs_dispatch(&req, &scratch[..in_len]) {
                    Ok(sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        setup_adm_sandbox_dcb(&sb);
                        ADM_EXEC_DCB.frame.rsi = ADM_VFS_REQ_VA;
                        ADM_EXEC_PHASE = AdmExecPhase::RunningVfsDispatch {
                            caller_idx: cur_idx,
                            slot_idx: sb.slot_idx,
                            req_user_va: arg1,
                            data_user_va,
                            data_cap,
                        };
                        ACTIVE_DOMAIN_IDX = ADM_SANDBOX_SENTINEL;
                        *frame = ADM_EXEC_DCB.frame;
                        sb.space.pml4_phys
                    }
                    Err(msg) => {
                        crate::kprintln!("[VFS] Dispatch unavailable: {}", msg);
                        frame.rax = SyscallError::NotFound as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::PowerControl => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::PowerControl,
                    CapabilityRights::POWER_CONTROL,
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                if arg1 < 1 || arg1 > 3 {
                    frame.rax = SyscallError::InvalidSyscall as i64 as u64;
                    return 0;
                }
                match adm_mgr::prepare_power_control() {
                    Ok(sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        setup_adm_sandbox_dcb(&sb);
                        ADM_EXEC_DCB.frame.rdi = arg1;
                        ADM_EXEC_PHASE = AdmExecPhase::RunningPowerControl {
                            caller_idx: cur_idx,
                            mode: arg1,
                        };
                        ACTIVE_DOMAIN_IDX = ADM_SANDBOX_SENTINEL;
                        *frame = ADM_EXEC_DCB.frame;
                        sb.space.pml4_phys
                    }
                    Err(msg) => {
                        crate::kprintln!(
                            "[POWER] Warning: {} — load abanto://samples/acpi_power.adm first.",
                            msg
                        );
                        frame.rax = SyscallError::NotFound as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::NetSocketOpen
            | SyscallNumber::NetConnect
            | SyscallNumber::NetTlsHandshake
            | SyscallNumber::NetSend
            | SyscallNumber::NetRecv
            | SyscallNumber::NetPoll
            | SyscallNumber::NetClose => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::NetSocketEndpoint,
                    CapabilityRights(
                        CapabilityRights::READ.0
                            | CapabilityRights::WRITE.0
                            | CapabilityRights::NET_SOCKET.0,
                    ),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<NetSocketRequest>()];
                if (arg2 as usize) < req_buf.len() {
                    frame.rax = SyscallError::InvalidPointer as i64 as u64;
                    return 0;
                }
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let req = core::ptr::read_unaligned(req_buf.as_ptr() as *const NetSocketRequest);
                let data_user_va = req.data_ptr;
                let data_cap = (req.data_cap as usize).min(ADM_NET_DATA_MAX) as u32;
                let in_len = if data_user_va != 0 && req.data_len > 0 {
                    (req.data_len as usize).min(ADM_NET_DATA_MAX)
                } else {
                    0
                };
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_NET_DATA_SCRATCH);
                if in_len > 0 {
                    if let Err(e) = read_user_slice(dom, data_user_va, in_len, &mut scratch[..in_len]) {
                        frame.rax = e as i64 as u64;
                        return 0;
                    }
                }
                let _ = nic::kick_and_poll_nic();
                match adm_mgr::prepare_net_dispatch(&req, &scratch[..in_len]) {
                    Ok(sb) => {
                        DOMAINS[cur_idx].frame = *frame;
                        setup_adm_sandbox_dcb(&sb);
                        ADM_EXEC_DCB.frame.rsi = ADM_NET_REQ_VA;
                        ADM_EXEC_PHASE = AdmExecPhase::RunningNetDispatch {
                            caller_idx: cur_idx,
                            slot_idx: sb.slot_idx,
                            req_user_va: arg1,
                            data_user_va,
                            data_cap,
                        };
                        ACTIVE_DOMAIN_IDX = ADM_SANDBOX_SENTINEL;
                        *frame = ADM_EXEC_DCB.frame;
                        sb.space.pml4_phys
                    }
                    Err(msg) => {
                        crate::kprintln!(
                            "[NET] Warning: {} - load abanto://samples/netstack.adm first.",
                            msg
                        );
                        frame.rax = SyscallError::NotFound as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::GdiDispatch => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = SyscallError::PermissionDenied as i64 as u64;
                    return 0;
                }
                if let Err(e) = validate_cap(
                    dom,
                    arg0,
                    CapabilityKind::GdiDevice,
                    CapabilityRights(
                        CapabilityRights::READ.0
                            | CapabilityRights::WRITE.0
                            | CapabilityRights::GDI_DISPATCH.0,
                    ),
                ) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req_buf = [0u8; size_of::<GdiRequest>()];
                if let Err(e) = read_user_slice(dom, arg1, req_buf.len(), &mut req_buf) {
                    frame.rax = e as i64 as u64;
                    return 0;
                }
                let mut req = core::ptr::read_unaligned(req_buf.as_ptr() as *const GdiRequest);
                let data_user_va = arg2;
                let data_cap = (arg3 as usize).min(ADM_GDI_DATA_MAX) as u32;
                let in_len = if data_user_va != 0 && req.data_len > 0 {
                    (req.data_len as usize).min(data_cap as usize).min(ADM_GDI_DATA_MAX)
                } else {
                    0
                };
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_GDI_DATA_SCRATCH);
                if in_len > 0 {
                    if let Err(e) = read_user_slice(dom, data_user_va, in_len, &mut scratch[..in_len]) {
                        frame.rax = e as i64 as u64;
                        return 0;
                    }
                }
                match crate::proc::gdi_mgr::pre_prepare_request(dom.id, &mut req, &scratch[..in_len]) {
                    Ok((op, slot_hint)) => {
                        if adm_mgr::has_active_gdi_driver() {
                            match adm_mgr::prepare_gdi_dispatch(op, slot_hint, &req, &scratch[..in_len]) {
                                Ok(sb) => {
                                    DOMAINS[cur_idx].frame = *frame;
                                    setup_adm_sandbox_dcb(&sb);
                                    ADM_EXEC_DCB.frame.rsi = ADM_GDI_REQ_VA;
                                    ADM_EXEC_DCB.frame.rdx = ADM_GDI_DATA_VA;
                                    ADM_EXEC_PHASE = AdmExecPhase::RunningGdiDispatch {
                                        caller_idx: cur_idx,
                                        slot_idx: sb.slot_idx,
                                        op_raw: op as u32,
                                        slot_hint: slot_hint.unwrap_or(0),
                                        has_slot_hint: slot_hint.is_some(),
                                        req_user_va: arg1,
                                        data_user_va,
                                        data_cap,
                                    };
                                    ACTIVE_DOMAIN_IDX = ADM_SANDBOX_SENTINEL;
                                    *frame = ADM_EXEC_DCB.frame;
                                    return sb.space.pml4_phys;
                                }
                                Err(_) => {}
                            }
                        }
                        let work_len = (data_cap as usize).max(in_len).min(ADM_GDI_DATA_MAX);
                        let ret = crate::proc::gdi_mgr::dispatch_gdi_fallback(
                            op,
                            slot_hint,
                            &mut req,
                            &mut scratch[..work_len],
                        );
                        let out_len = (req.bytes_transferred as usize).min(data_cap as usize).min(ADM_GDI_DATA_MAX);
                        if out_len > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(dom, data_user_va, &scratch[..out_len]);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &req as *const GdiRequest as *const u8,
                            size_of::<GdiRequest>(),
                        );
                        let _ = write_user_bytes(dom, arg1, raw_req);
                        frame.rax = ret as u64;
                        0
                    }
                    Err(status) => {
                        req.status = status as i32;
                        let raw_req = core::slice::from_raw_parts(
                            &req as *const GdiRequest as *const u8,
                            size_of::<GdiRequest>(),
                        );
                        let _ = write_user_bytes(dom, arg1, raw_req);
                        frame.rax = (status as i32) as i64 as u64;
                        0
                    }
                }
            }
            SyscallNumber::QueryClock => {
                frame.rax = KERNEL_TICKS.load(Ordering::Relaxed).wrapping_add(timer_irq_ticks());
                0
            }
            SyscallNumber::Yield => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    frame.rax = polled_inputs as u64;
                    return 0;
                }
                let mailbox_empty = (*core::ptr::addr_of!(IPC_MAILBOX)).count == 0;
                if matches!(dom.role, ProcessRole::AsutraGui)
                    && polled_inputs == 0
                    && mailbox_empty
                    && (irq_pending_mask() & (IRQ_BIT_INPUT | IRQ_BIT_TIMER)) == 0
                {
                    dom.state = DomainState::WaitingInput;
                }
                frame.rax = 0;
                switch_to_next_domain(frame, false)
            }
            SyscallNumber::ExitDomain => {
                if cur_idx == ADM_SANDBOX_SENTINEL {
                    return handle_adm_sandbox_exit(frame, arg0 as i64);
                }
                crate::kprintln!("[KERNEL] Domain {} exited with code {}", dom.id, arg0);
                switch_to_next_domain(frame, true)
            }
        }
    }
}

unsafe fn setup_adm_sandbox_dcb(sb: &adm_mgr::PreparedSandbox) -> bool {
    unsafe {
        let dom_id = 1000u64 + (sb.slot_idx as u64);
        let is_interactive_ui = sb.pkg_kind == PKG_KIND_AEP;
        let (verdict, quantum) =
            crate::proc::shield_evaluate_and_adapt(dom_id, is_interactive_ui);
        let dcb = &mut *core::ptr::addr_of_mut!(ADM_EXEC_DCB);
        *dcb = DomainControlBlock::EMPTY;
        dcb.id = dom_id;
        dcb.role = ProcessRole::UserService;
        if verdict == crate::proc::ai_shield::BehavioralVerdict::Quarantined {
            dcb.state = DomainState::Quarantined;
            dcb.quantum_ticks = 0;
            return false;
        }
        dcb.state = DomainState::Runnable;
        dcb.quantum_ticks = quantum;
        dcb.enclave = crate::proc::enclave_get_domain(dom_id)
            .unwrap_or(crate::proc::hw_enclave::HardwareEnclaveContext::empty());
        dcb.space = sb.space;
        dcb.handoff_vaddr = sb.context_vaddr;
        let cnt = sb.cap_count.min(dcb.caps.len());
        for i in 0..cnt {
            dcb.caps[i] = sb.caps[i];
        }
        dcb.cap_count = cnt;
        dcb.frame = SyscallFrame::ZERO;
        dcb.frame.rcx = sb.entry_rip;
        dcb.frame.r11 = if sb.pkg_kind == PKG_KIND_ADM { 0x3202 } else { 0x202 };
        dcb.frame.user_rsp = sb.stack_top;
        dcb.frame.rdi = sb.context_vaddr;
        true
    }
}

unsafe fn handle_adm_sandbox_exit(frame: &mut SyscallFrame, exit_code: i64) -> u64 {
    unsafe {
        let phase = ADM_EXEC_PHASE;
        ADM_EXEC_PHASE = AdmExecPhase::Idle;
        match phase {
            AdmExecPhase::RunningInit { caller_idx, slot_idx } => {
                let res = match adm_mgr::finish_install(slot_idx, exit_code) {
                    Ok(slot_id) => slot_id as i64 as u64,
                    Err(_) => SyscallError::HardwareFault as i64 as u64,
                };
                ACTIVE_DOMAIN_IDX = caller_idx;
                DOMAINS[caller_idx].frame.rax = res;
                *frame = DOMAINS[caller_idx].frame;
                DOMAINS[caller_idx].space.pml4_phys
            }
            AdmExecPhase::RunningUnloadForRemove { caller_idx, slot_idx } => {
                adm_mgr::finish_unload(slot_idx, true);
                ACTIVE_DOMAIN_IDX = caller_idx;
                DOMAINS[caller_idx].frame.rax = 0;
                *frame = DOMAINS[caller_idx].frame;
                DOMAINS[caller_idx].space.pml4_phys
            }
            AdmExecPhase::RunningUnloadForUpdate {
                caller_idx,
                slot_idx,
                was_running,
                new_phys,
                new_len,
                new_pages,
                name,
                name_len,
                path,
                path_len,
            } => {
                adm_mgr::finish_unload(slot_idx, false);
                let nslice = &name[..(name_len as usize).min(32)];
                let pslice = &path[..(path_len as usize).min(96)];
                let sb_res = adm_mgr::prepare_install_from_phys(
                    new_phys,
                    new_len,
                    nslice,
                    pslice,
                    Some(slot_idx),
                );
                adm_mgr::free_temp_adm_buffer(new_phys, new_pages);
                match sb_res {
                    Ok(new_sb) => {
                        if new_sb.pkg_kind == PKG_KIND_AEP && !was_running {
                            ACTIVE_DOMAIN_IDX = caller_idx;
                            DOMAINS[caller_idx].frame.rax = (new_sb.slot_idx + 1) as u64;
                            *frame = DOMAINS[caller_idx].frame;
                            DOMAINS[caller_idx].space.pml4_phys
                        } else if new_sb.pkg_kind == PKG_KIND_AEP && was_running {
                            match adm_mgr::prepare_run_aep(new_sb.slot_idx) {
                                Ok(run_sb) => {
                                    setup_adm_sandbox_dcb(&run_sb);
                                    ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                                        caller_idx,
                                        slot_idx: run_sb.slot_idx,
                                    };
                                    *frame = ADM_EXEC_DCB.frame;
                                    run_sb.space.pml4_phys
                                }
                                Err(_) => {
                                    ACTIVE_DOMAIN_IDX = caller_idx;
                                    DOMAINS[caller_idx].frame.rax = (new_sb.slot_idx + 1) as u64;
                                    *frame = DOMAINS[caller_idx].frame;
                                    DOMAINS[caller_idx].space.pml4_phys
                                }
                            }
                        } else {
                            setup_adm_sandbox_dcb(&new_sb);
                            ADM_EXEC_PHASE = AdmExecPhase::RunningInit {
                                caller_idx,
                                slot_idx: new_sb.slot_idx,
                            };
                            *frame = ADM_EXEC_DCB.frame;
                            new_sb.space.pml4_phys
                        }
                    }
                    Err(msg) => {
                        crate::kprintln!("[APM] Update install phase failed: {}", msg);
                        ACTIVE_DOMAIN_IDX = caller_idx;
                        DOMAINS[caller_idx].frame.rax = SyscallError::InvalidBinary as i64 as u64;
                        *frame = DOMAINS[caller_idx].frame;
                        DOMAINS[caller_idx].space.pml4_phys
                    }
                }
            }
            AdmExecPhase::RunningVfsDispatch {
                caller_idx,
                slot_idx,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = VfsOpRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_VFS_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_VFS_DATA_MAX);
                let ret_val = match adm_mgr::finish_vfs_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(avail) => {
                        out_req.data_ptr = data_user_va;
                        out_req.data_cap = data_cap;
                        let caller = &DOMAINS[caller_idx];
                        if avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        if out_req.op == VfsOpKind::Format as u32
                            || out_req.op == VfsOpKind::VerifyDisk as u32
                        {
                            adm_mgr::set_afs24_verified(exit_code == 0);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const VfsOpRequest as *const u8,
                            size_of::<VfsOpRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => SyscallError::HardwareFault as i64 as u64,
                };
                ACTIVE_DOMAIN_IDX = caller_idx;
                DOMAINS[caller_idx].frame.rax = ret_val;
                *frame = DOMAINS[caller_idx].frame;
                DOMAINS[caller_idx].space.pml4_phys
            }
            AdmExecPhase::RunningPowerControl { caller_idx, mode: _ } => {
                ACTIVE_DOMAIN_IDX = caller_idx;
                DOMAINS[caller_idx].frame.rax = exit_code as u64;
                *frame = DOMAINS[caller_idx].frame;
                DOMAINS[caller_idx].space.pml4_phys
            }
            AdmExecPhase::RunningNetDispatch {
                caller_idx,
                slot_idx,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = NetSocketRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_NET_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_NET_DATA_MAX);
                let ret_val = match adm_mgr::finish_net_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(avail) => {
                        let _ = nic::kick_and_poll_nic();
                        out_req.data_ptr = data_user_va;
                        out_req.data_cap = data_cap;
                        let caller = &DOMAINS[caller_idx];
                        if avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const NetSocketRequest as *const u8,
                            size_of::<NetSocketRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => SyscallError::HardwareFault as i64 as u64,
                };
                ACTIVE_DOMAIN_IDX = caller_idx;
                DOMAINS[caller_idx].frame.rax = ret_val;
                *frame = DOMAINS[caller_idx].frame;
                DOMAINS[caller_idx].space.pml4_phys
            }
            AdmExecPhase::RunningGdiDispatch {
                caller_idx,
                slot_idx,
                op_raw,
                slot_hint,
                has_slot_hint,
                req_user_va,
                data_user_va,
                data_cap,
            } => {
                let mut out_req = GdiRequest::EMPTY;
                let scratch = &mut *core::ptr::addr_of_mut!(SYSCALL_GDI_DATA_SCRATCH);
                let out_limit = (data_cap as usize).min(ADM_GDI_DATA_MAX);
                let ret_val = match adm_mgr::finish_gdi_dispatch(
                    slot_idx,
                    &mut out_req,
                    &mut scratch[..out_limit],
                ) {
                    Ok(_) => {
                        if let Some(op) = GdiOp::from_u32(op_raw) {
                            let hint = if has_slot_hint { Some(slot_hint) } else { None };
                            crate::proc::gdi_mgr::post_commit_driver_result(
                                op,
                                hint,
                                &mut out_req,
                                &mut scratch[..out_limit],
                                exit_code >= 0,
                            );
                        }
                        let avail = (out_req.bytes_transferred as usize)
                            .min(out_limit)
                            .min(ADM_GDI_DATA_MAX);
                        out_req.bytes_transferred = avail as u32;
                        out_req.data_cap = data_cap;
                        let caller = &DOMAINS[caller_idx];
                        if avail > 0 && data_user_va != 0 {
                            let _ = write_user_bytes(caller, data_user_va, &scratch[..avail]);
                        }
                        let raw_req = core::slice::from_raw_parts(
                            &out_req as *const GdiRequest as *const u8,
                            size_of::<GdiRequest>(),
                        );
                        let _ = write_user_bytes(caller, req_user_va, raw_req);
                        exit_code as u64
                    }
                    Err(_) => SyscallError::HardwareFault as i64 as u64,
                };
                ACTIVE_DOMAIN_IDX = caller_idx;
                DOMAINS[caller_idx].frame.rax = ret_val;
                *frame = DOMAINS[caller_idx].frame;
                DOMAINS[caller_idx].space.pml4_phys
            }
            AdmExecPhase::Idle => {
                ACTIVE_DOMAIN_IDX = 0;
                DOMAINS[0].frame.rax = SyscallError::HardwareFault as i64 as u64;
                *frame = DOMAINS[0].frame;
                DOMAINS[0].space.pml4_phys
            }
        }
    }
}

unsafe fn wake_waiting_domains() {
    unsafe {
        for idx in 0..DOMAIN_COUNT {
            if DOMAINS[idx].state == DomainState::WaitingInput {
                DOMAINS[idx].state = DomainState::Runnable;
            }
        }
    }
}

unsafe fn switch_to_next_domain(frame: &mut SyscallFrame, mark_exited: bool) -> u64 {
    unsafe {
        let cur_idx = ACTIVE_DOMAIN_IDX;
        DOMAINS[cur_idx].frame = *frame;
        if mark_exited {
            DOMAINS[cur_idx].state = DomainState::Exited;
            crate::proc::gdi_mgr::revoke_domain_gdi_resources(DOMAINS[cur_idx].id);
        }

        if (irq_pending_mask() & (IRQ_BIT_INPUT | IRQ_BIT_TIMER)) != 0 {
            wake_waiting_domains();
        }

        loop {
            let mut has_waiting = false;
            for offset in 1..=DOMAIN_COUNT {
                let candidate = (cur_idx + offset) % DOMAIN_COUNT;
                if DOMAINS[candidate].state == DomainState::WaitingInput {
                    has_waiting = true;
                    continue;
                }
                if DOMAINS[candidate].state == DomainState::Runnable {
                    let dom_id = DOMAINS[candidate].id;
                    let is_interactive_ui = matches!(DOMAINS[candidate].role, ProcessRole::AsutraGui);
                    let (verdict, recommended_quantum_ticks) =
                        crate::proc::shield_evaluate_and_adapt(dom_id, is_interactive_ui);
                    if verdict == crate::proc::ai_shield::BehavioralVerdict::Quarantined {
                        DOMAINS[candidate].quantum_ticks = 0;
                        DOMAINS[candidate].state = DomainState::Quarantined;
                        crate::proc::gdi_mgr::revoke_domain_gdi_resources(dom_id);
                        crate::kprintln!(
                            "[AI-SHIELD] Quarantined & isolated domain {} (quantum=0)",
                            dom_id
                        );
                        continue;
                    }
                    DOMAINS[candidate].quantum_ticks = recommended_quantum_ticks;
                    if candidate == cur_idx {
                        return 0;
                    }
                    ACTIVE_DOMAIN_IDX = candidate;
                    *frame = DOMAINS[candidate].frame;
                    return DOMAINS[candidate].space.pml4_phys;
                }
            }

            if !has_waiting {
                break;
            }

            // Event-driven idle sleep: wait for hardware IRQ (timer/input) without busy-polling.
            while irq_pending_mask() == 0 {
                halt_until_irq();
            }
            if take_irq_pending(IRQ_BIT_INPUT) {
                let _ = xhci::poll_all_input_sources();
            }
            let _ = take_irq_pending(IRQ_BIT_TIMER);
            wake_waiting_domains();
        }

        crate::kprintln!("[KERNEL] All Ring-3 domains exited or quarantined. System idle.");
        halt_forever();
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_capability_seal_uniqueness_for_distinct_rights() {
        let dom: u64 = kani::any();
        let handle: u64 = kani::any();
        let r1 = CapabilityRights(kani::any());
        let r2 = CapabilityRights(kani::any());
        kani::assume(r1.0 != r2.0);
        let s1 = crate::proc::pqc_seal::pqc_mint_capability_seal(dom, handle, CapabilityKind::NvmeNamespace, r1);
        let s2 = crate::proc::pqc_seal::pqc_mint_capability_seal(dom, handle, CapabilityKind::NvmeNamespace, r2);
        assert!(s1 != s2);
    }
}
