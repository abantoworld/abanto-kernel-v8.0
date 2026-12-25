//! Syscall Interaction Contract (`x86_64` fast `syscall`/`sysret` ABI)

#[repr(u64)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SyscallNumber {
    ConsoleWrite = 1,
    Yield = 2,
    GpuSubmit = 3,
    NvmeReadBlocks = 4,
    IpcSend = 5,
    IpcRecv = 6,
    QueryClock = 7,
    NvmeWriteBlocks = 8,
    InputPoll = 9,
    /// Flushes TX frames and polls RX frames on the bound NIC into `AsutraNetRing` (`net_cap`).
    NetKick = 10,
    /// Installs and initializes a dynamic `.adm` driver module from path/buffer in a Ring-3 sandbox.
    ModuleInstall = 11,
    /// Live-updates a running `.adm` driver module without rebooting.
    ModuleUpdate = 12,
    /// Unloads a running `.adm` driver module and releases its memory + IRQ.
    ModuleRemove = 13,
    /// Lists loaded `.adm`/`.aep` packages (`flags=0`) or discoverable VFS files (`flags=1`).
    ModuleList = 14,
    /// Launches an installed `.aep` (`AEP8`) user application inside its zero-HW Ring-3 sandbox.
    PackageRun = 15,
    /// Routes a unified VFS request (`VfsOpRequest`) into the active hot-loaded FS `.adm` driver.
    VfsDispatch = 16,
    /// Dispatches ACPI/PM power transition (`1 = Restart`, `2 = Off`, `3 = Sleep`) to `.adm` power driver.
    PowerControl = 17,
    /// Future-proof socket syscalls routed to the hot-loaded `netstack.adm` Ring-3 driver.
    NetSocketOpen = 18,
    NetConnect = 19,
    NetTlsHandshake = 20,
    NetSend = 21,
    NetRecv = 22,
    NetPoll = 23,
    NetClose = 24,
    /// Injects a virtual keyboard event (`KeyPress`/`KeyRelease`) into `AsutraInputRing` (`input_cap`).
    InjectKeyEvent = 25,
    /// Dispatches a versioned GDI v1.0 graphics request (`GdiRequest`) to `asutra_gpu.adm` or GOP fallback.
    GdiDispatch = 26,
    ExitDomain = 60,
}

#[repr(i64)]
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum SyscallError {
    InvalidSyscall = -1,
    InvalidCapability = -2,
    PermissionDenied = -3,
    InvalidPointer = -4,
    DeviceBusy = -5,
    QueueEmpty = -6,
    HardwareFault = -7,
    NotFound = -8,
    InvalidBinary = -9,
    InvalidUriScheme = -10,
    AfsFormatRequired = -11,
}

impl SyscallNumber {
    #[inline]
    pub const fn from_u64(val: u64) -> Option<Self> {
        match val {
            1 => Some(Self::ConsoleWrite),
            2 => Some(Self::Yield),
            3 => Some(Self::GpuSubmit),
            4 => Some(Self::NvmeReadBlocks),
            5 => Some(Self::IpcSend),
            6 => Some(Self::IpcRecv),
            7 => Some(Self::QueryClock),
            8 => Some(Self::NvmeWriteBlocks),
            9 => Some(Self::InputPoll),
            10 => Some(Self::NetKick),
            11 => Some(Self::ModuleInstall),
            12 => Some(Self::ModuleUpdate),
            13 => Some(Self::ModuleRemove),
            14 => Some(Self::ModuleList),
            15 => Some(Self::PackageRun),
            16 => Some(Self::VfsDispatch),
            17 => Some(Self::PowerControl),
            18 => Some(Self::NetSocketOpen),
            19 => Some(Self::NetConnect),
            20 => Some(Self::NetTlsHandshake),
            21 => Some(Self::NetSend),
            22 => Some(Self::NetRecv),
            23 => Some(Self::NetPoll),
            24 => Some(Self::NetClose),
            25 => Some(Self::InjectKeyEvent),
            26 => Some(Self::GdiDispatch),
            60 => Some(Self::ExitDomain),
            _ => None,
        }
    }
}

/// # Safety
/// Caller must ensure pointer arguments point to valid user-space virtual memory.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
pub unsafe fn syscall3(num: SyscallNumber, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") num as u64 => ret,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

/// # Safety
/// Caller must ensure pointer arguments point to valid user-space virtual memory.
#[cfg(all(target_arch = "x86_64", not(kani)))]
#[inline(always)]
pub unsafe fn syscall4(num: SyscallNumber, arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") num as u64 => ret,
            in("rdi") arg0,
            in("rsi") arg1,
            in("rdx") arg2,
            in("r10") arg3,
            out("rcx") _,
            out("r11") _,
            options(nostack, preserves_flags)
        );
    }
    ret
}

#[inline(always)]
pub fn sys_console_write(console_cap: u64, bytes: &[u8]) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::ConsoleWrite,
            console_cap,
            bytes.as_ptr() as u64,
            bytes.len() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (console_cap, bytes);
        0
    }
}

#[inline(always)]
pub fn sys_yield() -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(SyscallNumber::Yield, 0, 0, 0)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    0
}

#[inline(always)]
pub fn sys_query_clock() -> u64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(SyscallNumber::QueryClock, 0, 0, 0) as u64
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    0
}

#[inline(always)]
pub fn sys_gpu_submit(ring_cap: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(SyscallNumber::GpuSubmit, ring_cap, 0, 0)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = ring_cap;
        0
    }
}

#[inline(always)]
pub fn sys_nvme_read_blocks(nvme_cap: u64, lba: u64, buf: &mut [u8], sector_count: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::NvmeReadBlocks,
            nvme_cap,
            lba,
            buf.as_mut_ptr() as u64,
            sector_count,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (nvme_cap, lba, buf, sector_count);
        0
    }
}

#[inline(always)]
pub fn sys_nvme_write_blocks(nvme_cap: u64, lba: u64, buf: &[u8], sector_count: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::NvmeWriteBlocks,
            nvme_cap,
            lba,
            buf.as_ptr() as u64,
            sector_count,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (nvme_cap, lba, buf, sector_count);
        0
    }
}

#[inline(always)]
pub fn sys_input_poll(input_cap: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(SyscallNumber::InputPoll, input_cap, 0, 0)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = input_cap;
        0
    }
}

#[inline(always)]
pub fn sys_net_kick(net_cap: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(SyscallNumber::NetKick, net_cap, 0, 0)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = net_cap;
        0
    }
}

#[inline(always)]
pub fn sys_ipc_send(endpoint_cap: u64, msg: &[u8]) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::IpcSend,
            endpoint_cap,
            msg.as_ptr() as u64,
            msg.len() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (endpoint_cap, msg);
        0
    }
}

#[inline(always)]
pub fn sys_ipc_recv(endpoint_cap: u64, buf: &mut [u8]) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::IpcRecv,
            endpoint_cap,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (endpoint_cap, buf);
        0
    }
}

#[inline(always)]
pub fn sys_module_install(mod_cap: u64, req: &crate::module_lifecycle::AdmLifecycleRequest) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::ModuleInstall,
            mod_cap,
            req as *const _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmLifecycleRequest>() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (mod_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_module_update(mod_cap: u64, req: &crate::module_lifecycle::AdmLifecycleRequest) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::ModuleUpdate,
            mod_cap,
            req as *const _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmLifecycleRequest>() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (mod_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_module_remove(mod_cap: u64, req: &crate::module_lifecycle::AdmLifecycleRequest) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::ModuleRemove,
            mod_cap,
            req as *const _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmLifecycleRequest>() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (mod_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_module_list(
    mod_cap: u64,
    out: &mut crate::module_lifecycle::AdmModuleListResponse,
) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::ModuleList,
            mod_cap,
            out as *mut _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmModuleListResponse>() as u64,
            crate::module_lifecycle::ADM_LIST_ACTIVE,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (mod_cap, out);
        0
    }
}

#[inline(always)]
pub fn sys_module_catalog(
    mod_cap: u64,
    out: &mut crate::module_lifecycle::AdmCatalogResponse,
) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::ModuleList,
            mod_cap,
            out as *mut _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmCatalogResponse>() as u64,
            crate::module_lifecycle::ADM_LIST_CATALOG,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (mod_cap, out);
        0
    }
}

#[inline(always)]
pub fn sys_package_run(
    mod_cap: u64,
    req: &crate::module_lifecycle::AdmLifecycleRequest,
) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::PackageRun,
            mod_cap,
            req as *const _ as u64,
            core::mem::size_of::<crate::module_lifecycle::AdmLifecycleRequest>() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (mod_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_vfs_dispatch(
    fs_cap: u64,
    req: &mut crate::module_lifecycle::VfsOpRequest,
) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            SyscallNumber::VfsDispatch,
            fs_cap,
            req as *mut _ as u64,
            core::mem::size_of::<crate::module_lifecycle::VfsOpRequest>() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (fs_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_power_control(power_cap: u64, mode: u64) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(SyscallNumber::PowerControl, power_cap, mode, 0)
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (power_cap, mode);
        0
    }
}

#[inline(always)]
fn sys_net_call(num: SyscallNumber, net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall3(
            num,
            net_sock_cap,
            req as *mut _ as u64,
            core::mem::size_of::<crate::net_socket::NetSocketRequest>() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (num, net_sock_cap, req);
        0
    }
}

#[inline(always)]
pub fn sys_net_socket_open(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetSocketOpen, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_connect(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetConnect, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_tls_handshake(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetTlsHandshake, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_send(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetSend, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_recv(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetRecv, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_poll(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetPoll, net_sock_cap, req)
}

#[inline(always)]
pub fn sys_net_close(net_sock_cap: u64, req: &mut crate::net_socket::NetSocketRequest) -> i64 {
    sys_net_call(SyscallNumber::NetClose, net_sock_cap, req)
}

/// Injects a virtual keyboard `KeyPress` or `KeyRelease` into the shared `AsutraInputRing`.
#[inline(always)]
pub fn sys_inject_key_event(
    input_cap: u64,
    hid_usage: u16,
    ascii: u8,
    modifiers: u8,
    pressed: bool,
) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let flags = (modifiers as u64) | ((pressed as u64) << 8);
        syscall4(
            SyscallNumber::InjectKeyEvent,
            input_cap,
            hid_usage as u64,
            ascii as u64,
            flags,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (input_cap, hid_usage, ascii, modifiers, pressed);
        0
    }
}

/// Dispatches a versioned GDI v1.0 request (`GdiRequest`) + sideband slice into the
/// kernel-validated GDI endpoint (`asutra_gpu.adm` or GOP fallback).
#[inline(always)]
pub fn sys_gdi_dispatch(
    gdi_cap: u64,
    req: &mut crate::gdi::GdiRequest,
    data: &mut [u8],
) -> i64 {
    req.data_cap = data.len() as u32;
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        syscall4(
            SyscallNumber::GdiDispatch,
            gdi_cap,
            req as *mut _ as u64,
            data.as_mut_ptr() as u64,
            data.len() as u64,
        )
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = (gdi_cap, req, data);
        0
    }
}

#[inline(always)]
pub fn sys_exit(code: u64) -> ! {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let _ = syscall3(SyscallNumber::ExitDomain, code, 0, 0);
        loop {
            core::arch::asm!("pause", options(nomem, nostack));
        }
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    {
        let _ = code;
        loop {
            core::hint::spin_loop();
        }
    }
}
