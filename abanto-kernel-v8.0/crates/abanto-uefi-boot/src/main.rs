//! ABANTO-KERNEL v8.0 Native UEFI Bootloader (`BOOTX64.EFI`)
//!
//! Zero-dependency `#![no_std]` UEFI PE32+ application targeting `x86_64-unknown-uefi`.
//! Reads `\boot\abanto-kernel.akb`, `\boot\abanto-os.aos`, and `\boot\asutra-gui.aui`
//! from the GPT FAT32 ESP, captures GOP framebuffer, ACPI RSDP, and UEFI Memory Map,
//! constructs HHDM + Higher-Half AKB8 page tables, populates `.limine_requests`,
//! and hands off directly to `abanto-kernel.akb`.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::module_format::{
    AbantoModuleHeader, ABANTO_KERNEL_BASE_VA, MODULE_TYPE_KERNEL,
};
use core::mem::size_of;
use core::panic::PanicInfo;

const HHDM_BASE: u64 = 0xFFFF_8000_0000_0000;
const EFI_PAGE_SIZE: usize = 4096;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

#[repr(C)]
#[derive(Copy, Clone, Eq, PartialEq)]
struct EfiGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

const LOADED_IMAGE_GUID: EfiGuid = EfiGuid {
    data1: 0x5B1B_31A1,
    data2: 0x9562,
    data3: 0x11D2,
    data4: [0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const SIMPLE_FS_GUID: EfiGuid = EfiGuid {
    data1: 0x964E_5B22,
    data2: 0x6459,
    data3: 0x11D2,
    data4: [0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72, 0x3B],
};

const GOP_GUID: EfiGuid = EfiGuid {
    data1: 0x9042_A9DE,
    data2: 0x23DC,
    data3: 0x4A38,
    data4: [0x96, 0xFB, 0x7A, 0xDE, 0xD0, 0x80, 0x51, 0x6A],
};

const ACPI_20_GUID: EfiGuid = EfiGuid {
    data1: 0x8868_E871,
    data2: 0xE4F1,
    data3: 0x11D3,
    data4: [0xBC, 0x22, 0x00, 0x80, 0xC7, 0x3C, 0x88, 0x81],
};

const ACPI_10_GUID: EfiGuid = EfiGuid {
    data1: 0xEB9D_2D30,
    data2: 0x2D88,
    data3: 0x11D3,
    data4: [0x9A, 0x16, 0x00, 0x90, 0x27, 0x3F, 0xC1, 0x4D],
};

#[repr(C)]
struct EfiTableHeader {
    signature: u64,
    revision: u32,
    header_size: u32,
    crc32: u32,
    reserved: u32,
}

#[repr(C)]
struct EfiSimpleTextOutput {
    reset: extern "efiapi" fn(*mut EfiSimpleTextOutput, bool) -> usize,
    output_string: extern "efiapi" fn(*mut EfiSimpleTextOutput, *const u16) -> usize,
}

#[repr(C)]
struct EfiConfigTable {
    vendor_guid: EfiGuid,
    vendor_table: *const u8,
}

#[repr(C)]
struct EfiMemoryDescriptor {
    kind: u32,
    _pad: u32,
    physical_start: u64,
    virtual_start: u64,
    number_of_pages: u64,
    attribute: u64,
}

#[repr(C)]
struct EfiBootServices {
    hdr: EfiTableHeader,
    raise_tpl: usize,
    restore_tpl: usize,
    allocate_pages: extern "efiapi" fn(u32, u32, usize, *mut u64) -> usize,
    free_pages: usize,
    get_memory_map: extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize,
    allocate_pool: usize,
    free_pool: usize,
    create_event: usize,
    set_timer: usize,
    wait_for_event: usize,
    signal_event: usize,
    close_event: usize,
    check_event: usize,
    install_protocol: usize,
    reinstall_protocol: usize,
    uninstall_protocol: usize,
    handle_protocol: extern "efiapi" fn(usize, *const EfiGuid, *mut *mut u8) -> usize,
    reserved: usize,
    register_protocol_notify: usize,
    locate_handle: usize,
    locate_device_path: usize,
    install_config_table: usize,
    load_image: usize,
    start_image: usize,
    exit: usize,
    unload_image: usize,
    exit_boot_services: extern "efiapi" fn(usize, usize) -> usize,
    get_next_monotonic_count: usize,
    stall: usize,
    set_watchdog_timer: usize,
    connect_controller: usize,
    disconnect_controller: usize,
    open_protocol: usize,
    close_protocol: usize,
    open_protocol_info: usize,
    protocols_per_handle: usize,
    locate_handle_buffer: usize,
    locate_protocol: extern "efiapi" fn(*const EfiGuid, *const u8, *mut *mut u8) -> usize,
}

#[repr(C)]
struct EfiSystemTable {
    hdr: EfiTableHeader,
    firmware_vendor: *const u16,
    firmware_revision: u32,
    console_in_handle: usize,
    con_in: usize,
    console_out_handle: usize,
    con_out: *mut EfiSimpleTextOutput,
    std_err_handle: usize,
    std_err: usize,
    runtime_services: usize,
    boot_services: *mut EfiBootServices,
    number_of_table_entries: usize,
    configuration_table: *const EfiConfigTable,
}

#[repr(C)]
struct EfiLoadedImageProtocol {
    revision: u32,
    parent_handle: usize,
    system_table: *mut EfiSystemTable,
    device_handle: usize,
}

#[repr(C)]
struct EfiSimpleFileSystem {
    revision: u64,
    open_volume: extern "efiapi" fn(*mut EfiSimpleFileSystem, *mut *mut EfiFileProtocol) -> usize,
}

#[repr(C)]
struct EfiFileProtocol {
    revision: u64,
    open: extern "efiapi" fn(*mut EfiFileProtocol, *mut *mut EfiFileProtocol, *const u16, u64, u64) -> usize,
    close: extern "efiapi" fn(*mut EfiFileProtocol) -> usize,
    delete: usize,
    read: extern "efiapi" fn(*mut EfiFileProtocol, *mut usize, *mut u8) -> usize,
}

#[repr(C)]
struct EfiGopModeInfo {
    version: u32,
    horizontal_resolution: u32,
    vertical_resolution: u32,
    pixel_format: u32,
    pixel_information: [u32; 4],
    pixels_per_scan_line: u32,
}

#[repr(C)]
struct EfiGopMode {
    max_mode: u32,
    mode: u32,
    info: *const EfiGopModeInfo,
    size_of_info: usize,
    frame_buffer_base: u64,
    frame_buffer_size: usize,
}

#[repr(C)]
struct EfiGop {
    query_mode: usize,
    set_mode: usize,
    blt: usize,
    mode: *const EfiGopMode,
}

#[repr(C)]
struct LimineHhdmResp {
    revision: u64,
    offset: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct LimineMemmapEntry {
    base: u64,
    length: u64,
    kind: u64,
}

#[repr(C)]
struct LimineMemmapResp {
    revision: u64,
    entry_count: u64,
    entries: *const *const LimineMemmapEntry,
}

#[repr(C)]
struct LimineFb {
    address: *mut u8,
    width: u64,
    height: u64,
    pitch: u64,
    bpp: u16,
    memory_model: u8,
    red_mask_size: u8,
    red_mask_shift: u8,
    green_mask_size: u8,
    green_mask_shift: u8,
    blue_mask_size: u8,
    blue_mask_shift: u8,
    unused: [u8; 7],
    edid_size: u64,
    edid: *const u8,
}

#[repr(C)]
struct LimineFbResp {
    revision: u64,
    framebuffer_count: u64,
    framebuffers: *const *const LimineFb,
}

#[repr(C)]
struct LimineRsdpResp {
    revision: u64,
    address: *const u8,
}

#[repr(C)]
struct LimineFile {
    revision: u64,
    address: *const u8,
    size: u64,
    path: *const u8,
    cmdline: *const u8,
    media_type: u32,
    unused: u32,
    tftp_ip: u32,
    tftp_port: u32,
    partition_index: u32,
    mbr_disk_id: u32,
    gpt_disk_uuid: [u32; 4],
    gpt_part_uuid: [u32; 4],
    part_uuid: [u32; 4],
}

#[repr(C)]
struct LimineModuleResp {
    revision: u64,
    module_count: u64,
    modules: *const *const LimineFile,
}

#[repr(C)]
struct LimineExecAddrResp {
    revision: u64,
    physical_base: u64,
    virtual_base: u64,
}

struct Pool {
    next: u64,
    end: u64,
}

impl Pool {
    fn alloc_pages(&mut self, pages: usize) -> u64 {
        let addr = (self.next + 4095) & !4095;
        let bytes = (pages * 4096) as u64;
        if addr + bytes > self.end {
            loop {
                unsafe { core::arch::asm!("cli; hlt") };
            }
        }
        self.next = addr + bytes;
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, bytes as usize) };
        addr
    }

    fn alloc_val<T>(&mut self, val: T) -> *mut T {
        let align = core::mem::align_of::<T>().max(8) as u64;
        let addr = (self.next + align - 1) & !(align - 1);
        self.next = addr + size_of::<T>() as u64;
        let ptr = addr as *mut T;
        unsafe { core::ptr::write(ptr, val) };
        ptr
    }

    fn alloc_cstr(&mut self, s: &[u8]) -> *const u8 {
        let addr = self.next;
        self.next += (s.len() as u64 + 1 + 7) & !7;
        let dst = addr as *mut u8;
        unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), dst, s.len());
            *dst.add(s.len()) = 0;
        }
        dst
    }
}

fn uefi_print(st: *mut EfiSystemTable, msg_ascii: &[u8]) {
    let mut buf = [0u16; 128];
    let mut n = 0usize;
    for &b in msg_ascii {
        if n + 2 >= buf.len() {
            break;
        }
        if b == b'\n' {
            buf[n] = b'\r' as u16;
            n += 1;
        }
        buf[n] = b as u16;
        n += 1;
    }
    buf[n] = 0;
    unsafe {
        let out = (*st).con_out;
        if !out.is_null() {
            ((*out).output_string)(out, buf.as_ptr());
        }
    }
}

fn read_esp_file(
    bs: *mut EfiBootServices,
    root: *mut EfiFileProtocol,
    path_u16: &[u16],
) -> Option<(u64, u64)> {
    let mut file: *mut EfiFileProtocol = core::ptr::null_mut();
    let status = unsafe { ((*root).open)(root, &mut file, path_u16.as_ptr(), 1, 0) };
    if status != 0 || file.is_null() {
        return None;
    }

    // Allocate up to 8 MiB per custom ABANTO module (.akb / .aos / .aui)
    const MAX_PAGES: usize = 2048;
    let mut buf_phys = 0u64;
    let alloc_st = unsafe { ((*bs).allocate_pages)(0, 2, MAX_PAGES, &mut buf_phys) };
    if alloc_st != 0 {
        unsafe { ((*file).close)(file) };
        return None;
    }

    let mut total = 0usize;
    loop {
        let rem = (MAX_PAGES * EFI_PAGE_SIZE).saturating_sub(total);
        if rem == 0 {
            break;
        }
        let mut chunk = rem.min(262_144);
        let rd_st = unsafe {
            ((*file).read)(file, &mut chunk, (buf_phys as *mut u8).add(total))
        };
        if rd_st != 0 || chunk == 0 {
            break;
        }
        total += chunk;
    }

    unsafe { ((*file).close)(file) };
    Some((buf_phys, total as u64))
}

fn map_4k(pool: &mut Pool, pml4: *mut u64, virt: u64, phys: u64, flags: u64) {
    let i4 = ((virt >> 39) & 0x1FF) as usize;
    let i3 = ((virt >> 30) & 0x1FF) as usize;
    let i2 = ((virt >> 21) & 0x1FF) as usize;
    let i1 = ((virt >> 12) & 0x1FF) as usize;
    unsafe {
        let pdpt = ensure_tbl(pool, pml4.add(i4));
        let pd = ensure_tbl(pool, pdpt.add(i3));
        let pt = ensure_tbl(pool, pd.add(i2));
        *pt.add(i1) = (phys & 0x000F_FFFF_FFFF_F000) | flags | 1;
    }
}

unsafe fn ensure_tbl(pool: &mut Pool, entry: *mut u64) -> *mut u64 {
    let val = unsafe { *entry };
    if (val & 1) != 0 {
        (val & 0x000F_FFFF_FFFF_F000) as *mut u64
    } else {
        let frame = pool.alloc_pages(1);
        unsafe { *entry = frame | 3 };
        frame as *mut u64
    }
}

fn utf16_lit<'a>(s: &[u8], out: &'a mut [u16; 64]) -> &'a [u16] {
    let mut i = 0;
    while i < s.len() && i + 1 < out.len() {
        out[i] = s[i] as u16;
        i += 1;
    }
    out[i] = 0;
    &out[..=i]
}

#[no_mangle]
pub extern "efiapi" fn efi_main(image_handle: usize, system_table: *mut EfiSystemTable) -> usize {
    uefi_print(system_table, b"[ABANTO-UEFI] BOOTX64.EFI online; loading Tier 0-6 modules...\n");

    let bs = unsafe { (*system_table).boot_services };

    // 1. Open ESP root filesystem
    let mut loaded_img_raw: *mut u8 = core::ptr::null_mut();
    let st1 = unsafe { ((*bs).handle_protocol)(image_handle, &LOADED_IMAGE_GUID, &mut loaded_img_raw) };
    if st1 != 0 || loaded_img_raw.is_null() {
        uefi_print(system_table, b"[ABANTO-UEFI] LoadedImageProtocol unavailable.\n");
        return 1;
    }
    let loaded_img = unsafe { &*(loaded_img_raw as *const EfiLoadedImageProtocol) };

    let mut sfs_raw: *mut u8 = core::ptr::null_mut();
    let st2 = unsafe { ((*bs).handle_protocol)(loaded_img.device_handle, &SIMPLE_FS_GUID, &mut sfs_raw) };
    if st2 != 0 || sfs_raw.is_null() {
        uefi_print(system_table, b"[ABANTO-UEFI] SimpleFileSystemProtocol unavailable.\n");
        return 2;
    }
    let sfs = sfs_raw as *mut EfiSimpleFileSystem;
    let mut root: *mut EfiFileProtocol = core::ptr::null_mut();
    if unsafe { ((*sfs).open_volume)(sfs, &mut root) } != 0 || root.is_null() {
        uefi_print(system_table, b"[ABANTO-UEFI] OpenVolume failed.\n");
        return 3;
    }

    let mut pbuf = [0u16; 64];
    let Some((k_phys, k_size)) = read_esp_file(bs, root, utf16_lit(b"\\boot\\abanto-kernel.akb", &mut pbuf)) else {
        uefi_print(system_table, b"[ABANTO-UEFI] Missing \\boot\\abanto-kernel.akb\n");
        return 4;
    };
    let raw_kernel = unsafe { core::slice::from_raw_parts(k_phys as *const u8, k_size as usize) };
    let Ok((khdr, kpayload)) = AbantoModuleHeader::parse(raw_kernel) else {
        uefi_print(system_table, b"[ABANTO-UEFI] Invalid AKB8 magic/checksum in abanto-kernel.akb\n");
        return 4;
    };
    if khdr.module_type != MODULE_TYPE_KERNEL {
        uefi_print(system_table, b"[ABANTO-UEFI] Kernel module_type mismatch\n");
        return 4;
    }
    let os_mod = read_esp_file(bs, root, utf16_lit(b"\\boot\\abanto-os.aos", &mut pbuf));
    let gui_mod = read_esp_file(bs, root, utf16_lit(b"\\boot\\asutra-gui.aui", &mut pbuf));
    let adm_v1_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\audio.adm", &mut pbuf));
    let adm_v2_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\audio_v2.adm", &mut pbuf));
    let aep_vid_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\videoplayer.aep", &mut pbuf));
    let aep_ff_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\firefox.aep", &mut pbuf));
    let adm_abantofs_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\abantofs.adm", &mut pbuf));
    let adm_abantofs_v25_mod = read_esp_file(bs, root, utf16_lit(b"\\updates\\abantofs_v25.adm", &mut pbuf));
    let adm_ata_ahci_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\ata_ahci.adm", &mut pbuf));
    let adm_netstack_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\netstack.adm", &mut pbuf));
    let adm_asutra_gpu_mod = read_esp_file(bs, root, utf16_lit(b"\\samples\\asutra_gpu.adm", &mut pbuf));

    // 2. Capture GOP framebuffer info
    let mut gop_raw: *mut u8 = core::ptr::null_mut();
    let _ = unsafe { ((*bs).locate_protocol)(&GOP_GUID, core::ptr::null(), &mut gop_raw) };
    let (fb_base, fb_w, fb_h, fb_pitch) = if !gop_raw.is_null() {
        let gop = unsafe { &*(gop_raw as *const EfiGop) };
        let mode = unsafe { &*gop.mode };
        let info = unsafe { &*mode.info };
        (
            mode.frame_buffer_base,
            info.horizontal_resolution,
            info.vertical_resolution,
            info.pixels_per_scan_line * 4,
        )
    } else {
        (0, 0, 0, 0)
    };

    // 3. Locate ACPI RSDP
    let mut rsdp_phys = 0u64;
    let tbl_count = unsafe { (*system_table).number_of_table_entries };
    let tbl_ptr = unsafe { (*system_table).configuration_table };
    for i in 0..tbl_count {
        let ent = unsafe { &*tbl_ptr.add(i) };
        if ent.vendor_guid == ACPI_20_GUID {
            rsdp_phys = ent.vendor_table as u64;
            break;
        }
        if ent.vendor_guid == ACPI_10_GUID && rsdp_phys == 0 {
            rsdp_phys = ent.vendor_table as u64;
        }
    }

    // 4. Pre-allocate 8 MiB scratch pool for page tables, kernel segments, and Limine structs
    let mut pool_phys = 0u64;
    const POOL_PAGES: usize = 2048;
    if unsafe { ((*bs).allocate_pages)(0, 2, POOL_PAGES, &mut pool_phys) } != 0 {
        uefi_print(system_table, b"[ABANTO-UEFI] AllocatePages failed.\n");
        return 5;
    }

    let mut mmap_buf_phys = 0u64;
    if unsafe { ((*bs).allocate_pages)(0, 2, 16, &mut mmap_buf_phys) } != 0 {
        return 6;
    }

    // 5. GetMemoryMap & ExitBootServices
    let mut map_size = 16 * 4096usize;
    let mut map_key = 0usize;
    let mut desc_size = 0usize;
    let mut desc_ver = 0u32;
    loop {
        map_size = 16 * 4096;
        let st = unsafe {
            ((*bs).get_memory_map)(
                &mut map_size,
                mmap_buf_phys as *mut u8,
                &mut map_key,
                &mut desc_size,
                &mut desc_ver,
            )
        };
        if st != 0 {
            return 7;
        }
        if unsafe { ((*bs).exit_boot_services)(image_handle, map_key) } == 0 {
            break;
        }
    }

    // Now own the hardware completely: build 4-level page tables & Limine structs
    unsafe { core::arch::asm!("cli") };

    let mut pool = Pool {
        next: pool_phys,
        end: pool_phys + (POOL_PAGES * 4096) as u64,
    };

    let pml4 = pool.alloc_pages(1) as *mut u64;
    let pdpt_hhdm = pool.alloc_pages(1) as *mut u64;
    unsafe {
        *pml4.add(0) = (pdpt_hhdm as u64) | 3;
        *pml4.add(256) = (pdpt_hhdm as u64) | 3;
    }
    // Map 16 GiB HHDM + Identity using 2 MiB pages
    for g in 0..16u64 {
        let pd = pool.alloc_pages(1) as *mut u64;
        unsafe { *pdpt_hhdm.add(g as usize) = (pd as u64) | 3 };
        for i in 0..512u64 {
            let paddr = ((g * 512 + i) << 21) | 0x83;
            unsafe { *pd.add(i as usize) = paddr };
        }
    }

    // Ensure GOP FB is mapped in HHDM if above 16 GiB
    if fb_base >= 16 * 1024 * 1024 * 1024 {
        let fb_pages = ((fb_pitch as u64 * fb_h as u64) + 4095) / 4096;
        for p in 0..fb_pages {
            let pa = fb_base + p * 4096;
            map_4k(&mut pool, pml4, HHDM_BASE + pa, pa, 3);
        }
    }

    let virt_min = ABANTO_KERNEL_BASE_VA;
    let pages = (kpayload.len() + 4095) / 4096;
    let virt_max = virt_min + (pages as u64) * 4096;
    let kernel_phys_base = pool.alloc_pages(pages);
    unsafe {
        core::ptr::copy_nonoverlapping(
            kpayload.as_ptr(),
            kernel_phys_base as *mut u8,
            kpayload.len(),
        );
    }
    for p in 0..pages {
        map_4k(
            &mut pool,
            pml4,
            virt_min + (p as u64) * 4096,
            kernel_phys_base + (p as u64) * 4096,
            3,
        );
    }
    let k_entry_off = khdr.entry_offset;
    let entry_rip = virt_min + k_entry_off;

    // Activate CR3 with HHDM + Higher-Half Kernel + Identity
    unsafe {
        let mut efer: u64;
        let low: u32;
        let high: u32;
        core::arch::asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") low, out("edx") high);
        efer = ((high as u64) << 32) | (low as u64);
        efer |= 1 << 11; // NXE
        core::arch::asm!("wrmsr", in("ecx") 0xC000_0080u32, in("eax") efer as u32, in("edx") (efer >> 32) as u32);
        core::arch::asm!("mov cr3, {}", in(reg) pml4 as u64, options(nostack));
    }

    let hhdm_resp = HHDM_BASE + pool.alloc_val(LimineHhdmResp { revision: 0, offset: HHDM_BASE }) as u64;
    let exec_resp = HHDM_BASE + pool.alloc_val(LimineExecAddrResp {
        revision: 0,
        physical_base: kernel_phys_base,
        virtual_base: virt_min,
    }) as u64;
    let rsdp_resp = if rsdp_phys != 0 {
        HHDM_BASE + pool.alloc_val(LimineRsdpResp {
            revision: 0,
            address: (HHDM_BASE + rsdp_phys) as *const u8,
        }) as u64
    } else {
        0
    };
    let fb_resp = if fb_base != 0 {
        let fb = pool.alloc_val(LimineFb {
            address: (HHDM_BASE + fb_base) as *mut u8,
            width: fb_w as u64,
            height: fb_h as u64,
            pitch: fb_pitch as u64,
            bpp: 32,
            memory_model: 1,
            red_mask_size: 8,
            red_mask_shift: 16,
            green_mask_size: 8,
            green_mask_shift: 8,
            blue_mask_size: 8,
            blue_mask_shift: 0,
            unused: [0; 7],
            edid_size: 0,
            edid: core::ptr::null(),
        });
        let arr = pool.alloc_val((HHDM_BASE + fb as u64) as *const LimineFb);
        HHDM_BASE + pool.alloc_val(LimineFbResp {
            revision: 0,
            framebuffer_count: 1,
            framebuffers: (HHDM_BASE + arr as u64) as *const *const LimineFb,
        }) as u64
    } else {
        0
    };

    // Modules
    let mod_arr = pool.alloc_pages(1) as *mut *const LimineFile;
    let mut mod_cnt = 0usize;
    if let Some((os_p, os_sz)) = os_mod {
        let p = pool.alloc_cstr(b"/boot/abanto-os.aos");
        let c = pool.alloc_cstr(b"role=abanto-os tier=3,5 ext=aos");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + os_p) as *const u8,
            size: os_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((gui_p, gui_sz)) = gui_mod {
        let p = pool.alloc_cstr(b"/boot/asutra-gui.aui");
        let c = pool.alloc_cstr(b"role=asutra-gui tier=6 ext=aui");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + gui_p) as *const u8,
            size: gui_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((adm1_p, adm1_sz)) = adm_v1_mod {
        let p = pool.alloc_cstr(b"abanto://samples/audio.adm");
        let c = pool.alloc_cstr(b"role=adm-catalog ext=adm");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + adm1_p) as *const u8,
            size: adm1_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((adm2_p, adm2_sz)) = adm_v2_mod {
        let p = pool.alloc_cstr(b"abanto://samples/audio_v2.adm");
        let c = pool.alloc_cstr(b"role=adm-catalog ext=adm");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + adm2_p) as *const u8,
            size: adm2_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((vid_p, vid_sz)) = aep_vid_mod {
        let p = pool.alloc_cstr(b"abanto://samples/videoplayer.aep");
        let c = pool.alloc_cstr(b"role=aep-catalog ext=aep");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + vid_p) as *const u8,
            size: vid_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((ff_p, ff_sz)) = aep_ff_mod {
        let p = pool.alloc_cstr(b"abanto://samples/firefox.aep");
        let c = pool.alloc_cstr(b"role=aep-catalog ext=aep");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ff_p) as *const u8,
            size: ff_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((afs_p, afs_sz)) = adm_abantofs_mod {
        let p = pool.alloc_cstr(b"abanto://samples/abantofs.adm");
        let c = pool.alloc_cstr(b"role=adm-catalog ext=adm");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + afs_p) as *const u8,
            size: afs_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((afs25_p, afs25_sz)) = adm_abantofs_v25_mod {
        let p = pool.alloc_cstr(b"abanto://updates/abantofs_v25.adm");
        let c = pool.alloc_cstr(b"role=adm-catalog ext=adm");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + afs25_p) as *const u8,
            size: afs25_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((ata_p, ata_sz)) = adm_ata_ahci_mod {
        let p = pool.alloc_cstr(b"abanto://samples/ata_ahci.adm");
        let c = pool.alloc_cstr(b"role=adm-catalog ext=adm");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ata_p) as *const u8,
            size: ata_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((net_p, net_sz)) = adm_netstack_mod {
        let p = pool.alloc_cstr(b"abanto://samples/netstack.adm");
        let c = pool.alloc_cstr(b"role=adm-catalog ext=adm");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + net_p) as *const u8,
            size: net_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    if let Some((gpu_p, gpu_sz)) = adm_asutra_gpu_mod {
        let p = pool.alloc_cstr(b"abanto://samples/asutra_gpu.adm");
        let c = pool.alloc_cstr(b"role=adm-catalog ext=adm");
        let f = pool.alloc_val(LimineFile {
            revision: 0,
            address: (HHDM_BASE + gpu_p) as *const u8,
            size: gpu_sz,
            path: (HHDM_BASE + p as u64) as *const u8,
            cmdline: (HHDM_BASE + c as u64) as *const u8,
            media_type: 0,
            unused: 0,
            tftp_ip: 0,
            tftp_port: 0,
            partition_index: 0,
            mbr_disk_id: 0,
            gpt_disk_uuid: [0; 4],
            gpt_part_uuid: [0; 4],
            part_uuid: [0; 4],
        });
        unsafe { *mod_arr.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }
    let mod_resp = HHDM_BASE + pool.alloc_val(LimineModuleResp {
        revision: 0,
        module_count: mod_cnt as u64,
        modules: (HHDM_BASE + mod_arr as u64) as *const *const LimineFile,
    }) as u64;

    // Memmap
    let mm_ptrs = pool.alloc_pages(2) as *mut *const LimineMemmapEntry;
    let mut mm_cnt = 0usize;
    let mut off = 0usize;
    while off + desc_size <= map_size && mm_cnt < 1024 {
        let d = unsafe { &*((mmap_buf_phys as usize + off) as *const EfiMemoryDescriptor) };
        let kind = match d.kind {
            7 => 0, // EfiConventionalMemory -> MEMMAP_USABLE
            9 => 2, // ACPI Reclaimable
            10 => 3, // ACPI NVS
            _ => 1, // Reserved
        };
        let e = pool.alloc_val(LimineMemmapEntry {
            base: d.physical_start,
            length: d.number_of_pages * 4096,
            kind,
        });
        unsafe { *mm_ptrs.add(mm_cnt) = (HHDM_BASE + e as u64) as *const LimineMemmapEntry };
        mm_cnt += 1;
        off += desc_size;
    }
    let mm_resp = HHDM_BASE + pool.alloc_val(LimineMemmapResp {
        revision: 0,
        entry_count: mm_cnt as u64,
        entries: (HHDM_BASE + mm_ptrs as u64) as *const *const LimineMemmapEntry,
    }) as u64;

    let kstack = HHDM_BASE + pool.alloc_pages(16) + 16 * 4096;

    // Populate `.limine_requests`
    let scan_end = (virt_min + 64 * 1024).min(virt_max);
    let mut scan = virt_min;
    while scan + 48 <= scan_end {
        let w0 = unsafe { core::ptr::read_unaligned(scan as *const u64) };
        let w1 = unsafe { core::ptr::read_unaligned((scan + 8) as *const u64) };
        if w0 == 0xf956_2b2d_5c95_a6c8 && w1 == 0x6a7b_3849_4453_6bdc {
            unsafe { core::ptr::write_volatile((scan + 16) as *mut u64, 0) };
        } else if w0 == 0xc7b1_dd30_df4c_8b88 && w1 == 0x0a82_e883_a194_f07b {
            let id2 = unsafe { core::ptr::read_unaligned((scan + 16) as *const u64) };
            let resp_va = match id2 {
                0x48dc_f1cb_8ad2_b852 => hhdm_resp,
                0x67cf_3d9d_378a_806f => mm_resp,
                0x9d58_27dc_a881_dd80 => fb_resp,
                0xc5e7_7b6b_397e_7b43 => rsdp_resp,
                0x3e7e_2797_02be_32af => mod_resp,
                0x71ba_7686_3a55_f48b => exec_resp,
                _ => 0,
            };
            if resp_va != 0 {
                unsafe { core::ptr::write_volatile((scan + 40) as *mut u64, resp_va) };
            }
        }
        scan += 8;
    }

    unsafe {
        core::arch::asm!(
            "mov rsp, {stk}",
            "and rsp, -16",
            "jmp {entry}",
            stk = in(reg) kstack,
            entry = in(reg) entry_rip,
            options(noreturn)
        );
    }
}
