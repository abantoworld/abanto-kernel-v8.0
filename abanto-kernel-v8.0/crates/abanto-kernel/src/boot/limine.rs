//! Limine v8.x UEFI Boot Protocol ABI (Zero-Dependency `#[repr(C)]`)

use core::cell::UnsafeCell;
use core::ffi::c_char;
use core::sync::atomic::AtomicU64;

#[used]
#[link_section = ".limine_requests_start"]
static LIMINE_REQUESTS_START_MARKER: [u64; 4] = [
    0xf6b8_f4b3_9de7_d1ae,
    0xfab9_1a69_40fc_b9cf,
    0x785c_6ed0_15d3_e316,
    0x181e_920a_7852_b9d9,
];

#[used]
#[link_section = ".limine_requests_end"]
static LIMINE_REQUESTS_END_MARKER: [u64; 2] = [
    0xadc0_e053_1bb1_0d03,
    0x9572_709f_3176_4c62,
];

pub const LIMINE_COMMON_MAGIC: [u64; 2] = [0xc7b1_dd30_df4c_8b88, 0x0a82_e883_a194_f07b];

#[repr(C)]
pub struct Request<Resp> {
    pub id: [u64; 4],
    pub revision: u64,
    pub response: UnsafeCell<*const Resp>,
}

unsafe impl<Resp> Sync for Request<Resp> {}

impl<Resp> Request<Resp> {
    pub const fn new(id_2: u64, id_3: u64, revision: u64) -> Self {
        Self {
            id: [LIMINE_COMMON_MAGIC[0], LIMINE_COMMON_MAGIC[1], id_2, id_3],
            revision,
            response: UnsafeCell::new(core::ptr::null()),
        }
    }

    #[inline]
    pub fn get_response(&self) -> Option<&Resp> {
        let ptr = unsafe { core::ptr::read_volatile(self.response.get()) };
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { &*ptr })
        }
    }
}

#[repr(C)]
pub struct SmpRequest {
    pub id: [u64; 4],
    pub revision: u64,
    pub response: UnsafeCell<*const SmpResponse>,
    pub flags: u64,
}

unsafe impl Sync for SmpRequest {}

impl SmpRequest {
    pub const fn new(flags: u64) -> Self {
        Self {
            id: [
                LIMINE_COMMON_MAGIC[0],
                LIMINE_COMMON_MAGIC[1],
                0x95a6_7b81_9a1b_857e,
                0xa0b6_1b72_3b6a_73e0,
            ],
            revision: 0,
            response: UnsafeCell::new(core::ptr::null()),
            flags,
        }
    }

    #[inline]
    pub fn get_response(&self) -> Option<&SmpResponse> {
        let ptr = unsafe { core::ptr::read_volatile(self.response.get()) };
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { &*ptr })
        }
    }
}

#[repr(C)]
pub struct SmpInfo {
    pub processor_id: u32,
    pub lapic_id: u32,
    pub reserved: u64,
    pub goto_address: AtomicU64,
    pub extra_argument: AtomicU64,
}

#[repr(C)]
pub struct SmpResponse {
    pub revision: u64,
    pub flags: u64,
    pub bsp_lapic_id: u32,
    pub _pad: u32,
    pub cpu_count: u64,
    pub cpus: *const *mut SmpInfo,
}

impl SmpResponse {
    pub fn cpu_ptrs(&self) -> &[*mut SmpInfo] {
        if self.cpu_count == 0 || self.cpus.is_null() {
            return &[];
        }
        unsafe { core::slice::from_raw_parts(self.cpus, self.cpu_count as usize) }
    }
}

#[repr(C)]
pub struct BaseRevision {
    pub id: [u64; 2],
    pub revision: UnsafeCell<u64>,
}

unsafe impl Sync for BaseRevision {}

impl BaseRevision {
    pub const fn new(rev: u64) -> Self {
        Self {
            id: [0xf956_2b2d_5c95_a6c8, 0x6a7b_3849_4453_6bdc],
            revision: UnsafeCell::new(rev),
        }
    }

    pub fn is_supported(&self) -> bool {
        unsafe { core::ptr::read_volatile(self.revision.get()) == 0 }
    }
}

#[repr(C)]
pub struct HhdmResponse {
    pub revision: u64,
    pub offset: u64,
}

#[repr(C)]
pub struct MemmapEntry {
    pub base: u64,
    pub length: u64,
    pub kind: u64,
}

pub const MEMMAP_USABLE: u64 = 0;
pub const MEMMAP_RESERVED: u64 = 1;
pub const MEMMAP_ACPI_RECLAIMABLE: u64 = 2;
pub const MEMMAP_ACPI_NVS: u64 = 3;
pub const MEMMAP_KERNEL_AND_MODULES: u64 = 6;
pub const MEMMAP_FRAMEBUFFER: u64 = 7;

#[repr(C)]
pub struct MemoryMapResponse {
    pub revision: u64,
    pub entry_count: u64,
    pub entries: *const *const MemmapEntry,
}

impl MemoryMapResponse {
    pub fn entries(&self) -> &[&MemmapEntry] {
        unsafe { core::slice::from_raw_parts(self.entries as *const &MemmapEntry, self.entry_count as usize) }
    }
}

#[repr(C)]
pub struct Framebuffer {
    pub address: *mut u8,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub memory_model: u8,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
    pub unused: [u8; 7],
    pub edid_size: u64,
    pub edid: *const u8,
}

#[repr(C)]
pub struct FramebufferResponse {
    pub revision: u64,
    pub framebuffer_count: u64,
    pub framebuffers: *const *const Framebuffer,
}

impl FramebufferResponse {
    pub fn primary(&self) -> Option<&Framebuffer> {
        if self.framebuffer_count == 0 || self.framebuffers.is_null() {
            return None;
        }
        let fb_ptr = unsafe { *self.framebuffers };
        if fb_ptr.is_null() {
            None
        } else {
            Some(unsafe { &*fb_ptr })
        }
    }
}

#[repr(C)]
pub struct RsdpResponse {
    pub revision: u64,
    pub address: *const u8,
}

#[repr(C)]
pub struct File {
    pub revision: u64,
    pub address: *const u8,
    pub size: u64,
    pub path: *const c_char,
    pub cmdline: *const c_char,
    pub media_type: u32,
    pub unused: u32,
    pub tftp_ip: u32,
    pub tftp_port: u32,
    pub partition_index: u32,
    pub mbr_disk_id: u32,
    pub gpt_disk_uuid: [u32; 4],
    pub gpt_part_uuid: [u32; 4],
    pub part_uuid: [u32; 4],
}

impl File {
    pub fn bytes(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.address, self.size as usize) }
    }

    pub fn cmdline_bytes(&self) -> &[u8] {
        if self.cmdline.is_null() {
            return &[];
        }
        let mut len = 0usize;
        unsafe {
            while *self.cmdline.add(len) != 0 {
                len += 1;
            }
            core::slice::from_raw_parts(self.cmdline as *const u8, len)
        }
    }

    pub fn path_bytes(&self) -> &[u8] {
        if self.path.is_null() {
            return &[];
        }
        let mut len = 0usize;
        unsafe {
            while *self.path.add(len) != 0 {
                len += 1;
            }
            core::slice::from_raw_parts(self.path as *const u8, len)
        }
    }
}

#[repr(C)]
pub struct ModuleResponse {
    pub revision: u64,
    pub module_count: u64,
    pub modules: *const *const File,
}

impl ModuleResponse {
    pub fn modules(&self) -> &[&File] {
        if self.module_count == 0 || self.modules.is_null() {
            return &[];
        }
        unsafe { core::slice::from_raw_parts(self.modules as *const &File, self.module_count as usize) }
    }
}

#[repr(C)]
pub struct ExecutableAddressResponse {
    pub revision: u64,
    pub physical_base: u64,
    pub virtual_base: u64,
}

#[used]
#[link_section = ".limine_requests"]
pub static BASE_REVISION: BaseRevision = BaseRevision::new(2);

#[used]
#[link_section = ".limine_requests"]
pub static HHDM_REQUEST: Request<HhdmResponse> = Request::new(0x48dc_f1cb_8ad2_b852, 0x6398_4e95_9a98_244b, 0);

#[used]
#[link_section = ".limine_requests"]
pub static MEMMAP_REQUEST: Request<MemoryMapResponse> = Request::new(0x67cf_3d9d_378a_806f, 0xe304_acdf_c50c_3c62, 0);

#[used]
#[link_section = ".limine_requests"]
pub static FRAMEBUFFER_REQUEST: Request<FramebufferResponse> = Request::new(0x9d58_27dc_a881_dd80, 0x9a37_a0f1_13c2_e19e, 0);

#[used]
#[link_section = ".limine_requests"]
pub static RSDP_REQUEST: Request<RsdpResponse> = Request::new(0xc5e7_7b6b_397e_7b43, 0x2763_7845_accd_cf3c, 0);

#[used]
#[link_section = ".limine_requests"]
pub static MODULE_REQUEST: Request<ModuleResponse> = Request::new(0x3e7e_2797_02be_32af, 0xca1c_4f3b_d128_0cee, 0);

#[used]
#[link_section = ".limine_requests"]
pub static EXEC_ADDR_REQUEST: Request<ExecutableAddressResponse> = Request::new(0x71ba_7686_3a55_f48b, 0x842f_3b44_4525_315b, 0);

#[used]
#[link_section = ".limine_requests"]
pub static SMP_REQUEST: SmpRequest = SmpRequest::new(0);
