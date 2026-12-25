//! ABANTO-KERNEL v8.0 Legacy BIOS Hybrid Bootloader (Stage-1 MBR + Stage-2 16/32/64-bit)
//!
//! Enables booting `build/abanto.img` directly under QEMU `-machine pc -vga std -smp 4`
//! as well as legacy BIOS systems, while preserving full GPT/UEFI compatibility.
//! Populates `.limine_requests` in `abanto-kernel.akb` (HHDM, Memmap from E820,
//! Framebuffer from VBE LFB, ACPI RSDP, Modules `abanto-os.aos` & `asutra-gui.aui`,
//! and Multi-Core SMP AP wakeup via ACPI MADT + INIT-SIPI-SIPI).

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::module_format::{
    AbantoModuleHeader, ABANTO_KERNEL_BASE_VA, MODULE_TYPE_KERNEL,
};
use core::arch::global_asm;
use core::mem::size_of;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const HHDM_BASE: u64 = 0xFFFF_8000_0000_0000;
const PML4_PHYS: u64 = 0x0010_0000;

const E820_COUNT_ADDR: usize = 0x4FF0;
const E820_ENTRIES_ADDR: usize = 0x5000;
const VBE_INFO_ADDR: usize = 0x4FC0;
const MANIFEST_ADDR: usize = 0x7E00;

const KERNEL_LOAD_PHYS: u64 = 0x0020_0000;
const OS_LOAD_PHYS: u64 = 0x0080_0000;
const GUI_LOAD_PHYS: u64 = 0x00A0_0000;
const ADM_V1_LOAD_PHYS: u64 = 0x00C0_0000;
const ADM_V2_LOAD_PHYS: u64 = 0x00D0_0000;
const AEP_VIDEO_LOAD_PHYS: u64 = 0x00E0_0000;
const AEP_FIREFOX_LOAD_PHYS: u64 = 0x00F0_0000;
const ADM_ABANTOFS_LOAD_PHYS: u64 = 0x0100_0000;
const ADM_ABANTOFS_V25_LOAD_PHYS: u64 = 0x0120_0000;
const ADM_ATA_AHCI_LOAD_PHYS: u64 = 0x0130_0000;
const ADM_NETSTACK_LOAD_PHYS: u64 = 0x0140_0000;
const ADM_ASUTRA_GPU_LOAD_PHYS: u64 = 0x0150_0000;
const BUMP_START_PHYS: u64 = 0x0160_0000;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    serial_str("[ABANTO-BIOS PANIC]\n");
    loop {
        unsafe {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}

global_asm!(
    r#"
.section .mbr_text, "ax"
.code16
.global _mbr_start
_mbr_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    sti
    mov byte ptr [0x0500], dl

    # Read 128 sectors (64 KiB) from LBA 35 into 0x8000..0x18000 in 4 x 32-sector chunks
    mov edi, 35
    mov bx, 0x0800
    mov cx, 4
.Lmbr_read_loop:
    mov byte ptr [0x0510], 16
    mov byte ptr [0x0511], 0
    mov word ptr [0x0512], 32
    mov word ptr [0x0514], 0
    mov word ptr [0x0516], bx
    mov dword ptr [0x0518], edi
    mov dword ptr [0x051C], 0
    mov dl, byte ptr [0x0500]
    mov si, 0x0510
    mov ah, 0x42
    int 0x13
    jc .Lmbr_disk_err
    add edi, 32
    add bx, 0x0400
    dec cx
    jnz .Lmbr_read_loop

    # Far jump 0x0000:0x8000
    .byte 0xEA
    .2byte 0x8000, 0x0000

.Lmbr_disk_err:
    mov ax, 0x0E45
    int 0x10
.Lmbr_halt:
    cli
    hlt
    jmp .Lmbr_halt

# ==============================================================================
# Stage-2 (0x8000): E820 + VBE LFB + Manifest Blob Loader -> PM32 -> LM64
# ==============================================================================
.section .stage2_16, "ax"
.code16
.global _stage2_start
_stage2_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7C00
    sti

    # Enable A20 via Fast A20 + BIOS
    in al, 0x92
    or al, 2
    and al, 0xFE
    out 0x92, al
    mov ax, 0x2401
    int 0x15

    # Zero 0x4F00..0x5800 scratch area
    xor ax, ax
    mov es, ax
    mov di, 0x4F00
    mov cx, 0x0480
    rep stosw

    # 1. Query E820 Memory Map -> 0x5000 (count at 0x4FF0)
    xor ebx, ebx
    mov di, 0x5000
    xor ebp, ebp
.Le820_loop:
    mov eax, 0xE820
    mov ecx, 24
    mov edx, 0x534D4150
    mov dword ptr [di + 20], 1
    int 0x15
    jc .Le820_done
    cmp eax, 0x534D4150
    jne .Le820_done
    add di, 24
    inc ebp
    cmp ebp, 64
    jae .Le820_done
    test ebx, ebx
    jnz .Le820_loop
.Le820_done:
    mov dword ptr [0x4FF0], ebp

    # 2. Query VBE Controller Info -> 0x6000 and pick best 32-bpp LFB mode
    mov dword ptr [0x6000], 0x32454256
    xor ax, ax
    mov es, ax
    mov di, 0x6000
    mov ax, 0x4F00
    int 0x10
    cmp ax, 0x004F
    jne .Lvbe_done

    mov ax, word ptr [0x600E]
    mov word ptr [0x4FE8], ax
    mov ax, word ptr [0x6010]
    mov word ptr [0x4FEA], ax
    mov word ptr [0x4FE0], 0
    mov dword ptr [0x4FE4], 0

.Lvbe_scan:
    mov ax, word ptr [0x4FEA]
    mov fs, ax
    mov bx, word ptr [0x4FE8]
    mov cx, word ptr fs:[bx]
    cmp cx, 0xFFFF
    je .Lvbe_apply
    add word ptr [0x4FE8], 2

    push cx
    xor ax, ax
    mov es, ax
    mov di, 0x6200
    mov ax, 0x4F01
    int 0x10
    pop cx
    cmp ax, 0x004F
    jne .Lvbe_scan

    mov ax, word ptr [0x6200]
    and ax, 0x0091
    cmp ax, 0x0091
    jne .Lvbe_scan
    cmp byte ptr [0x6219], 32
    jne .Lvbe_scan
    mov al, byte ptr [0x621B]
    cmp al, 6
    je .Lvbe_mem_ok
    cmp al, 4
    jne .Lvbe_scan
.Lvbe_mem_ok:
    cmp dword ptr [0x6228], 0
    je .Lvbe_scan

    mov ax, word ptr [0x6212]
    mov dx, word ptr [0x6214]
    mov eax, 100
    cmp word ptr [0x6212], 1024
    jne .Lchk_1280x720
    cmp dx, 768
    jne .Lchk_1280x720
    mov eax, 1000
    jmp .Lscore_cmp
.Lchk_1280x720:
    cmp word ptr [0x6212], 1280
    jne .Lchk_800x600
    cmp dx, 720
    jne .Lchk_800x600
    mov eax, 950
    jmp .Lscore_cmp
.Lchk_800x600:
    cmp word ptr [0x6212], 800
    jne .Lchk_other
    cmp dx, 600
    jne .Lchk_other
    mov eax, 900
    jmp .Lscore_cmp
.Lchk_other:
    cmp word ptr [0x6212], 640
    jb .Lvbe_scan
    cmp word ptr [0x6212], 1920
    ja .Lvbe_scan
    cmp dx, 480
    jb .Lvbe_scan
    cmp dx, 1200
    ja .Lvbe_scan
    mov eax, 500
.Lscore_cmp:
    cmp eax, dword ptr [0x4FE4]
    jbe .Lvbe_scan
    mov dword ptr [0x4FE4], eax
    mov word ptr [0x4FE0], cx
    jmp .Lvbe_scan

.Lvbe_apply:
    mov cx, word ptr [0x4FE0]
    test cx, cx
    jz .Lvbe_done
    xor ax, ax
    mov es, ax
    mov di, 0x6200
    mov ax, 0x4F01
    int 0x10
    cmp ax, 0x004F
    jne .Lvbe_done

    mov eax, dword ptr [0x6228]
    mov dword ptr [0x4FC0], eax
    mov dword ptr [0x4FC4], 0
    movzx eax, word ptr [0x6212]
    mov dword ptr [0x4FC8], eax
    movzx eax, word ptr [0x6214]
    mov dword ptr [0x4FCC], eax
    movzx eax, word ptr [0x6232]
    test eax, eax
    jnz .Lpitch_ok
    movzx eax, word ptr [0x6210]
.Lpitch_ok:
    mov dword ptr [0x4FD0], eax
    mov dword ptr [0x4FD4], 32

    mov bx, word ptr [0x4FE0]
    or bx, 0x4000
    mov ax, 0x4F02
    int 0x10
.Lvbe_done:

    # 3. Read Manifest at LBA 34 -> 0x7E00
    mov byte ptr [0x0510], 16
    mov byte ptr [0x0511], 0
    mov word ptr [0x0512], 1
    mov word ptr [0x0514], 0x7E00
    mov word ptr [0x0516], 0
    mov dword ptr [0x0518], 34
    mov dword ptr [0x051C], 0
    mov dl, byte ptr [0x0500]
    mov si, 0x0510
    mov ah, 0x42
    int 0x13

    # 4. Load kernel (0x0020_0000), OS (0x0080_0000), GUI (0x00A0_0000), ADM (0x00C0/0x00D0), AEP (0x00E0/0x00F0)
    mov esi, dword ptr [0x7E10]
    mov ecx, dword ptr [0x7E18]
    mov edi, 0x00200000
    call load_blob_16

    mov esi, dword ptr [0x7E20]
    mov ecx, dword ptr [0x7E28]
    mov edi, 0x00800000
    call load_blob_16

    mov esi, dword ptr [0x7E30]
    mov ecx, dword ptr [0x7E38]
    mov edi, 0x00A00000
    call load_blob_16

    mov esi, dword ptr [0x7E40]
    mov ecx, dword ptr [0x7E48]
    mov edi, 0x00C00000
    call load_blob_16

    mov esi, dword ptr [0x7E50]
    mov ecx, dword ptr [0x7E58]
    mov edi, 0x00D00000
    call load_blob_16

    mov esi, dword ptr [0x7E60]
    mov ecx, dword ptr [0x7E68]
    mov edi, 0x00E00000
    call load_blob_16

    mov esi, dword ptr [0x7E70]
    mov ecx, dword ptr [0x7E78]
    mov edi, 0x00F00000
    call load_blob_16

    mov esi, dword ptr [0x7E80]
    mov ecx, dword ptr [0x7E88]
    mov edi, 0x01000000
    call load_blob_16

    mov esi, dword ptr [0x7E90]
    mov ecx, dword ptr [0x7E98]
    mov edi, 0x01200000
    call load_blob_16

    mov esi, dword ptr [0x7EA0]
    mov ecx, dword ptr [0x7EA8]
    mov edi, 0x01300000
    call load_blob_16
    mov esi, dword ptr [0x7EB0]
    mov ecx, dword ptr [0x7EB8]
    mov edi, 0x01400000
    call load_blob_16

    mov esi, dword ptr [0x7EC0]
    mov ecx, dword ptr [0x7EC8]
    mov edi, 0x01500000
    call load_blob_16

    # 5. Transition permanently to 32-bit PM -> build 4-level HHDM page tables -> 64-bit LM
    cli
    .byte 0x66
    lgdt [stage2_gdt_desc]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0x66, 0xEA
    .4byte stage2_pm32
    .2byte 0x0008

# Helper in .code16: ESI=start_lba, ECX=byte_count, EDI=dst_phys (>1MiB)
load_blob_16:
    test ecx, ecx
    jz .Lblob_done
.Lblob_chunk:
    mov eax, ecx
    cmp eax, 16384
    jbe .Lchunk_ok
    mov eax, 16384
.Lchunk_ok:
    mov ebx, eax
    add eax, 511
    shr eax, 9

    mov byte ptr [0x0510], 16
    mov byte ptr [0x0511], 0
    mov word ptr [0x0512], ax
    mov word ptr [0x0514], 0x0000
    mov word ptr [0x0516], 0x2000
    mov dword ptr [0x0518], esi
    mov dword ptr [0x051C], 0
    push ecx
    push esi
    push edi
    push ebx
    mov dl, byte ptr [0x0500]
    mov si, 0x0510
    mov ah, 0x42
    int 0x13
    pop ebx
    pop edi
    pop esi
    pop ecx

    # Copy exact EBX bytes from 0x20000 -> EDI via brief PM32 hop
    mov dword ptr [0x0520], ebx
    push ecx
    push esi
    push ebx
    push edi
    cli
    .byte 0x66
    lgdt [stage2_gdt_desc]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0x66, 0xEA
    .4byte .Lpm32_copy
    .2byte 0x0008

.code32
.Lpm32_copy:
    mov ax, 0x0010
    mov ds, ax
    mov es, ax
    mov esi, 0x20000
    mov ecx, dword ptr [0x0520]
    add ecx, 3
    shr ecx, 2
    rep movsd
    .byte 0xEA
    .4byte .Lpm16_back
    .2byte 0x0028

.code16
.Lpm16_back:
    mov ax, 0x0030
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, cr0
    and eax, 0xFFFFFFFE
    mov cr0, eax
    .byte 0xEA
    .2byte .Lreal_back, 0x0000

.Lreal_back:
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    sti
    pop edi
    pop ebx
    pop esi
    pop ecx

    add edi, ebx
    add esi, 32
    sub ecx, ebx
    ja .Lblob_chunk
.Lblob_done:
    ret

.align 16
stage2_gdt:
    .8byte 0x0000000000000000
    .8byte 0x00CF9A000000FFFF  # 0x08: 32-bit Code
    .8byte 0x00CF92000000FFFF  # 0x10: 32-bit Data
    .8byte 0x00AF9A000000FFFF  # 0x18: 64-bit Code
    .8byte 0x00CF92000000FFFF  # 0x20: 64-bit Data
    .8byte 0x00009A000000FFFF  # 0x28: 16-bit Code
    .8byte 0x000092000000FFFF  # 0x30: 16-bit Data
stage2_gdt_end:

.global stage2_gdt_desc
stage2_gdt_desc:
    .2byte stage2_gdt_end - stage2_gdt - 1
    .4byte stage2_gdt

.code32
stage2_pm32:
    mov ax, 0x0010
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, 0x7C000

    # Zero 28 KiB (7 pages) at 0x100000..0x107000 for initial 4-level page tables
    mov edi, 0x100000
    xor eax, eax
    mov ecx, 7168
    rep stosd

    # PML4[0] and PML4[256] -> PDPT at 0x101000
    mov dword ptr [0x100000], 0x101003
    mov dword ptr [0x100800], 0x101003

    # PDPT[0..3] -> PDs at 0x102000..0x105000 (4 GiB identity + HHDM)
    mov dword ptr [0x101000], 0x102003
    mov dword ptr [0x101008], 0x103003
    mov dword ptr [0x101010], 0x104003
    mov dword ptr [0x101018], 0x105003

    # Populate 2048 x 2 MiB huge pages covering 0..4 GiB
    mov edi, 0x102000
    mov eax, 0x00000083
    mov ecx, 2048
.Lfill_pd_2m:
    mov dword ptr [edi], eax
    mov dword ptr [edi + 4], 0
    add eax, 0x00200000
    add edi, 8
    dec ecx
    jnz .Lfill_pd_2m

    # Enable PAE (CR4 bit 5)
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    # Load CR3 = 0x100000
    mov eax, 0x100000
    mov cr3, eax

    # Enable EFER.LME (bit 8) and EFER.NXE (bit 11)
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr

    # Enable CR0.PG (bit 31)
    mov eax, cr0
    or eax, (1 << 31)
    mov cr0, eax

    .byte 0xEA
    .4byte stage2_lm64
    .2byte 0x0018

.code64
stage2_lm64:
    mov ax, 0x0020
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov rsp, 0x7C000
    and rsp, -16
    call stage2_64_rust_entry
.Llm_hang:
    cli
    hlt
    jmp .Llm_hang

# ==============================================================================
# AP Core 16->32->64 Trampoline copied to 0x7000 (SIPI vector 0x07)
# Fixed data slots at 0x7200:
#   [0x7200]: u64 cr3 (0x100000)
#   [0x7208]: u64 ap_rust_entry
#   [0x7210]: u16 gdt_limit, u32 gdt_base (at 0x7212)
#   [0x7220]: u64 ap_stack_pool_va (contiguous 16 KiB stacks in HHDM)
#   [0x7228]: u32 ap_ticket_counter (atomic lock xadd)
#   [0x722C]: u32 ap_max_slots
# ==============================================================================
.code16
.global ap_trampoline_start
.global ap_trampoline_end
ap_trampoline_start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    .byte 0x66
    lgdt [0x7210]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    .byte 0x66, 0xEA
    .4byte 0x7000 + (.Lap_pm32 - ap_trampoline_start)
    .2byte 0x0008

.code32
.Lap_pm32:
    mov ax, 0x0010
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax
    mov eax, dword ptr [0x7200]
    mov cr3, eax
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr
    mov eax, cr0
    or eax, (1 << 31)
    mov cr0, eax
    .byte 0xEA
    .4byte 0x7000 + (.Lap_lm64 - ap_trampoline_start)
    .2byte 0x0018

.code64
.Lap_lm64:
    mov ax, 0x0020
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov eax, 1
    lock xadd dword ptr [0x7228], eax
    cmp eax, dword ptr [0x722C]
    jae .Lap_halt
    mov ecx, eax
    inc rcx
    shl rcx, 14
    add rcx, qword ptr [0x7220]
    mov rsp, rcx
    and rsp, -16
    sub rsp, 8
    mov qword ptr [rsp], 0
    xor ebp, ebp
    mov edi, eax
    mov rax, qword ptr [0x7208]
    jmp rax
.Lap_halt:
    cli
    hlt
    jmp .Lap_halt
ap_trampoline_end:

.global stage2_exc_halt
stage2_exc_halt:
    cli
    mov dx, 0x3F8
    mov al, 0x21
    out dx, al
    mov al, 0x45
    out dx, al
    mov al, 0x58
    out dx, al
    mov al, 0x43
    out dx, al
    mov al, 0x0D
    out dx, al
    mov al, 0x0A
    out dx, al
.Lexc_spin:
    cli
    hlt
    jmp .Lexc_spin
"#
);

extern "C" {
    static __bss_start: u8;
    static __bss_end: u8;
    static ap_trampoline_start: u8;
    static ap_trampoline_end: u8;
    static stage2_gdt_desc: u8;
    static stage2_exc_halt: u8;
}

#[repr(C)]
#[derive(Copy, Clone)]
struct AbantoBootManifest {
    magic: u64,
    stage2_sectors: u32,
    _pad: u32,
    kernel_lba: u64,
    kernel_bytes: u64,
    os_lba: u64,
    os_bytes: u64,
    gui_lba: u64,
    gui_bytes: u64,
    adm_v1_lba: u64,
    adm_v1_bytes: u64,
    adm_v2_lba: u64,
    adm_v2_bytes: u64,
    aep_video_lba: u64,
    aep_video_bytes: u64,
    aep_firefox_lba: u64,
    aep_firefox_bytes: u64,
    adm_abantofs_lba: u64,
    adm_abantofs_bytes: u64,
    adm_abantofs_v25_lba: u64,
    adm_abantofs_v25_bytes: u64,
    adm_ata_ahci_lba: u64,
    adm_ata_ahci_bytes: u64,
    adm_netstack_lba: u64,
    adm_netstack_bytes: u64,
    adm_asutra_gpu_lba: u64,
    adm_asutra_gpu_bytes: u64,
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct E820Entry {
    base: u64,
    length: u64,
    kind: u32,
    ext_attr: u32,
}

#[repr(C)]
struct VbeBootInfo {
    phys_base: u64,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
}

// Limine protocol response structs matching `abanto-kernel/src/boot/limine.rs`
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

#[repr(C)]
struct LimineSmpInfo {
    processor_id: u32,
    lapic_id: u32,
    reserved: u64,
    goto_address: AtomicU64,
    extra_argument: AtomicU64,
}

#[repr(C)]
struct LimineSmpResp {
    revision: u64,
    flags: u64,
    bsp_lapic_id: u32,
    _pad: u32,
    cpu_count: u64,
    cpus: *const *mut LimineSmpInfo,
}

struct BumpAlloc {
    next_phys: u64,
}

impl BumpAlloc {
    fn alloc_pages(&mut self, count: usize) -> u64 {
        let addr = (self.next_phys + 4095) & !4095;
        let bytes = count * 4096;
        self.next_phys = addr + bytes as u64;
        unsafe {
            core::ptr::write_bytes(addr as *mut u8, 0, bytes);
        }
        addr
    }

    fn alloc_bytes<T>(&mut self, val: T) -> *mut T {
        let align = core::mem::align_of::<T>().max(8) as u64;
        let addr = (self.next_phys + align - 1) & !(align - 1);
        self.next_phys = addr + size_of::<T>() as u64;
        let ptr = addr as *mut T;
        unsafe { core::ptr::write(ptr, val) };
        ptr
    }

    fn alloc_str(&mut self, s: &[u8]) -> *const u8 {
        let addr = self.next_phys;
        self.next_phys += (s.len() as u64 + 1 + 7) & !7;
        let dst = addr as *mut u8;
        unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), dst, s.len());
            *dst.add(s.len()) = 0;
        }
        dst
    }
}

#[inline(always)]
unsafe fn outb(port: u16, val: u8) {
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[inline(always)]
unsafe fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe {
        core::arch::asm!("in al, dx", out("al") val, in("dx") port, options(nomem, nostack, preserves_flags));
    }
    val
}

fn serial_init() {
    unsafe {
        outb(0x3F9, 0x00);
        outb(0x3FB, 0x80);
        outb(0x3F8, 0x01);
        outb(0x3F9, 0x00);
        outb(0x3FB, 0x03);
        outb(0x3FA, 0xC7);
        outb(0x3FC, 0x0B);
    }
}

fn serial_str(s: &str) {
    for &b in s.as_bytes() {
        if b == b'\n' {
            serial_byte(b'\r');
        }
        serial_byte(b);
    }
}

fn serial_byte(b: u8) {
    unsafe {
        while (inb(0x3FD) & 0x20) == 0 {
            core::hint::spin_loop();
        }
        outb(0x3F8, b);
    }
}

fn serial_hex(val: u64) {
    serial_str("0x");
    for shift in (0..16).rev() {
        let nib = ((val >> (shift * 4)) & 0xF) as u8;
        let ch = if nib < 10 { b'0' + nib } else { b'a' + (nib - 10) };
        serial_byte(ch);
    }
}

fn map_4k(alloc: &mut BumpAlloc, virt: u64, phys: u64, flags: u64) {
    let pml4 = PML4_PHYS as *mut u64;
    let i4 = ((virt >> 39) & 0x1FF) as usize;
    let i3 = ((virt >> 30) & 0x1FF) as usize;
    let i2 = ((virt >> 21) & 0x1FF) as usize;
    let i1 = ((virt >> 12) & 0x1FF) as usize;

    unsafe {
        let pdpt = ensure_table(alloc, pml4.add(i4));
        let pd = ensure_table(alloc, pdpt.add(i3));
        let pt = ensure_table(alloc, pd.add(i2));
        *pt.add(i1) = (phys & 0x000F_FFFF_FFFF_F000) | flags | 1;
    }
}

unsafe fn ensure_table(alloc: &mut BumpAlloc, entry: *mut u64) -> *mut u64 {
    let val = unsafe { *entry };
    if (val & 1) != 0 {
        (val & 0x000F_FFFF_FFFF_F000) as *mut u64
    } else {
        let frame = alloc.alloc_pages(1);
        unsafe { *entry = frame | 3 };
        frame as *mut u64
    }
}

fn find_acpi_rsdp() -> Option<u64> {
    let ebda_seg = unsafe { core::ptr::read_unaligned(0x40E as *const u16) } as u64;
    let ebda_base = ebda_seg << 4;
    for &(start, end) in &[(ebda_base, ebda_base + 1024), (0xE0000u64, 0x100000u64)] {
        if start == 0 {
            continue;
        }
        let mut addr = (start + 15) & !15;
        while addr + 20 <= end {
            let sig = unsafe { core::ptr::read_unaligned(addr as *const [u8; 8]) };
            if &sig == b"RSD PTR " {
                let mut sum = 0u8;
                for i in 0..20 {
                    sum = sum.wrapping_add(unsafe { *(addr as *const u8).add(i) });
                }
                if sum == 0 {
                    return Some(addr);
                }
            }
            addr += 16;
        }
    }
    None
}

fn discover_madt_lapics(rsdp_phys: u64, out_ids: &mut [u32; 64]) -> (u32, usize) {
    let mut lapic_base = 0xFEE0_0000u32;
    let mut count = 0usize;

    let rev = unsafe { *((rsdp_phys + 15) as *const u8) };
    let rsdt_phys = unsafe { core::ptr::read_unaligned((rsdp_phys + 16) as *const u32) } as u64;
    let xsdt_phys = if rev >= 2 {
        unsafe { core::ptr::read_unaligned((rsdp_phys + 24) as *const u64) }
    } else {
        0
    };

    let mut madt_phys = 0u64;
    if xsdt_phys != 0 && xsdt_phys < 0x8000_0000 {
        let len = unsafe { core::ptr::read_unaligned((xsdt_phys + 4) as *const u32) } as usize;
        let entries = (len.saturating_sub(36)) / 8;
        for i in 0..entries {
            let tbl = unsafe { core::ptr::read_unaligned((xsdt_phys + 36 + (i * 8) as u64) as *const u64) };
            if tbl != 0 && tbl < 0x8000_0000 {
                let sig = unsafe { core::ptr::read_unaligned(tbl as *const [u8; 4]) };
                if &sig == b"APIC" {
                    madt_phys = tbl;
                    break;
                }
            }
        }
    }
    if madt_phys == 0 && rsdt_phys != 0 {
        let len = unsafe { core::ptr::read_unaligned((rsdt_phys + 4) as *const u32) } as usize;
        let entries = (len.saturating_sub(36)) / 4;
        for i in 0..entries {
            let tbl = unsafe { core::ptr::read_unaligned((rsdt_phys + 36 + (i * 4) as u64) as *const u32) } as u64;
            if tbl != 0 {
                let sig = unsafe { core::ptr::read_unaligned(tbl as *const [u8; 4]) };
                if &sig == b"APIC" {
                    madt_phys = tbl;
                    break;
                }
            }
        }
    }

    if madt_phys != 0 {
        let total_len = unsafe { core::ptr::read_unaligned((madt_phys + 4) as *const u32) } as usize;
        lapic_base = unsafe { core::ptr::read_unaligned((madt_phys + 36) as *const u32) };
        let mut off = 44usize;
        while off + 2 <= total_len {
            let rec_type = unsafe { *((madt_phys + off as u64) as *const u8) };
            let rec_len = unsafe { *((madt_phys + off as u64 + 1) as *const u8) } as usize;
            if rec_len < 2 || off + rec_len > total_len {
                break;
            }
            if rec_type == 0 && rec_len >= 8 && count < out_ids.len() {
                let apic_id = unsafe { *((madt_phys + off as u64 + 3) as *const u8) } as u32;
                let flags = unsafe { core::ptr::read_unaligned((madt_phys + off as u64 + 4) as *const u32) };
                if (flags & 1) != 0 || (flags & 2) != 0 {
                    out_ids[count] = apic_id;
                    count += 1;
                }
            }
            off += rec_len;
        }
    }

    if count == 0 {
        let bsp = unsafe { (core::ptr::read_volatile((lapic_base as u64 + 0x20) as *const u32) >> 24) & 0xFF };
        out_ids[0] = bsp;
        count = 1;
    }

    (lapic_base, count)
}

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct Stage2IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl Stage2IdtEntry {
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

    fn set_handler(&mut self, addr: u64) {
        self.offset_low = addr as u16;
        self.selector = 0x18;
        self.ist = 0;
        self.type_attr = 0x8E;
        self.offset_mid = (addr >> 16) as u16;
        self.offset_high = (addr >> 32) as u32;
        self.zero = 0;
    }
}

#[repr(C, packed)]
struct Stage2Idtr {
    limit: u16,
    base: u64,
}

#[repr(C, align(16))]
struct Stage2Idt([Stage2IdtEntry; 32]);

static mut STAGE2_IDT: Stage2Idt = Stage2Idt([Stage2IdtEntry::missing(); 32]);

fn install_stage2_safety_idt() {
    unsafe {
        let stub = core::ptr::addr_of!(stage2_exc_halt) as u64;
        let base_ptr = core::ptr::addr_of_mut!(STAGE2_IDT) as *mut Stage2IdtEntry;
        let mut i = 0usize;
        while i < 32 {
            let mut entry = Stage2IdtEntry::missing();
            entry.set_handler(stub);
            core::ptr::write(base_ptr.add(i), entry);
            i += 1;
        }
        let idtr = Stage2Idtr {
            limit: (size_of::<Stage2Idt>() - 1) as u16,
            base: base_ptr as u64,
        };
        core::arch::asm!("lidt [{idtr}]", idtr = in(reg) &idtr, options(nostack));
    }
}

static AP_LAPIC_BASE: AtomicU64 = AtomicU64::new(0xFEE0_0000);
static AP_READY_COUNT: AtomicU32 = AtomicU32::new(0);
static AP_STACK_LOCK: AtomicBool = AtomicBool::new(false);
static mut AP_TABLE_PTR: *const *mut LimineSmpInfo = core::ptr::null();
static mut AP_TABLE_LEN: usize = 0;

extern "C" fn ap_wait_loop(_slot_idx: u32) -> ! {
    while AP_STACK_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let lapic_base = AP_LAPIC_BASE.load(Ordering::Relaxed);
    let my_lapic = unsafe { (core::ptr::read_volatile((lapic_base + 0x20) as *const u32) >> 24) & 0xFF };
    let mut info_ptr: *mut LimineSmpInfo = core::ptr::null_mut();

    unsafe {
        let len = AP_TABLE_LEN;
        for i in 0..len {
            let candidate = *AP_TABLE_PTR.add(i);
            if !candidate.is_null() && (*candidate).lapic_id == my_lapic {
                info_ptr = candidate;
                break;
            }
        }
    }
    AP_STACK_LOCK.store(false, Ordering::Release);
    AP_READY_COUNT.fetch_add(1, Ordering::AcqRel);

    if info_ptr.is_null() {
        loop {
            unsafe { core::arch::asm!("cli; hlt") };
        }
    }

    loop {
        let target = unsafe { (*info_ptr).goto_address.load(Ordering::Acquire) };
        if target != 0 {
            let fn_ptr: extern "C" fn(*const LimineSmpInfo) -> ! =
                unsafe { core::mem::transmute(target) };
            fn_ptr(info_ptr);
        }
        core::hint::spin_loop();
    }
}

fn wake_smp_cores(
    alloc: &mut BumpAlloc,
    lapic_base: u32,
    lapic_ids: &[u32],
) -> *const LimineSmpResp {
    let bsp_lapic = unsafe { (core::ptr::read_volatile((lapic_base as u64 + 0x20) as *const u32) >> 24) & 0xFF };
    let count = lapic_ids.len().min(64);
    let ptrs_phys = alloc.alloc_pages(1) as *mut *mut LimineSmpInfo;
    let mut ap_count = 0u32;

    for (i, &id) in lapic_ids.iter().take(count).enumerate() {
        let info = alloc.alloc_bytes(LimineSmpInfo {
            processor_id: i as u32,
            lapic_id: id,
            reserved: 0,
            goto_address: AtomicU64::new(0),
            extra_argument: AtomicU64::new(0),
        });
        unsafe {
            *ptrs_phys.add(i) = info;
        }
        if id != bsp_lapic {
            ap_count += 1;
        }
    }

    unsafe {
        AP_LAPIC_BASE.store(lapic_base as u64, Ordering::Release);
        AP_TABLE_PTR = ptrs_phys as *const *mut LimineSmpInfo;
        AP_TABLE_LEN = count;
    }

    if ap_count > 0 {
        let ap_stack_pool_phys = alloc.alloc_pages((ap_count as usize) * 4);
        let ap_stack_pool_va = HHDM_BASE + ap_stack_pool_phys;

        unsafe {
            let tramp_src = core::ptr::addr_of!(ap_trampoline_start);
            let tramp_end = core::ptr::addr_of!(ap_trampoline_end);
            let tramp_len = (tramp_end as usize) - (tramp_src as usize);
            if tramp_len > 0x200 {
                serial_str("[ABANTO-BIOS] AP trampoline exceeds 512B window; skipping SMP wakeup\n");
                let resp = alloc.alloc_bytes(LimineSmpResp {
                    revision: 0,
                    flags: 0,
                    bsp_lapic_id: bsp_lapic,
                    _pad: 0,
                    cpu_count: 1,
                    cpus: (HHDM_BASE + ptrs_phys as u64) as *const *mut LimineSmpInfo,
                });
                return (HHDM_BASE + resp as u64) as *const LimineSmpResp;
            }
            core::ptr::copy_nonoverlapping(tramp_src, 0x7000 as *mut u8, tramp_len);
            core::ptr::write_volatile(0x7200 as *mut u64, PML4_PHYS);
            core::ptr::write_volatile(0x7208 as *mut u64, ap_wait_loop as *const () as u64);
            let gdt_desc_src = core::ptr::addr_of!(stage2_gdt_desc);
            core::ptr::copy_nonoverlapping(gdt_desc_src, 0x7210 as *mut u8, 6);
            core::ptr::write_volatile(0x7220 as *mut u64, ap_stack_pool_va);
            core::ptr::write_volatile(0x7228 as *mut u32, 0);
            core::ptr::write_volatile(0x722C as *mut u32, ap_count);
        }

        let icr_low = (lapic_base as u64 + 0x300) as *mut u32;
        let icr_high = (lapic_base as u64 + 0x310) as *mut u32;

        for &id in lapic_ids.iter().take(count) {
            if id == bsp_lapic {
                continue;
            }
            unsafe {
                // INIT IPI
                core::ptr::write_volatile(icr_high, id << 24);
                core::ptr::write_volatile(icr_low, 0x0000_4500);
                for _ in 0..200_000 {
                    core::hint::spin_loop();
                }
                // Startup IPI #1 (vector 0x07 -> 0x7000)
                core::ptr::write_volatile(icr_high, id << 24);
                core::ptr::write_volatile(icr_low, 0x0000_4607);
                for _ in 0..100_000 {
                    core::hint::spin_loop();
                }
                // Startup IPI #2
                core::ptr::write_volatile(icr_high, id << 24);
                core::ptr::write_volatile(icr_low, 0x0000_4607);
            }
        }

        for _ in 0..2_000_000 {
            if AP_READY_COUNT.load(Ordering::Acquire) >= ap_count {
                break;
            }
            core::hint::spin_loop();
        }
        serial_str("[ABANTO-BIOS] SMP APs ready=");
        serial_hex(AP_READY_COUNT.load(Ordering::Acquire) as u64);
        serial_str("/");
        serial_hex(ap_count as u64);
        serial_str("\n");
    }

    let resp = alloc.alloc_bytes(LimineSmpResp {
        revision: 0,
        flags: 0,
        bsp_lapic_id: bsp_lapic,
        _pad: 0,
        cpu_count: count as u64,
        cpus: (HHDM_BASE + ptrs_phys as u64) as *const *mut LimineSmpInfo,
    });
    (HHDM_BASE + resp as u64) as *const LimineSmpResp
}

#[no_mangle]
pub extern "C" fn stage2_64_rust_entry() -> ! {
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
        let bss_s = core::ptr::addr_of!(__bss_start) as usize;
        let bss_e = core::ptr::addr_of!(__bss_end) as usize;
        if bss_e > bss_s {
            core::ptr::write_bytes(bss_s as *mut u8, 0, bss_e - bss_s);
        }
    }

    serial_init();
    install_stage2_safety_idt();
    serial_str("[ABANTO-BIOS] 64-bit Long Mode active; verifying AKB8 kernel header...\n");

    let manifest = unsafe { core::ptr::read_volatile(MANIFEST_ADDR as *const AbantoBootManifest) };
    let vbe = unsafe { core::ptr::read_volatile(VBE_INFO_ADDR as *const VbeBootInfo) };

    let raw_kernel = unsafe {
        core::slice::from_raw_parts(
            KERNEL_LOAD_PHYS as *const u8,
            manifest.kernel_bytes as usize,
        )
    };
    let (khdr, kpayload) = match AbantoModuleHeader::parse(raw_kernel) {
        Ok((h, p)) if h.module_type == MODULE_TYPE_KERNEL => (h, p),
        Ok(_) => {
            serial_str("[ABANTO-BIOS] REJECTED abanto-kernel.akb: wrong module_type\n");
            loop {
                unsafe { core::arch::asm!("cli; hlt") };
            }
        }
        Err(msg) => {
            serial_str("[ABANTO-BIOS] REJECTED abanto-kernel.akb: ");
            serial_str(msg);
            serial_str("\n");
            loop {
                unsafe { core::arch::asm!("cli; hlt") };
            }
        }
    };

    serial_str("[ABANTO-BIOS] AKB8 verified fnv64=");
    serial_hex(khdr.checksum);
    serial_str("\n");

    let mut alloc = BumpAlloc {
        next_phys: BUMP_START_PHYS,
    };

    let virt_min = ABANTO_KERNEL_BASE_VA;
    let payload_len = kpayload.len();
    let num_pages = (payload_len + 4095) / 4096;
    let virt_max = virt_min + (num_pages as u64) * 4096;
    let kernel_phys_base = alloc.alloc_pages(num_pages);
    let entry_rip = virt_min + khdr.entry_offset;

    if payload_len == 0 || entry_rip < virt_min || entry_rip >= virt_max {
        serial_str("[ABANTO-BIOS] INVALID AKB8 entry_offset or empty payload\n");
        loop {
            unsafe { core::arch::asm!("cli; hlt") };
        }
    }

    serial_str("[ABANTO-BIOS] Mapping kernel phys=");
    serial_hex(kernel_phys_base);
    serial_str(" virt=");
    serial_hex(virt_min);
    serial_str(" pages=");
    serial_hex(num_pages as u64);
    serial_str(" entry=");
    serial_hex(entry_rip);
    serial_str("\n");

    unsafe {
        core::ptr::copy_nonoverlapping(
            kpayload.as_ptr(),
            kernel_phys_base as *mut u8,
            payload_len,
        );
    }

    let flags: u64 = 1 | 2; // PRESENT | WRITABLE in Ring-0 kernel half
    for p in 0..num_pages {
        map_4k(
            &mut alloc,
            virt_min + (p as u64) * 4096,
            kernel_phys_base + (p as u64) * 4096,
            flags,
        );
    }

    // Flush TLB after mapping higher-half kernel
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) PML4_PHYS, options(nostack));
    }
    serial_str("[ABANTO-BIOS] Higher-half kernel mapped; building Limine handoff...\n");

    // Build Limine-compatible response structs in HHDM
    let hhdm_resp = alloc.alloc_bytes(LimineHhdmResp {
        revision: 0,
        offset: HHDM_BASE,
    });
    let hhdm_resp_va = HHDM_BASE + hhdm_resp as u64;

    let exec_resp = alloc.alloc_bytes(LimineExecAddrResp {
        revision: 0,
        physical_base: kernel_phys_base,
        virtual_base: virt_min,
    });
    let exec_resp_va = HHDM_BASE + exec_resp as u64;

    let rsdp_phys = find_acpi_rsdp().unwrap_or(0);
    let rsdp_resp_va = if rsdp_phys != 0 {
        let r = alloc.alloc_bytes(LimineRsdpResp {
            revision: 0,
            address: (HHDM_BASE + rsdp_phys) as *const u8,
        });
        HHDM_BASE + r as u64
    } else {
        0
    };

    let fb_resp_va = if vbe.phys_base != 0 && vbe.width > 0 {
        let fb = alloc.alloc_bytes(LimineFb {
            address: (HHDM_BASE + vbe.phys_base) as *mut u8,
            width: vbe.width as u64,
            height: vbe.height as u64,
            pitch: vbe.pitch as u64,
            bpp: vbe.bpp as u16,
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
        let fb_arr = alloc.alloc_bytes((HHDM_BASE + fb as u64) as *const LimineFb);
        let resp = alloc.alloc_bytes(LimineFbResp {
            revision: 0,
            framebuffer_count: 1,
            framebuffers: (HHDM_BASE + fb_arr as u64) as *const *const LimineFb,
        });
        HHDM_BASE + resp as u64
    } else {
        0
    };

    // Modules: abanto-os.aos & asutra-gui.aui
    let os_path = alloc.alloc_str(b"/boot/abanto-os.aos");
    let os_cmd = alloc.alloc_str(b"role=abanto-os tier=3,5 ext=aos");
    let os_file = alloc.alloc_bytes(LimineFile {
        revision: 0,
        address: (HHDM_BASE + OS_LOAD_PHYS) as *const u8,
        size: manifest.os_bytes,
        path: (HHDM_BASE + os_path as u64) as *const u8,
        cmdline: (HHDM_BASE + os_cmd as u64) as *const u8,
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

    let gui_path = alloc.alloc_str(b"/boot/asutra-gui.aui");
    let gui_cmd = alloc.alloc_str(b"role=asutra-gui tier=6 ext=aui");
    let gui_file = alloc.alloc_bytes(LimineFile {
        revision: 0,
        address: (HHDM_BASE + GUI_LOAD_PHYS) as *const u8,
        size: manifest.gui_bytes,
        path: (HHDM_BASE + gui_path as u64) as *const u8,
        cmdline: (HHDM_BASE + gui_cmd as u64) as *const u8,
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

    let mod_arr_phys = alloc.alloc_pages(1) as *mut *const LimineFile;
    let mut mod_cnt = 2usize;
    unsafe {
        *mod_arr_phys.add(0) = (HHDM_BASE + os_file as u64) as *const LimineFile;
        *mod_arr_phys.add(1) = (HHDM_BASE + gui_file as u64) as *const LimineFile;
    }

    if manifest.adm_v1_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://samples/audio.adm");
        let c = alloc.alloc_str(b"role=adm-catalog ext=adm");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ADM_V1_LOAD_PHYS) as *const u8,
            size: manifest.adm_v1_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    if manifest.adm_v2_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://samples/audio_v2.adm");
        let c = alloc.alloc_str(b"role=adm-catalog ext=adm");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ADM_V2_LOAD_PHYS) as *const u8,
            size: manifest.adm_v2_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    if manifest.aep_video_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://samples/videoplayer.aep");
        let c = alloc.alloc_str(b"role=aep-catalog ext=aep");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + AEP_VIDEO_LOAD_PHYS) as *const u8,
            size: manifest.aep_video_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    if manifest.aep_firefox_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://samples/firefox.aep");
        let c = alloc.alloc_str(b"role=aep-catalog ext=aep");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + AEP_FIREFOX_LOAD_PHYS) as *const u8,
            size: manifest.aep_firefox_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    if manifest.adm_abantofs_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://samples/abantofs.adm");
        let c = alloc.alloc_str(b"role=adm-catalog ext=adm");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ADM_ABANTOFS_LOAD_PHYS) as *const u8,
            size: manifest.adm_abantofs_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    if manifest.adm_abantofs_v25_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://updates/abantofs_v25.adm");
        let c = alloc.alloc_str(b"role=adm-catalog ext=adm");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ADM_ABANTOFS_V25_LOAD_PHYS) as *const u8,
            size: manifest.adm_abantofs_v25_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    if manifest.adm_ata_ahci_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://samples/ata_ahci.adm");
        let c = alloc.alloc_str(b"role=adm-catalog ext=adm");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ADM_ATA_AHCI_LOAD_PHYS) as *const u8,
            size: manifest.adm_ata_ahci_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    if manifest.adm_netstack_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://samples/netstack.adm");
        let c = alloc.alloc_str(b"role=adm-catalog ext=adm");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ADM_NETSTACK_LOAD_PHYS) as *const u8,
            size: manifest.adm_netstack_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    if manifest.adm_asutra_gpu_bytes > 0 {
        let p = alloc.alloc_str(b"abanto://samples/asutra_gpu.adm");
        let c = alloc.alloc_str(b"role=adm-catalog ext=adm");
        let f = alloc.alloc_bytes(LimineFile {
            revision: 0,
            address: (HHDM_BASE + ADM_ASUTRA_GPU_LOAD_PHYS) as *const u8,
            size: manifest.adm_asutra_gpu_bytes,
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
        unsafe { *mod_arr_phys.add(mod_cnt) = (HHDM_BASE + f as u64) as *const LimineFile };
        mod_cnt += 1;
    }

    let mod_resp = alloc.alloc_bytes(LimineModuleResp {
        revision: 0,
        module_count: mod_cnt as u64,
        modules: (HHDM_BASE + mod_arr_phys as u64) as *const *const LimineFile,
    });
    let mod_resp_va = HHDM_BASE + mod_resp as u64;

    // SMP wakeup via ACPI MADT
    let mut lapic_ids = [0u32; 64];
    let (lapic_base, cpu_count) = if rsdp_phys != 0 {
        discover_madt_lapics(rsdp_phys, &mut lapic_ids)
    } else {
        let bsp = unsafe { (core::ptr::read_volatile(0xFEE0_0020 as *const u32) >> 24) & 0xFF };
        lapic_ids[0] = bsp;
        (0xFEE0_0000, 1)
    };
    let smp_resp_va = wake_smp_cores(&mut alloc, lapic_base, &lapic_ids[..cpu_count]) as u64;

    // Allocate 64 KiB kernel stack & finalize Memmap after all bump allocations.
    // Reserve 1 MiB headroom so kernel's frame bitmap never overwrites memmap response structs.
    let kstack_phys = alloc.alloc_pages(16);
    let kstack_top_va = HHDM_BASE + kstack_phys + 16 * 4096;

    let reserved_end = (alloc.next_phys + 0x10_0000 + 0xFFFF) & !0xFFFF;
    let e820_count = unsafe { core::ptr::read_volatile(E820_COUNT_ADDR as *const u32) } as usize;
    let mm_ptrs = alloc.alloc_pages(1) as *mut *const LimineMemmapEntry;
    let mut mm_out = 0usize;

    for i in 0..e820_count.min(64) {
        let e = unsafe {
            core::ptr::read_unaligned((E820_ENTRIES_ADDR + i * size_of::<E820Entry>()) as *const E820Entry)
        };
        if e.length == 0 {
            continue;
        }
        if e.kind == 1 {
            let end = e.base.saturating_add(e.length);
            if end <= reserved_end {
                let ent = alloc.alloc_bytes(LimineMemmapEntry {
                    base: e.base,
                    length: e.length,
                    kind: 6, // MEMMAP_KERNEL_AND_MODULES
                });
                unsafe { *mm_ptrs.add(mm_out) = (HHDM_BASE + ent as u64) as *const LimineMemmapEntry };
                mm_out += 1;
            } else if e.base < reserved_end {
                let ent1 = alloc.alloc_bytes(LimineMemmapEntry {
                    base: e.base,
                    length: reserved_end - e.base,
                    kind: 6,
                });
                unsafe { *mm_ptrs.add(mm_out) = (HHDM_BASE + ent1 as u64) as *const LimineMemmapEntry };
                mm_out += 1;

                let ent2 = alloc.alloc_bytes(LimineMemmapEntry {
                    base: reserved_end,
                    length: end - reserved_end,
                    kind: 0, // MEMMAP_USABLE
                });
                unsafe { *mm_ptrs.add(mm_out) = (HHDM_BASE + ent2 as u64) as *const LimineMemmapEntry };
                mm_out += 1;
            } else {
                let ent = alloc.alloc_bytes(LimineMemmapEntry {
                    base: e.base,
                    length: e.length,
                    kind: 0,
                });
                unsafe { *mm_ptrs.add(mm_out) = (HHDM_BASE + ent as u64) as *const LimineMemmapEntry };
                mm_out += 1;
            }
        } else {
            let ent = alloc.alloc_bytes(LimineMemmapEntry {
                base: e.base,
                length: e.length,
                kind: 1, // MEMMAP_RESERVED
            });
            unsafe { *mm_ptrs.add(mm_out) = (HHDM_BASE + ent as u64) as *const LimineMemmapEntry };
            mm_out += 1;
        }
    }

    let mm_resp = alloc.alloc_bytes(LimineMemmapResp {
        revision: 0,
        entry_count: mm_out as u64,
        entries: (HHDM_BASE + mm_ptrs as u64) as *const *const LimineMemmapEntry,
    });
    let mm_resp_va = HHDM_BASE + mm_resp as u64;

    // Patch `.limine_requests` in loaded kernel virtual memory
    let scan_end = (virt_min + 64 * 1024).min(virt_max);
    let mut scan = virt_min;
    while scan + 48 <= scan_end {
        let w0 = unsafe { core::ptr::read_unaligned(scan as *const u64) };
        let w1 = unsafe { core::ptr::read_unaligned((scan + 8) as *const u64) };
        if w0 == 0xf956_2b2d_5c95_a6c8 && w1 == 0x6a7b_3849_4453_6bdc {
            unsafe { core::ptr::write_volatile((scan + 16) as *mut u64, 0) };
        } else if w0 == 0xc7b1_dd30_df4c_8b88 && w1 == 0x0a82_e883_a194_f07b {
            let id2 = unsafe { core::ptr::read_unaligned((scan + 16) as *const u64) };
            let resp_slot = (scan + 40) as *mut u64;
            let resp_va = match id2 {
                0x48dc_f1cb_8ad2_b852 => hhdm_resp_va,
                0x67cf_3d9d_378a_806f => mm_resp_va,
                0x9d58_27dc_a881_dd80 => fb_resp_va,
                0xc5e7_7b6b_397e_7b43 => rsdp_resp_va,
                0x3e7e_2797_02be_32af => mod_resp_va,
                0x71ba_7686_3a55_f48b => exec_resp_va,
                0x95a6_7b81_9a1b_857e => smp_resp_va,
                _ => 0,
            };
            if resp_va != 0 {
                unsafe { core::ptr::write_volatile(resp_slot, resp_va) };
            }
        }
        scan += 8;
    }

    serial_str("[ABANTO-BIOS] Handing off to abanto-kernel.akb @ ");
    serial_hex(entry_rip);
    serial_str(" rsp=");
    serial_hex(kstack_top_va);
    serial_str("\n");

    unsafe {
        core::arch::asm!(
            "cli",
            "mov rsp, {stk}",
            "and rsp, -16",
            "sub rsp, 8",
            "mov qword ptr [rsp], 0",
            "xor ebp, ebp",
            "jmp {entry}",
            stk = in(reg) kstack_top_va,
            entry = in(reg) entry_rip,
            options(noreturn)
        );
    }
}
