//! x86_64 4-Level Paging (PML4 -> PDPT -> PD -> PT) with Per-Domain CR3 Isolation

use crate::mm::frame::{alloc_frame, hhdm_offset};

pub const FLAG_PRESENT: u64 = 1 << 0;
pub const FLAG_WRITABLE: u64 = 1 << 1;
pub const FLAG_USER: u64 = 1 << 2;
pub const FLAG_WRITE_THROUGH: u64 = 1 << 3;
pub const FLAG_CACHE_DISABLE: u64 = 1 << 4;
pub const FLAG_PAT: u64 = 1 << 7;
/// PAT index 4 (`PAT=1, PCD=0, PWT=0`) programmed to Write-Combining (`0x01`) by `init_pat_wc()`.
pub const FLAG_WRITE_COMBINING: u64 = FLAG_PAT;
pub const FLAG_BORROWED: u64 = 1 << 9;
pub const FLAG_NO_EXECUTE: u64 = 1 << 63;

const IA32_PAT_MSR: u32 = 0x277;
static PAT_WC_ACTIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Programs `IA32_PAT` entry PA4 (bits 39:32) to Write-Combining (`0x01`),
/// preserving all other reset default memory-type entries (PA0..PA3, PA5..PA7).
pub fn init_pat_wc() {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        let max_std = core::arch::x86_64::__cpuid(0x0000_0000).eax;
        if max_std >= 1 {
            let leaf1 = core::arch::x86_64::__cpuid(0x0000_0001);
            // CPUID.01H:EDX[16] indicates PAT MSR support.
            if (leaf1.edx & (1 << 16)) != 0 {
                let pat = crate::arch::cpu::rdmsr(IA32_PAT_MSR);
                let new_pat = (pat & !(0xFFu64 << 32)) | (0x01u64 << 32);
                crate::arch::cpu::wrmsr(IA32_PAT_MSR, new_pat);
                PAT_WC_ACTIVE.store(true, core::sync::atomic::Ordering::Release);
            }
        }
    }
}

/// Returns `FLAG_WRITE_COMBINING` if `IA32_PAT` WC entry PA4 is active, else `FLAG_WRITE_THROUGH`.
#[inline(always)]
pub fn write_combining_flags() -> u64 {
    if PAT_WC_ACTIVE.load(core::sync::atomic::Ordering::Acquire) {
        FLAG_WRITE_COMBINING
    } else {
        FLAG_WRITE_THROUGH
    }
}

const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[repr(C, align(4096))]
pub struct PageTable {
    pub entries: [u64; 512],
}

#[derive(Copy, Clone)]
pub struct AddressSpace {
    pub pml4_phys: u64,
}

#[inline(always)]
pub fn read_cr3() -> u64 {
    let mut cr3: u64 = 0;
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
    }
    cr3 & ADDR_MASK
}

#[inline(always)]
pub fn invlpg(vaddr: u64) {
    #[cfg(all(target_arch = "x86_64", not(kani)))]
    unsafe {
        core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
    }
    #[cfg(not(all(target_arch = "x86_64", not(kani))))]
    let _ = vaddr;
}

impl AddressSpace {
    pub fn kernel_active() -> Self {
        Self {
            pml4_phys: read_cr3(),
        }
    }

    /// Creates a new Ring-3 isolated PML4 cloning only the kernel's upper-half mappings (256..512).
    /// Lower-half user mappings (0..256) remain completely empty and isolated per domain.
    pub fn new_user_isolated() -> Option<Self> {
        let new_pml4_phys = alloc_frame()?;
        let active_pml4_phys = read_cr3();
        let hhdm = hhdm_offset();

        unsafe {
            let src = &*((hhdm + active_pml4_phys) as *const PageTable);
            let dst = &mut *((hhdm + new_pml4_phys) as *mut PageTable);
            for i in 0..256 {
                dst.entries[i] = 0;
            }
            for i in 256..512 {
                dst.entries[i] = src.entries[i];
            }
        }
        Some(Self {
            pml4_phys: new_pml4_phys,
        })
    }

    /// Maps a 4KiB virtual page to `phys` with specified x86_64 paging flags.
    pub fn map_4k(&self, virt: u64, phys: u64, flags: u64) -> Result<(), ()> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        let intermediate_flags = if (flags & FLAG_USER) != 0 {
            FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER
        } else {
            FLAG_PRESENT | FLAG_WRITABLE
        };

        unsafe {
            let pml4 = &mut *((hhdm + self.pml4_phys) as *mut PageTable);
            let pdpt_phys = Self::ensure_next_table(&mut pml4.entries[pml4_idx], intermediate_flags)?;
            let pdpt = &mut *((hhdm + pdpt_phys) as *mut PageTable);
            let pd_phys = Self::ensure_next_table(&mut pdpt.entries[pdpt_idx], intermediate_flags)?;
            let pd = &mut *((hhdm + pd_phys) as *mut PageTable);
            let pt_phys = Self::ensure_next_table(&mut pd.entries[pd_idx], intermediate_flags)?;
            let pt = &mut *((hhdm + pt_phys) as *mut PageTable);
            let leaf_phys = if (flags & FLAG_USER) != 0 && (flags & FLAG_CACHE_DISABLE) == 0 {
                crate::proc::enclave_protect_phys_page(phys & ADDR_MASK)
            } else {
                phys & ADDR_MASK
            };
            pt.entries[pt_idx] = leaf_phys | flags | FLAG_PRESENT;
        }
        if self.pml4_phys == read_cr3() {
            invlpg(virt);
        }
        Ok(())
    }

    unsafe fn ensure_next_table(entry: &mut u64, flags: u64) -> Result<u64, ()> {
        if (*entry & FLAG_PRESENT) != 0 {
            if (flags & FLAG_USER) != 0 {
                *entry |= FLAG_USER | FLAG_WRITABLE;
            }
            return Ok(*entry & ADDR_MASK);
        }
        let frame = alloc_frame().ok_or(())?;
        *entry = (frame & ADDR_MASK) | flags | FLAG_PRESENT;
        Ok(frame)
    }

    /// Translates a virtual address inside this address space to its mapped physical address.
    pub fn translate(&self, virt: u64) -> Option<u64> {
        let hhdm = hhdm_offset();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            let e4 = pml4.entries[pml4_idx];
            if (e4 & FLAG_PRESENT) == 0 {
                return None;
            }
            let pdpt = &*((hhdm + (e4 & ADDR_MASK)) as *const PageTable);
            let e3 = pdpt.entries[pdpt_idx];
            if (e3 & FLAG_PRESENT) == 0 {
                return None;
            }
            if (e3 & (1 << 7)) != 0 {
                return Some((e3 & 0x000F_FFFF_C000_0000) | (virt & 0x3FFF_FFFF));
            }
            let pd = &*((hhdm + (e3 & ADDR_MASK)) as *const PageTable);
            let e2 = pd.entries[pd_idx];
            if (e2 & FLAG_PRESENT) == 0 {
                return None;
            }
            if (e2 & (1 << 7)) != 0 {
                return Some((e2 & 0x000F_FFFF_FFE0_0000) | (virt & 0x1F_FFFF));
            }
            let pt = &*((hhdm + (e2 & ADDR_MASK)) as *const PageTable);
            let e1 = pt.entries[pt_idx];
            if (e1 & FLAG_PRESENT) == 0 {
                return None;
            }
            let sev_mask = crate::proc::enclave_sev_mask();
            Some(((e1 & ADDR_MASK) & !sev_mask) | (virt & 0xFFF))
        }
    }

    /// Reclaims all non-MMIO physical leaf frames, intermediate page tables,
    /// and the PML4 frame itself for the lower canonical half (PML4 entries `0..256`).
    pub fn free_user_address_space(&self) {
        if self.pml4_phys == 0 {
            return;
        }
        let hhdm = hhdm_offset();
        unsafe {
            let pml4 = &*((hhdm + self.pml4_phys) as *const PageTable);
            for i4 in 0..256 {
                let e4 = pml4.entries[i4];
                if (e4 & FLAG_PRESENT) == 0 {
                    continue;
                }
                let pdpt_phys = e4 & ADDR_MASK;
                let pdpt = &*((hhdm + pdpt_phys) as *const PageTable);
                for i3 in 0..512 {
                    let e3 = pdpt.entries[i3];
                    if (e3 & FLAG_PRESENT) == 0 || (e3 & (1 << 7)) != 0 {
                        continue;
                    }
                    let pd_phys = e3 & ADDR_MASK;
                    let pd = &*((hhdm + pd_phys) as *const PageTable);
                    for i2 in 0..512 {
                        let e2 = pd.entries[i2];
                        if (e2 & FLAG_PRESENT) == 0 || (e2 & (1 << 7)) != 0 {
                            continue;
                        }
                        let pt_phys = e2 & ADDR_MASK;
                        let pt = &*((hhdm + pt_phys) as *const PageTable);
                        for i1 in 0..512 {
                            let e1 = pt.entries[i1];
                            if (e1 & FLAG_PRESENT) != 0
                                && (e1 & (FLAG_CACHE_DISABLE | FLAG_BORROWED)) == 0
                            {
                                let sev_mask = crate::proc::enclave_sev_mask();
                                crate::mm::frame::free_frame((e1 & ADDR_MASK) & !sev_mask);
                            }
                        }
                        crate::mm::frame::free_frame(pt_phys);
                    }
                    crate::mm::frame::free_frame(pd_phys);
                }
                crate::mm::frame::free_frame(pdpt_phys);
            }
        }
        crate::mm::frame::free_frame(self.pml4_phys);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_4level_page_indices_strictly_bounded() {
        let virt: u64 = kani::any();
        let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
        let pdpt_idx = ((virt >> 30) & 0x1FF) as usize;
        let pd_idx = ((virt >> 21) & 0x1FF) as usize;
        let pt_idx = ((virt >> 12) & 0x1FF) as usize;

        assert!(pml4_idx < 512);
        assert!(pdpt_idx < 512);
        assert!(pd_idx < 512);
        assert!(pt_idx < 512);
    }

    #[kani::proof]
    fn proof_ring3_canonical_never_touches_kernel_pml4_entries() {
        let user_virt: u64 = kani::any();
        kani::assume(user_virt < 0x0000_8000_0000_0000);
        let pml4_idx = ((user_virt >> 39) & 0x1FF) as usize;
        assert!(pml4_idx < 256);
    }

    #[kani::proof]
    fn proof_pte_phys_addr_mask_preserves_4k_frame() {
        let phys: u64 = kani::any();
        kani::assume((phys & 0xFFF) == 0);
        kani::assume(phys <= 0x000F_FFFF_FFFF_F000);
        let flags: u64 = FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER;
        let entry = (phys & ADDR_MASK) | flags;
        assert_eq!(entry & ADDR_MASK, phys);
        assert!((entry & FLAG_PRESENT) != 0);
    }
}
