//! Bitmap Physical Frame Allocator initialized from UEFI/Limine Memory Map

use crate::boot::limine::{MemoryMapResponse, MEMMAP_USABLE};
use abanto_abi::PAGE_SIZE_4K;
use core::sync::atomic::{AtomicBool, Ordering};

static ALLOC_LOCK: AtomicBool = AtomicBool::new(false);

pub struct PhysicalFrameAllocator {
    hhdm_offset: u64,
    bitmap_virt: *mut u64,
    bitmap_words: usize,
    total_frames: usize,
    free_frames: usize,
    usable_ram_bytes: u64,
    next_hint_word: usize,
}

unsafe impl Send for PhysicalFrameAllocator {}

static mut GLOBAL_ALLOC: PhysicalFrameAllocator = PhysicalFrameAllocator {
    hhdm_offset: 0,
    bitmap_virt: core::ptr::null_mut(),
    bitmap_words: 0,
    total_frames: 0,
    free_frames: 0,
    usable_ram_bytes: 0,
    next_hint_word: 0,
};

#[inline(always)]
fn lock_acquire() {
    while ALLOC_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline(always)]
fn lock_release() {
    ALLOC_LOCK.store(false, Ordering::Release);
}

#[inline(always)]
pub const fn align_up_4k(addr: u64) -> u64 {
    (addr + (PAGE_SIZE_4K as u64 - 1)) & !(PAGE_SIZE_4K as u64 - 1)
}

#[inline(always)]
pub const fn align_down_4k(addr: u64) -> u64 {
    addr & !(PAGE_SIZE_4K as u64 - 1)
}

pub fn init_from_memmap(memmap: &MemoryMapResponse, hhdm_offset: u64) {
    let mut highest_usable_end: u64 = 0;
    let mut usable_bytes: u64 = 0;

    for entry in memmap.entries() {
        if entry.kind == MEMMAP_USABLE {
            usable_bytes = usable_bytes.saturating_add(entry.length);
            let end = entry.base.saturating_add(entry.length);
            if end > highest_usable_end {
                highest_usable_end = end;
            }
        }
    }

    // Cap physical tracking to 64 GiB if firmware reports sparse upper MMIO holes;
    // bitmap for 64 GiB = 16M frames = 2 MiB bitmap.
    let capped_end = highest_usable_end.min(64 * 1024 * 1024 * 1024);
    let total_frames = (capped_end as usize) / PAGE_SIZE_4K;
    let bitmap_bytes = (total_frames + 7) / 8;
    let bitmap_words = (bitmap_bytes + 7) / 8;
    let bitmap_alloc_bytes = align_up_4k((bitmap_words * 8) as u64);

    // Find a usable region >= 1 MiB large enough to store the bitmap.
    let mut bitmap_phys: u64 = 0;
    for entry in memmap.entries() {
        if entry.kind == MEMMAP_USABLE {
            let region_start = align_up_4k(entry.base.max(0x10_0000));
            let region_end = align_down_4k(entry.base.saturating_add(entry.length));
            if region_end > region_start && (region_end - region_start) >= bitmap_alloc_bytes {
                bitmap_phys = region_start;
                break;
            }
        }
    }

    assert!(bitmap_phys != 0, "No usable physical RAM for frame bitmap");

    let bitmap_virt = (hhdm_offset + bitmap_phys) as *mut u64;
    unsafe {
        // Mark all frames used (1 = allocated/reserved) initially.
        for i in 0..bitmap_words {
            core::ptr::write_volatile(bitmap_virt.add(i), u64::MAX);
        }

        let mut free_count = 0usize;
        for entry in memmap.entries() {
            if entry.kind == MEMMAP_USABLE {
                let start = align_up_4k(entry.base.max(0x10_0000));
                let end = align_down_4k(entry.base.saturating_add(entry.length)).min(capped_end);
                let mut addr = start;
                while addr < end {
                    let frame_idx = (addr as usize) / PAGE_SIZE_4K;
                    if frame_idx < total_frames {
                        let word = frame_idx / 64;
                        let bit = frame_idx % 64;
                        let cur = core::ptr::read_volatile(bitmap_virt.add(word));
                        if (cur & (1u64 << bit)) != 0 {
                            core::ptr::write_volatile(bitmap_virt.add(word), cur & !(1u64 << bit));
                            free_count += 1;
                        }
                    }
                    addr += PAGE_SIZE_4K as u64;
                }
            }
        }

        // Re-mark the bitmap's own frames as allocated.
        let mut b_addr = bitmap_phys;
        while b_addr < bitmap_phys + bitmap_alloc_bytes {
            let frame_idx = (b_addr as usize) / PAGE_SIZE_4K;
            if frame_idx < total_frames {
                let word = frame_idx / 64;
                let bit = frame_idx % 64;
                let cur = core::ptr::read_volatile(bitmap_virt.add(word));
                if (cur & (1u64 << bit)) == 0 {
                    core::ptr::write_volatile(bitmap_virt.add(word), cur | (1u64 << bit));
                    free_count = free_count.saturating_sub(1);
                }
            }
            b_addr += PAGE_SIZE_4K as u64;
        }

        GLOBAL_ALLOC = PhysicalFrameAllocator {
            hhdm_offset,
            bitmap_virt,
            bitmap_words,
            total_frames,
            free_frames: free_count,
            usable_ram_bytes: usable_bytes,
            next_hint_word: 0,
        };
    }
}

pub fn hhdm_offset() -> u64 {
    unsafe { GLOBAL_ALLOC.hhdm_offset }
}

pub fn usable_ram_bytes() -> u64 {
    unsafe { GLOBAL_ALLOC.usable_ram_bytes }
}

pub fn free_frame_count() -> usize {
    unsafe { GLOBAL_ALLOC.free_frames }
}

/// Allocates a single zeroed 4KiB physical frame and returns its physical address.
pub fn alloc_frame() -> Option<u64> {
    lock_acquire();
    let res = unsafe {
        let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
        let mut found: Option<u64> = None;
        for pass in 0..2 {
            let start = if pass == 0 { alloc.next_hint_word } else { 0 };
            let end = if pass == 0 { alloc.bitmap_words } else { alloc.next_hint_word };
            let mut w = start;
            while w < end {
                let val = core::ptr::read_volatile(alloc.bitmap_virt.add(w));
                if val != u64::MAX {
                    let bit = (!val).trailing_zeros() as usize;
                    let frame_idx = w * 64 + bit;
                    if frame_idx < alloc.total_frames {
                        core::ptr::write_volatile(alloc.bitmap_virt.add(w), val | (1u64 << bit));
                        alloc.free_frames = alloc.free_frames.saturating_sub(1);
                        alloc.next_hint_word = w;
                        let phys = (frame_idx * PAGE_SIZE_4K) as u64;
                        let virt = (alloc.hhdm_offset + phys) as *mut u8;
                        core::ptr::write_bytes(virt, 0, PAGE_SIZE_4K);
                        found = Some(phys);
                        break;
                    }
                }
                w += 1;
            }
            if found.is_some() {
                break;
            }
        }
        found
    };
    lock_release();
    res
}

/// Allocates `count` contiguous 4KiB physical frames (used for DMA queues and ring buffers).
pub fn alloc_contiguous_frames(count: usize) -> Option<u64> {
    if count == 0 {
        return None;
    }
    if count == 1 {
        return alloc_frame();
    }
    lock_acquire();
    let res = unsafe {
        let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut found_phys: Option<u64> = None;

        for idx in 256..alloc.total_frames {
            let w = idx / 64;
            let b = idx % 64;
            let word = core::ptr::read_volatile(alloc.bitmap_virt.add(w));
            if (word & (1u64 << b)) == 0 {
                if run_len == 0 {
                    run_start = idx;
                }
                run_len += 1;
                if run_len == count {
                    for mark in run_start..(run_start + count) {
                        let mw = mark / 64;
                        let mb = mark % 64;
                        let cur = core::ptr::read_volatile(alloc.bitmap_virt.add(mw));
                        core::ptr::write_volatile(alloc.bitmap_virt.add(mw), cur | (1u64 << mb));
                    }
                    alloc.free_frames = alloc.free_frames.saturating_sub(count);
                    let phys = (run_start * PAGE_SIZE_4K) as u64;
                    let virt = (alloc.hhdm_offset + phys) as *mut u8;
                    core::ptr::write_bytes(virt, 0, count * PAGE_SIZE_4K);
                    found_phys = Some(phys);
                    break;
                }
            } else {
                run_len = 0;
            }
        }
        found_phys
    };
    lock_release();
    res
}

/// Frees a 4KiB physical frame back to the bitmap allocator.
pub fn free_frame(phys: u64) {
    let frame_idx = (phys as usize) / PAGE_SIZE_4K;
    lock_acquire();
    unsafe {
        let alloc = &mut *core::ptr::addr_of_mut!(GLOBAL_ALLOC);
        if frame_idx >= 256 && frame_idx < alloc.total_frames {
            let word = frame_idx / 64;
            let bit = frame_idx % 64;
            let cur = core::ptr::read_volatile(alloc.bitmap_virt.add(word));
            if (cur & (1u64 << bit)) != 0 {
                core::ptr::write_volatile(alloc.bitmap_virt.add(word), cur & !(1u64 << bit));
                alloc.free_frames = alloc.free_frames.saturating_add(1);
                if word < alloc.next_hint_word {
                    alloc.next_hint_word = word;
                }
            }
        }
    }
    lock_release();
}

/// Validates that `[phys, phys + byte_size)` falls cleanly within tracked usable RAM bounds
/// above the reserved low 1 MiB region (used for AIMA zero-copy GDI buffer imports).
pub fn is_valid_ram_range(phys: u64, byte_size: u64) -> bool {
    if phys < 0x10_0000 || (phys & 0xFFF) != 0 || byte_size == 0 {
        return false;
    }
    let Some(end) = phys.checked_add(byte_size) else {
        return false;
    };
    let end_aligned = align_up_4k(end);
    let end_frame = (end_aligned as usize) / PAGE_SIZE_4K;
    let total = unsafe { GLOBAL_ALLOC.total_frames };
    end_frame > (phys as usize) / PAGE_SIZE_4K && end_frame <= total
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_4k_alignment_monotonic_and_idempotent() {
        let addr: u64 = kani::any();
        kani::assume(addr <= u64::MAX - PAGE_SIZE_4K as u64);
        let up = align_up_4k(addr);
        assert!(up >= addr);
        assert!((up & 0xFFF) == 0);
        assert_eq!(align_up_4k(up), up);
        let down = align_down_4k(addr);
        assert!(down <= addr);
        assert!((down & 0xFFF) == 0);
    }

    #[kani::proof]
    fn proof_bitmap_alloc_free_conservation_and_bounds() {
        let mut bitmap = [0u64; 4];
        let total_frames = 256usize;
        let frame_idx: usize = kani::any();
        kani::assume(frame_idx < total_frames);

        let word = frame_idx / 64;
        let bit = frame_idx % 64;
        assert!(word < bitmap.len());
        assert!(bit < 64);

        // Initial state: free
        assert!((bitmap[word] & (1u64 << bit)) == 0);
        // Allocate
        bitmap[word] |= 1u64 << bit;
        assert!((bitmap[word] & (1u64 << bit)) != 0);
        // Free
        bitmap[word] &= !(1u64 << bit);
        assert!((bitmap[word] & (1u64 << bit)) == 0);
    }
}
