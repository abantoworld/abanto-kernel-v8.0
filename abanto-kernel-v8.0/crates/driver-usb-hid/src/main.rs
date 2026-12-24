//! ABANTO USB 3.0 xHCI HID Driver Module (`usb_xhci_hid.adm`, module_id = 214)
//!
//! 100% `#![no_std]` independent `.adm` driver (`ADM8`) binding PCI `0C:03:30` (xHCI) with:
//! - BIOS/OS `USBLEGSUP` handoff, controller halt/reset, DCBAA, Command/Event rings
//! - Root Hub port enumeration, Enable Slot, Address Device, Configuration & Report Descriptor probe
//! - Boot Protocol (`SET_PROTOCOL(0)`) for relative mice & keyboards, Report Protocol for absolute tablets
//! - Dual decoding:
//!   1. Relative USB Mouse (`buttons`, signed `i8` `dx`/`dy`/`wheel`)
//!   2. Absolute USB Tablet (`qemu-xhci`/`usb-tablet`, 16-bit LE `0..=32767` scaled to screen size)
//!   3. Boot USB Keyboard (`KeyPress`/`KeyRelease` with ASCII translation)

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use abanto_abi::capability::{CapabilityKind, CapabilityRights};
use abanto_abi::input_ring::{AsutraInputEvent, InputEventKind, INPUT_FLAG_ABSOLUTE};
use abanto_abi::module_lifecycle::{DriverContext, PushInputEventFn, ADM_DMA_VA};
use abanto_abi::syscall::{sys_console_write, sys_exit};
use abanto_abi::ABANTO_ABI_MAGIC;
use core::panic::PanicInfo;
use core::sync::atomic::{fence, Ordering};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys_exit(-1i64 as u64);
}

type AdmFn = extern "C" fn(*mut DriverContext) -> i64;

#[used]
#[link_section = ".adm_exports"]
static ADM_EXPORTS: [AdmFn; 2] = [module_init, module_unload];

const TRB_TYPE_NORMAL: u32 = 1;
const TRB_TYPE_SETUP: u32 = 2;
const TRB_TYPE_DATA: u32 = 3;
const TRB_TYPE_STATUS: u32 = 4;
const TRB_TYPE_LINK: u32 = 6;
const TRB_TYPE_ENABLE_SLOT: u32 = 9;
const TRB_TYPE_ADDRESS_DEVICE: u32 = 11;
const TRB_TYPE_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_TYPE_TRANSFER_EVENT: u32 = 32;
const TRB_TYPE_COMMAND_COMPLETION: u32 = 33;

const RING_TRBS: usize = 64;
const MAX_HID_DEVICES: usize = 4;

// Non-overlapping offsets inside the 48 KiB contiguous DMA window (ADM_DMA_VA / ctx.dma_phys).
const DMA_TOTAL_BYTES: usize = 12 * 4096;
const OFF_DCBAA: usize = 0x0000;
const OFF_CMD_RING: usize = 0x1000;
const OFF_EV_RING: usize = 0x2000;
const OFF_ERST: usize = 0x3000;
const OFF_INPUT_CTX: usize = 0x3100; // up to 33 * 64B = 0x0840 bytes
const OFF_CTRL_BUF: usize = 0x3A00; // 1024B control data buffer
const OFF_DEV_CTX_BASE: usize = 0x4000; // 4 * 0x0800
const OFF_EP0_RING_BASE: usize = 0x6000; // 4 * 0x0800
const OFF_INT_RING_BASE: usize = 0x8000; // 4 * 0x0800
const OFF_REPORT_BUF_BASE: usize = 0xA000; // 4 * 0x0100
const DEV_CTX_STRIDE: usize = 0x0800;
const TR_RING_STRIDE: usize = 0x0800;
const REPORT_BUF_STRIDE: usize = 0x0100;

#[repr(C, align(16))]
#[derive(Copy, Clone)]
struct XhciTrb {
    param: u64,
    status: u32,
    control: u32,
}

impl XhciTrb {
    const ZERO: Self = Self {
        param: 0,
        status: 0,
        control: 0,
    };

    #[inline]
    const fn trb_type(&self) -> u32 {
        (self.control >> 10) & 0x3F
    }

    #[inline]
    const fn cycle(&self) -> bool {
        (self.control & 1) != 0
    }
}

#[repr(C, align(64))]
#[derive(Copy, Clone)]
struct ErstEntry {
    ring_segment_base: u64,
    ring_segment_size: u32,
    _rsvd: u32,
}

#[repr(u8)]
#[derive(Copy, Clone, Eq, PartialEq)]
enum HidKind {
    None = 0,
    Keyboard = 1,
    RelativeMouse = 2,
    AbsoluteTablet = 3,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct HidEndpoint {
    active: bool,
    kind: HidKind,
    slot_id: u8,
    dci: u8,
    ep_num: u8,
    iface_num: u8,
    boot_subclass: bool,
    has_wheel: bool,
    report_id_prefix: bool,
    mps: u16,
    interval: u8,
    abs_min_x: i32,
    abs_max_x: i32,
    abs_min_y: i32,
    abs_max_y: i32,
    tr_phys: u64,
    tr_virt: u64,
    tr_enq: usize,
    tr_cycle: u32,
    rpt_phys: u64,
    rpt_virt: u64,
    prev_keys: [u8; 6],
    prev_mods: u8,
    prev_buttons: u8,
    last_abs_x: i16,
    last_abs_y: i16,
}

impl HidEndpoint {
    const EMPTY: Self = Self {
        active: false,
        kind: HidKind::None,
        slot_id: 0,
        dci: 0,
        ep_num: 0,
        iface_num: 0,
        boot_subclass: false,
        has_wheel: false,
        report_id_prefix: false,
        mps: 8,
        interval: 10,
        abs_min_x: 0,
        abs_max_x: 32767,
        abs_min_y: 0,
        abs_max_y: 32767,
        tr_phys: 0,
        tr_virt: 0,
        tr_enq: 0,
        tr_cycle: 1,
        rpt_phys: 0,
        rpt_virt: 0,
        prev_keys: [0; 6],
        prev_mods: 0,
        prev_buttons: 0,
        last_abs_x: 0,
        last_abs_y: 0,
    };
}

#[derive(Copy, Clone)]
struct ParsedHidIface {
    iface_num: u8,
    subclass: u8,
    protocol: u8,
    ep_addr: u8,
    mps: u16,
    interval: u8,
    report_desc_len: u16,
}

impl ParsedHidIface {
    const EMPTY: Self = Self {
        iface_num: 0,
        subclass: 0,
        protocol: 0,
        ep_addr: 0,
        mps: 8,
        interval: 10,
        report_desc_len: 0,
    };
}

#[derive(Copy, Clone)]
struct ReportProfile {
    kind: HidKind,
    has_wheel: bool,
    report_id_prefix: bool,
    abs_min_x: i32,
    abs_max_x: i32,
    abs_min_y: i32,
    abs_max_y: i32,
}

struct UsbXhciState {
    initialized: bool,
    mmio_virt: u64,
    op_virt: u64,
    rt_virt: u64,
    db_virt: u64,
    dma_virt: u64,
    dma_phys: u64,
    max_slots: u8,
    max_ports: u8,
    context_size: usize,
    cmd_enq: usize,
    cmd_cycle: u32,
    ev_deq: usize,
    ev_cycle: u32,
    screen_width: u32,
    screen_height: u32,
    console_cap: u64,
    push_fn: Option<PushInputEventFn>,
    devices: [HidEndpoint; MAX_HID_DEVICES],
    dev_count: usize,
}

static mut XHCI_STATE: UsbXhciState = UsbXhciState {
    initialized: false,
    mmio_virt: 0,
    op_virt: 0,
    rt_virt: 0,
    db_virt: 0,
    dma_virt: ADM_DMA_VA,
    dma_phys: 0,
    max_slots: 0,
    max_ports: 0,
    context_size: 32,
    cmd_enq: 0,
    cmd_cycle: 1,
    ev_deq: 0,
    ev_cycle: 1,
    screen_width: 1280,
    screen_height: 800,
    console_cap: 0,
    push_fn: None,
    devices: [HidEndpoint::EMPTY; MAX_HID_DEVICES],
    dev_count: 0,
};

#[inline]
fn pause_hint() {
    unsafe {
        core::arch::asm!("pause", options(nomem, nostack, preserves_flags));
    }
}

#[inline]
fn log(console_cap: u64, msg: &[u8]) {
    if console_cap != 0 {
        let _ = sys_console_write(console_cap, msg);
    }
}

fn push_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    for &b in src {
        if *pos < buf.len() {
            buf[*pos] = b;
            *pos += 1;
        }
    }
}

fn push_u8_dec(buf: &mut [u8], pos: &mut usize, val: u8) {
    if val >= 100 && *pos < buf.len() {
        buf[*pos] = b'0' + (val / 100);
        *pos += 1;
    }
    if val >= 10 && *pos < buf.len() {
        buf[*pos] = b'0' + ((val / 10) % 10);
        *pos += 1;
    }
    if *pos < buf.len() {
        buf[*pos] = b'0' + (val % 10);
        *pos += 1;
    }
}

impl UsbXhciState {
    #[inline]
    unsafe fn cap_read32(&self, offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.mmio_virt + offset as u64) as *const u32) }
    }

    #[inline]
    unsafe fn op_read32(&self, offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.op_virt + offset as u64) as *const u32) }
    }

    #[inline]
    unsafe fn op_write32(&self, offset: usize, val: u32) {
        unsafe { core::ptr::write_volatile((self.op_virt + offset as u64) as *mut u32, val) };
    }

    #[inline]
    unsafe fn op_write64(&self, offset: usize, val: u64) {
        unsafe {
            self.op_write32(offset, val as u32);
            self.op_write32(offset + 4, (val >> 32) as u32);
        }
    }

    #[inline]
    unsafe fn rt_read32(&self, offset: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.rt_virt + offset as u64) as *const u32) }
    }

    #[inline]
    unsafe fn rt_write32(&self, offset: usize, val: u32) {
        unsafe { core::ptr::write_volatile((self.rt_virt + offset as u64) as *mut u32, val) };
    }

    #[inline]
    unsafe fn rt_write64(&self, offset: usize, val: u64) {
        unsafe {
            self.rt_write32(offset, val as u32);
            self.rt_write32(offset + 4, (val >> 32) as u32);
        }
    }

    #[inline]
    unsafe fn db_write32(&self, slot: u8, val: u32) {
        unsafe {
            core::ptr::write_volatile((self.db_virt + (slot as u64) * 4) as *mut u32, val);
        }
    }

    #[inline]
    fn dma_v(&self, offset: usize) -> u64 {
        self.dma_virt + offset as u64
    }

    #[inline]
    fn dma_p(&self, offset: usize) -> u64 {
        self.dma_phys + offset as u64
    }

    fn perform_bios_handoff(&self, hcc1: u32) {
        let xecp_dwords = (hcc1 >> 16) & 0xFFFF;
        if xecp_dwords == 0 {
            return;
        }
        let mut offset = (xecp_dwords as usize) * 4;
        for _ in 0..16 {
            if offset + 8 > 8 * 4096 {
                break;
            }
            let reg = unsafe { self.cap_read32(offset) };
            let cap_id = reg & 0xFF;
            if cap_id == 1 {
                unsafe {
                    core::ptr::write_volatile(
                        (self.mmio_virt + offset as u64) as *mut u32,
                        reg | (1 << 24),
                    );
                }
                for _ in 0..50_000 {
                    let cur = unsafe { self.cap_read32(offset) };
                    if (cur & (1 << 16)) == 0 {
                        break;
                    }
                    pause_hint();
                }
                break;
            }
            let next = (reg >> 8) & 0xFF;
            if next == 0 {
                break;
            }
            offset += (next as usize) * 4;
        }
    }

    unsafe fn init_controller(&mut self) -> bool {
        unsafe {
            core::ptr::write_bytes(self.dma_virt as *mut u8, 0, DMA_TOTAL_BYTES);

            let cap_len = (self.cap_read32(0x00) & 0xFF) as usize;
            let hcs1 = self.cap_read32(0x04);
            let hcc1 = self.cap_read32(0x10);
            let dboff = (self.cap_read32(0x14) & !0x3) as usize;
            let rtsoff = (self.cap_read32(0x18) & !0x1F) as usize;

            self.op_virt = self.mmio_virt + cap_len as u64;
            self.db_virt = self.mmio_virt + dboff as u64;
            self.rt_virt = self.mmio_virt + rtsoff as u64;
            self.max_slots = (hcs1 & 0xFF) as u8;
            self.max_ports = ((hcs1 >> 24) & 0xFF) as u8;
            self.context_size = if (hcc1 & (1 << 2)) != 0 { 64 } else { 32 };

            if self.max_slots == 0 || self.max_ports == 0 {
                return false;
            }

            self.perform_bios_handoff(hcc1);

            // Halt controller (USBCMD.RS = 0)
            let cmd = self.op_read32(0x00);
            self.op_write32(0x00, cmd & !1);
            for _ in 0..200_000 {
                if (self.op_read32(0x04) & 1) != 0 {
                    break;
                }
                pause_hint();
            }

            // Reset controller (USBCMD.HCRST = 1)
            self.op_write32(0x00, 1 << 1);
            for _ in 0..500_000 {
                if (self.op_read32(0x00) & (1 << 1)) == 0
                    && (self.op_read32(0x04) & (1 << 11)) == 0
                {
                    break;
                }
                pause_hint();
            }
            if (self.op_read32(0x04) & (1 << 11)) != 0 {
                return false;
            }

            // MaxSlotsEn & DCBAAP
            self.op_write32(0x38, self.max_slots as u32);
            self.op_write64(0x30, self.dma_p(OFF_DCBAA));

            // Command Ring with Link TRB
            let cmd_ring_virt = self.dma_v(OFF_CMD_RING) as *mut XhciTrb;
            let cmd_ring_phys = self.dma_p(OFF_CMD_RING);
            core::ptr::write_volatile(
                cmd_ring_virt.add(RING_TRBS - 1),
                XhciTrb {
                    param: cmd_ring_phys,
                    status: 0,
                    control: (TRB_TYPE_LINK << 10) | (1 << 1) | 1,
                },
            );
            self.op_write64(0x18, cmd_ring_phys | 1);
            self.cmd_enq = 0;
            self.cmd_cycle = 1;

            // Event Ring & ERST
            let ev_ring_phys = self.dma_p(OFF_EV_RING);
            let erst_phys = self.dma_p(OFF_ERST);
            let erst_virt = self.dma_v(OFF_ERST) as *mut ErstEntry;
            core::ptr::write_volatile(
                erst_virt,
                ErstEntry {
                    ring_segment_base: ev_ring_phys,
                    ring_segment_size: RING_TRBS as u32,
                    _rsvd: 0,
                },
            );
            self.rt_write32(0x28, 1); // ERSTSZ = 1
            self.rt_write64(0x38, ev_ring_phys | (1 << 3)); // ERDP
            self.rt_write64(0x30, erst_phys); // ERSTBA
            let iman = self.rt_read32(0x20);
            self.rt_write32(0x20, iman | 0x2);
            self.ev_deq = 0;
            self.ev_cycle = 1;

            // Start controller (USBCMD.RS = 1)
            self.op_write32(0x00, self.op_read32(0x00) | 1);
            for _ in 0..200_000 {
                if (self.op_read32(0x04) & 1) == 0 {
                    break;
                }
                pause_hint();
            }

            true
        }
    }

    fn send_command(&mut self, trb: XhciTrb) -> Option<XhciTrb> {
        let mut t = trb;
        t.control = (t.control & !1) | (self.cmd_cycle & 1);
        let cmd_ring = self.dma_v(OFF_CMD_RING) as *mut XhciTrb;
        unsafe {
            core::ptr::write_volatile(cmd_ring.add(self.cmd_enq), t);
            fence(Ordering::Release);
            self.db_write32(0, 0);
        }
        self.cmd_enq += 1;
        if self.cmd_enq >= RING_TRBS - 1 {
            let link = unsafe { core::ptr::read_volatile(cmd_ring.add(RING_TRBS - 1)) };
            unsafe {
                core::ptr::write_volatile(
                    cmd_ring.add(RING_TRBS - 1),
                    XhciTrb {
                        control: (link.control & !1) | (self.cmd_cycle & 1),
                        ..link
                    },
                );
            }
            self.cmd_enq = 0;
            self.cmd_cycle ^= 1;
        }

        for _ in 0..500_000 {
            if let Some(ev) = self.pop_event() {
                if ev.trb_type() == TRB_TYPE_COMMAND_COMPLETION {
                    let cc = (ev.status >> 24) & 0xFF;
                    if cc == 1 {
                        return Some(ev);
                    }
                    return None;
                }
            }
            pause_hint();
        }
        None
    }

    fn pop_event(&mut self) -> Option<XhciTrb> {
        let ev_ring = self.dma_v(OFF_EV_RING) as *const XhciTrb;
        let ev = unsafe { core::ptr::read_volatile(ev_ring.add(self.ev_deq)) };
        if ev.cycle() != (self.ev_cycle != 0) {
            return None;
        }
        self.ev_deq += 1;
        if self.ev_deq >= RING_TRBS {
            self.ev_deq = 0;
            self.ev_cycle ^= 1;
        }
        let next_phys = self.dma_p(OFF_EV_RING) + (self.ev_deq * core::mem::size_of::<XhciTrb>()) as u64;
        unsafe {
            self.rt_write64(0x38, next_phys | (1 << 3));
        }
        Some(ev)
    }

    fn push_trb(tr_virt: u64, tr_phys: u64, enq: &mut usize, cycle: &mut u32, mut trb: XhciTrb) {
        let ring = tr_virt as *mut XhciTrb;
        if *enq >= RING_TRBS - 1 {
            unsafe {
                core::ptr::write_volatile(
                    ring.add(RING_TRBS - 1),
                    XhciTrb {
                        param: tr_phys,
                        status: 0,
                        control: (TRB_TYPE_LINK << 10) | (1 << 1) | (*cycle & 1),
                    },
                );
            }
            *enq = 0;
            *cycle ^= 1;
        }
        trb.control = (trb.control & !1) | (*cycle & 1);
        unsafe {
            core::ptr::write_volatile(ring.add(*enq), trb);
        }
        *enq += 1;
    }

    fn ep0_control_transfer(
        &mut self,
        slot_id: u8,
        tr_virt: u64,
        tr_phys: u64,
        enq: &mut usize,
        cycle: &mut u32,
        setup_pkt: u64,
        data_phys: u64,
        data_len: u16,
        dir_in: bool,
    ) -> bool {
        let trt: u32 = if data_len == 0 {
            0
        } else if dir_in {
            3
        } else {
            2
        };
        Self::push_trb(
            tr_virt,
            tr_phys,
            enq,
            cycle,
            XhciTrb {
                param: setup_pkt,
                status: 8,
                control: (TRB_TYPE_SETUP << 10) | (1 << 6) | (trt << 16), // IDT = 1
            },
        );
        if data_len > 0 {
            let dir_bit = if dir_in { 1u32 << 16 } else { 0 };
            Self::push_trb(
                tr_virt,
                tr_phys,
                enq,
                cycle,
                XhciTrb {
                    param: data_phys,
                    status: data_len as u32,
                    control: (TRB_TYPE_DATA << 10) | dir_bit,
                },
            );
        }
        let status_dir = if data_len > 0 && dir_in { 0 } else { 1u32 << 16 };
        Self::push_trb(
            tr_virt,
            tr_phys,
            enq,
            cycle,
            XhciTrb {
                param: 0,
                status: 0,
                control: (TRB_TYPE_STATUS << 10) | status_dir | (1 << 5), // IOC = 1
            },
        );
        fence(Ordering::Release);
        unsafe { self.db_write32(slot_id, 1) }; // EP0 DCI = 1

        for _ in 0..400_000 {
            if let Some(ev) = self.pop_event() {
                if ev.trb_type() == TRB_TYPE_TRANSFER_EVENT {
                    let cc = (ev.status >> 24) & 0xFF;
                    return cc == 1 || cc == 13; // Success or Short Packet
                }
            }
            pause_hint();
        }
        false
    }

    fn probe_root_ports(&mut self) {
        let port_limit = self.max_ports.min(16);
        for port in 0..port_limit {
            if self.dev_count >= MAX_HID_DEVICES {
                break;
            }
            let port_off = 0x400 + (port as usize) * 0x10;
            let portsc = unsafe { self.op_read32(port_off) };
            if (portsc & 1) == 0 {
                continue; // No device connected
            }

            // Issue Port Reset
            unsafe {
                let clr_rw1c = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20) | (1 << 21) | (1 << 22);
                self.op_write32(port_off, (portsc & !clr_rw1c) | (1 << 4));
            }
            let mut enabled = false;
            let mut speed = 0u32;
            for _ in 0..300_000 {
                let st = unsafe { self.op_read32(port_off) };
                if (st & (1 << 21)) != 0 || (st & (1 << 1)) != 0 {
                    unsafe {
                        self.op_write32(port_off, (st & !(1 << 4)) | (1 << 21));
                    }
                    if (st & (1 << 1)) != 0 {
                        enabled = true;
                        speed = (st >> 10) & 0xF;
                    }
                    break;
                }
                pause_hint();
            }
            if !enabled {
                continue;
            }

            // 1. Enable Slot
            let Some(ev) = self.send_command(XhciTrb {
                param: 0,
                status: 0,
                control: TRB_TYPE_ENABLE_SLOT << 10,
            }) else {
                continue;
            };
            let slot_id = ((ev.control >> 24) & 0xFF) as u8;
            if slot_id == 0 {
                continue;
            }

            let idx = self.dev_count;
            let dev_ctx_off = OFF_DEV_CTX_BASE + idx * DEV_CTX_STRIDE;
            let ep0_off = OFF_EP0_RING_BASE + idx * TR_RING_STRIDE;
            let int_off = OFF_INT_RING_BASE + idx * TR_RING_STRIDE;
            let rpt_off = OFF_REPORT_BUF_BASE + idx * REPORT_BUF_STRIDE;

            let dev_ctx_phys = self.dma_p(dev_ctx_off);
            let ep0_phys = self.dma_p(ep0_off);
            let ep0_virt = self.dma_v(ep0_off);
            let int_phys = self.dma_p(int_off);
            let int_virt = self.dma_v(int_off);
            let rpt_phys = self.dma_p(rpt_off);
            let rpt_virt = self.dma_v(rpt_off);

            unsafe {
                core::ptr::write_bytes(self.dma_v(dev_ctx_off) as *mut u8, 0, DEV_CTX_STRIDE);
                core::ptr::write_bytes(ep0_virt as *mut u8, 0, TR_RING_STRIDE);
                core::ptr::write_bytes(int_virt as *mut u8, 0, TR_RING_STRIDE);
                core::ptr::write_bytes(rpt_virt as *mut u8, 0, REPORT_BUF_STRIDE);
                let dcbaa = self.dma_v(OFF_DCBAA) as *mut u64;
                core::ptr::write_volatile(dcbaa.add(slot_id as usize), dev_ctx_phys);
            }

            // 2. Address Device (Input Context)
            let csz = self.context_size;
            let in_ctx_virt = self.dma_v(OFF_INPUT_CTX);
            let in_ctx_phys = self.dma_p(OFF_INPUT_CTX);
            unsafe {
                core::ptr::write_bytes(in_ctx_virt as *mut u8, 0, 33 * csz);
                let icc = in_ctx_virt as *mut u32;
                core::ptr::write_volatile(icc.add(1), 0x3); // Add Slot (0) + EP0 (1)

                let slot_ctx = (in_ctx_virt + csz as u64) as *mut u32;
                core::ptr::write_volatile(slot_ctx.add(0), (1u32 << 27) | ((speed & 0xF) << 20));
                core::ptr::write_volatile(slot_ctx.add(1), ((port + 1) as u32) << 16);

                let ep0_mps: u32 = match speed {
                    2 => 8,   // Low Speed
                    4 => 512, // SuperSpeed
                    _ => 64,  // Full / High Speed
                };
                let ep0_ctx = (in_ctx_virt + (2 * csz) as u64) as *mut u32;
                core::ptr::write_volatile(
                    ep0_ctx.add(1),
                    (3u32 << 1) | (4u32 << 3) | (ep0_mps << 16), // CErr=3, Control Bidir
                );
                let dq = (ep0_phys | 1) as u64;
                core::ptr::write_volatile(ep0_ctx.add(2), dq as u32);
                core::ptr::write_volatile(ep0_ctx.add(3), (dq >> 32) as u32);
                core::ptr::write_volatile(ep0_ctx.add(4), 8);
            }

            if self
                .send_command(XhciTrb {
                    param: in_ctx_phys,
                    status: 0,
                    control: (TRB_TYPE_ADDRESS_DEVICE << 10) | ((slot_id as u32) << 24),
                })
                .is_none()
            {
                continue;
            }

            let mut ep0_enq = 0usize;
            let mut ep0_cycle = 1u32;

            // 3. Read Configuration Descriptor (9-byte header then full up to 512B)
            let ctrl_virt = self.dma_v(OFF_CTRL_BUF);
            let ctrl_phys = self.dma_p(OFF_CTRL_BUF);
            unsafe { core::ptr::write_bytes(ctrl_virt as *mut u8, 0, 512) };
            let setup_cfg_hdr = u64::from_le_bytes([0x80, 0x06, 0x00, 0x02, 0x00, 0x00, 9, 0]);
            if !self.ep0_control_transfer(
                slot_id,
                ep0_virt,
                ep0_phys,
                &mut ep0_enq,
                &mut ep0_cycle,
                setup_cfg_hdr,
                ctrl_phys,
                9,
                true,
            ) {
                continue;
            }
            let total_len = unsafe {
                let lo = core::ptr::read_volatile((ctrl_virt + 2) as *const u8) as u16;
                let hi = core::ptr::read_volatile((ctrl_virt + 3) as *const u8) as u16;
                (lo | (hi << 8)).clamp(9, 512)
            };
            let setup_cfg_full = u64::from_le_bytes([
                0x80,
                0x06,
                0x00,
                0x02,
                0x00,
                0x00,
                (total_len & 0xFF) as u8,
                (total_len >> 8) as u8,
            ]);
            if !self.ep0_control_transfer(
                slot_id,
                ep0_virt,
                ep0_phys,
                &mut ep0_enq,
                &mut ep0_cycle,
                setup_cfg_full,
                ctrl_phys,
                total_len,
                true,
            ) {
                continue;
            }

            let cfg_slice = unsafe {
                core::slice::from_raw_parts(ctrl_virt as *const u8, total_len as usize)
            };
            let Some(iface) = parse_hid_interface(cfg_slice) else {
                continue;
            };

            // 4. SET_CONFIGURATION(1)
            let setup_set_cfg = u64::from_le_bytes([0x00, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]);
            let _ = self.ep0_control_transfer(
                slot_id,
                ep0_virt,
                ep0_phys,
                &mut ep0_enq,
                &mut ep0_cycle,
                setup_set_cfg,
                0,
                0,
                false,
            );

            // 5. Fetch HID Report Descriptor to distinguish Absolute Tablet vs Relative Mouse
            let mut profile = ReportProfile {
                kind: match iface.protocol {
                    1 => HidKind::Keyboard,
                    2 => HidKind::RelativeMouse,
                    _ => HidKind::AbsoluteTablet,
                },
                has_wheel: true,
                report_id_prefix: false,
                abs_min_x: 0,
                abs_max_x: 32767,
                abs_min_y: 0,
                abs_max_y: 32767,
            };

            let rdesc_req_len = if iface.report_desc_len > 0 {
                iface.report_desc_len.min(256)
            } else {
                256
            };
            unsafe { core::ptr::write_bytes(ctrl_virt as *mut u8, 0, 256) };
            let setup_rdesc = u64::from_le_bytes([
                0x81, // Standard | Interface | Device-to-Host
                0x06, // GET_DESCRIPTOR
                0x00,
                0x22, // HID Report Descriptor
                iface.iface_num,
                0x00,
                (rdesc_req_len & 0xFF) as u8,
                (rdesc_req_len >> 8) as u8,
            ]);
            if self.ep0_control_transfer(
                slot_id,
                ep0_virt,
                ep0_phys,
                &mut ep0_enq,
                &mut ep0_cycle,
                setup_rdesc,
                ctrl_phys,
                rdesc_req_len,
                true,
            ) {
                let rdesc = unsafe {
                    core::slice::from_raw_parts(ctrl_virt as *const u8, rdesc_req_len as usize)
                };
                if let Some(parsed) = parse_hid_report_descriptor(rdesc, iface.protocol) {
                    profile = parsed;
                }
            }

            // 6. Send SET_PROTOCOL(0 = Boot Protocol) for boot mice/keyboards;
            //    keep Report Protocol (1) for absolute tablets so 16-bit absolute coords remain active.
            if iface.subclass == 1 {
                let proto_val: u8 = if profile.kind == HidKind::AbsoluteTablet {
                    1
                } else {
                    0
                };
                let setup_set_proto = u64::from_le_bytes([
                    0x21, // Class | Interface | Host-to-Device
                    0x0B, // SET_PROTOCOL
                    proto_val,
                    0x00,
                    iface.iface_num,
                    0x00,
                    0x00,
                    0x00,
                ]);
                let _ = self.ep0_control_transfer(
                    slot_id,
                    ep0_virt,
                    ep0_phys,
                    &mut ep0_enq,
                    &mut ep0_cycle,
                    setup_set_proto,
                    0,
                    0,
                    false,
                );
            }

            // 7. Configure Interrupt IN Endpoint
            let ep_num = iface.ep_addr & 0x0F;
            let dci = ep_num * 2 + 1;
            let mps = iface.mps.clamp(4, 64);

            unsafe {
                core::ptr::write_bytes(in_ctx_virt as *mut u8, 0, 33 * csz);
                let icc = in_ctx_virt as *mut u32;
                core::ptr::write_volatile(icc.add(1), (1u32 << 0) | (1u32 << dci));

                let slot_ctx = (in_ctx_virt + csz as u64) as *mut u32;
                core::ptr::write_volatile(
                    slot_ctx.add(0),
                    ((dci as u32) << 27) | ((speed & 0xF) << 20),
                );
                core::ptr::write_volatile(slot_ctx.add(1), ((port + 1) as u32) << 16);

                let ep_ctx = (in_ctx_virt + ((dci as usize + 1) * csz) as u64) as *mut u32;
                let interval_enc: u32 = if speed == 3 || speed == 4 {
                    (iface.interval.clamp(1, 16)) as u32
                } else {
                    6
                };
                core::ptr::write_volatile(ep_ctx.add(0), interval_enc << 16);
                core::ptr::write_volatile(
                    ep_ctx.add(1),
                    (3u32 << 1) | (7u32 << 3) | ((mps as u32) << 16), // CErr=3, Interrupt IN
                );
                let dq = (int_phys | 1) as u64;
                core::ptr::write_volatile(ep_ctx.add(2), dq as u32);
                core::ptr::write_volatile(ep_ctx.add(3), (dq >> 32) as u32);
                core::ptr::write_volatile(ep_ctx.add(4), mps as u32);
            }

            if self
                .send_command(XhciTrb {
                    param: in_ctx_phys,
                    status: 0,
                    control: (TRB_TYPE_CONFIGURE_ENDPOINT << 10) | ((slot_id as u32) << 24),
                })
                .is_none()
            {
                continue;
            }

            let mut dev = HidEndpoint::EMPTY;
            dev.active = true;
            dev.kind = profile.kind;
            dev.slot_id = slot_id;
            dev.dci = dci;
            dev.ep_num = ep_num;
            dev.iface_num = iface.iface_num;
            dev.boot_subclass = iface.subclass == 1;
            dev.has_wheel = profile.has_wheel;
            dev.report_id_prefix = profile.report_id_prefix;
            dev.mps = mps;
            dev.interval = iface.interval;
            dev.abs_min_x = profile.abs_min_x;
            dev.abs_max_x = profile.abs_max_x;
            dev.abs_min_y = profile.abs_min_y;
            dev.abs_max_y = profile.abs_max_y;
            dev.tr_phys = int_phys;
            dev.tr_virt = int_virt;
            dev.tr_enq = 0;
            dev.tr_cycle = 1;
            dev.rpt_phys = rpt_phys;
            dev.rpt_virt = rpt_virt;

            Self::push_trb(
                dev.tr_virt,
                dev.tr_phys,
                &mut dev.tr_enq,
                &mut dev.tr_cycle,
                XhciTrb {
                    param: dev.rpt_phys,
                    status: dev.mps as u32,
                    control: (TRB_TYPE_NORMAL << 10) | (1 << 2) | (1 << 5), // ISP | IOC
                },
            );
            fence(Ordering::Release);
            unsafe { self.db_write32(dev.slot_id, dev.dci as u32) };

            self.devices[idx] = dev;
            self.dev_count += 1;
        }
    }
}

fn parse_hid_interface(cfg: &[u8]) -> Option<ParsedHidIface> {
    let mut i = 0usize;
    let mut cur_hid = false;
    let mut out = ParsedHidIface::EMPTY;
    let mut found_candidate = false;

    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let dtype = cfg[i + 1];
        match dtype {
            0x04 if len >= 9 => {
                let class = cfg[i + 5];
                let subclass = cfg[i + 6];
                let proto = cfg[i + 7];
                if class == 0x03 {
                    cur_hid = true;
                    out = ParsedHidIface {
                        iface_num: cfg[i + 2],
                        subclass,
                        protocol: proto,
                        ep_addr: 0,
                        mps: 8,
                        interval: 10,
                        report_desc_len: 0,
                    };
                } else {
                    cur_hid = false;
                }
            }
            0x21 if cur_hid && len >= 9 => {
                // HID descriptor: byte 6 = Report descriptor type (0x22), bytes 7..9 = wDescriptorLength
                if cfg[i + 6] == 0x22 {
                    out.report_desc_len = u16::from_le_bytes([cfg[i + 7], cfg[i + 8]]);
                }
            }
            0x05 if cur_hid && len >= 7 => {
                let ep_addr = cfg[i + 2];
                let attrs = cfg[i + 3];
                if (ep_addr & 0x80) != 0 && (attrs & 0x03) == 3 {
                    out.ep_addr = ep_addr;
                    out.mps = u16::from_le_bytes([cfg[i + 4], cfg[i + 5]]).max(4);
                    out.interval = cfg[i + 6].max(1);
                    found_candidate = true;
                    // Prefer mouse/tablet interface immediately if found
                    if out.protocol == 2 || out.protocol == 0 {
                        return Some(out);
                    }
                }
            }
            _ => {}
        }
        i += len;
    }

    if found_candidate {
        Some(out)
    } else {
        None
    }
}

fn read_hid_item_unsigned(data: &[u8]) -> u32 {
    let mut v = 0u32;
    for (idx, &b) in data.iter().enumerate() {
        v |= (b as u32) << (idx * 8);
    }
    v
}

fn read_hid_item_signed(data: &[u8]) -> i32 {
    match data.len() {
        0 => 0,
        1 => (data[0] as i8) as i32,
        2 => i16::from_le_bytes([data[0], data[1]]) as i32,
        4 => i32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => read_hid_item_unsigned(data) as i32,
    }
}

fn parse_hid_report_descriptor(desc: &[u8], fallback_proto: u8) -> Option<ReportProfile> {
    let mut i = 0usize;
    let mut usage_page = 0u32;
    let mut logical_min = 0i32;
    let mut logical_max = 0i32;
    let mut saw_x = false;
    let mut saw_y = false;
    let mut saw_wheel = false;
    let mut saw_report_id = false;
    let mut saw_abs_xy = false;
    let mut saw_rel_xy = false;
    let mut saw_kbd_page = false;
    let mut abs_min_x = 0i32;
    let mut abs_max_x = 32767i32;
    let mut abs_min_y = 0i32;
    let mut abs_max_y = 32767i32;
    let mut pending_x = false;
    let mut pending_y = false;

    while i < desc.len() {
        let prefix = desc[i];
        i += 1;
        if prefix == 0xFE {
            // Long item
            if i + 2 > desc.len() {
                break;
            }
            let dlen = desc[i] as usize;
            i += 2 + dlen;
            continue;
        }
        let size_code = prefix & 0x03;
        let data_len = if size_code == 3 { 4 } else { size_code as usize };
        if i + data_len > desc.len() {
            break;
        }
        let data = &desc[i..i + data_len];
        i += data_len;
        let tag = prefix & 0xFC;

        match tag {
            0x04 => {
                // Global: Usage Page
                usage_page = read_hid_item_unsigned(data);
                if usage_page == 0x07 {
                    saw_kbd_page = true;
                }
            }
            0x14 => {
                // Global: Logical Minimum
                logical_min = read_hid_item_signed(data);
            }
            0x24 => {
                // Global: Logical Maximum
                logical_max = read_hid_item_signed(data);
            }
            0x84 => {
                // Global: Report ID
                saw_report_id = true;
            }
            0x08 => {
                // Local: Usage
                let usage = read_hid_item_unsigned(data);
                if usage_page == 0x01 {
                    match usage {
                        0x30 => {
                            saw_x = true;
                            pending_x = true;
                        }
                        0x31 => {
                            saw_y = true;
                            pending_y = true;
                        }
                        0x38 => saw_wheel = true,
                        _ => {}
                    }
                }
            }
            0x80 => {
                // Main: Input(flags)
                let flags = read_hid_item_unsigned(data);
                let is_const = (flags & 0x01) != 0;
                let is_rel = (flags & 0x04) != 0;
                if !is_const && (pending_x || pending_y) {
                    if is_rel {
                        saw_rel_xy = true;
                    } else if logical_max >= 256 {
                        saw_abs_xy = true;
                        if pending_x {
                            abs_min_x = logical_min;
                            abs_max_x = logical_max;
                        }
                        if pending_y {
                            abs_min_y = logical_min;
                            abs_max_y = logical_max;
                        }
                    }
                }
                pending_x = false;
                pending_y = false;
            }
            _ => {}
        }
    }

    if saw_abs_xy && saw_x && saw_y {
        Some(ReportProfile {
            kind: HidKind::AbsoluteTablet,
            has_wheel: saw_wheel,
            report_id_prefix: saw_report_id,
            abs_min_x,
            abs_max_x: abs_max_x.max(abs_min_x + 1),
            abs_min_y,
            abs_max_y: abs_max_y.max(abs_min_y + 1),
        })
    } else if saw_rel_xy && saw_x && saw_y {
        Some(ReportProfile {
            kind: HidKind::RelativeMouse,
            has_wheel: saw_wheel,
            report_id_prefix: saw_report_id,
            abs_min_x: 0,
            abs_max_x: 32767,
            abs_min_y: 0,
            abs_max_y: 32767,
        })
    } else if saw_kbd_page && fallback_proto == 1 {
        Some(ReportProfile {
            kind: HidKind::Keyboard,
            has_wheel: false,
            report_id_prefix: saw_report_id,
            abs_min_x: 0,
            abs_max_x: 0,
            abs_min_y: 0,
            abs_max_y: 0,
        })
    } else {
        None
    }
}

fn hid_usage_to_ascii(usage: u8, shift: bool) -> u8 {
    match usage {
        0x04..=0x1D => {
            let base = if shift { b'A' } else { b'a' };
            base + (usage - 0x04)
        }
        0x1E..=0x26 => {
            let norm = b"123456789";
            let sh = b"!@#$%^&*(";
            let i = (usage - 0x1E) as usize;
            if shift { sh[i] } else { norm[i] }
        }
        0x27 => if shift { b')' } else { b'0' },
        0x28 => b'\n',
        0x29 => 0x1B,
        0x2A => 0x08,
        0x2B => b'\t',
        0x2C => b' ',
        0x2D => if shift { b'_' } else { b'-' },
        0x2E => if shift { b'+' } else { b'=' },
        0x2F => if shift { b'{' } else { b'[' },
        0x30 => if shift { b'}' } else { b']' },
        0x33 => if shift { b':' } else { b';' },
        0x34 => if shift { b'"' } else { b'\'' },
        0x36 => if shift { b'<' } else { b',' },
        0x37 => if shift { b'>' } else { b'.' },
        0x38 => if shift { b'?' } else { b'/' },
        _ => 0,
    }
}

#[inline]
fn scale_abs(raw: u16, min_v: i32, max_v: i32, screen_dim: u32) -> i16 {
    let span = (max_v - min_v).max(1) as u64;
    let clamped = (raw as i32).clamp(min_v, max_v) - min_v;
    let target_max = screen_dim.saturating_sub(1) as u64;
    ((clamped as u64) * target_max / span).min(i16::MAX as u64) as i16
}

fn decode_hid_report(
    dev: &mut HidEndpoint,
    screen_w: u32,
    screen_h: u32,
    push_fn: PushInputEventFn,
) -> usize {
    let len = (dev.mps as usize).min(64);
    let rpt_raw = unsafe { core::slice::from_raw_parts(dev.rpt_virt as *const u8, len) };
    let rpt = if dev.report_id_prefix && len > 1 {
        &rpt_raw[1..]
    } else {
        rpt_raw
    };
    if rpt.is_empty() {
        return 0;
    }

    let mut emitted = 0usize;
    match dev.kind {
        HidKind::Keyboard => {
            if rpt.len() < 8 {
                return 0;
            }
            let mods = rpt[0];
            let shift = (mods & 0x22) != 0;
            for &key in &rpt[2..8] {
                if key == 0 {
                    continue;
                }
                if !dev.prev_keys.contains(&key) {
                    let mut ev = AsutraInputEvent::EMPTY;
                    ev.kind = InputEventKind::KeyPress as u16;
                    ev.hid_usage = key as u16;
                    ev.ascii = hid_usage_to_ascii(key, shift);
                    ev.modifiers = mods;
                    if push_fn(&ev as *const AsutraInputEvent) == 0 {
                        emitted += 1;
                    }
                }
            }
            for &old in &dev.prev_keys {
                if old == 0 {
                    continue;
                }
                if !rpt[2..8].contains(&old) {
                    let mut ev = AsutraInputEvent::EMPTY;
                    ev.kind = InputEventKind::KeyRelease as u16;
                    ev.hid_usage = old as u16;
                    ev.modifiers = mods;
                    if push_fn(&ev as *const AsutraInputEvent) == 0 {
                        emitted += 1;
                    }
                }
            }
            dev.prev_mods = mods;
            dev.prev_keys.copy_from_slice(&rpt[2..8]);
        }
        HidKind::RelativeMouse => {
            if rpt.len() < 3 {
                return 0;
            }
            let buttons = rpt[0] & 0x07;
            let dx = rpt[1] as i8;
            let dy = rpt[2] as i8;
            let wheel = if rpt.len() >= 4 { rpt[3] as i8 } else { 0 };

            if dx != 0 || dy != 0 {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseMove as u16;
                ev.buttons = buttons;
                ev.dx = dx as i16;
                ev.dy = dy as i16;
                if push_fn(&ev as *const AsutraInputEvent) == 0 {
                    emitted += 1;
                }
            }
            if buttons != dev.prev_buttons {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseButton as u16;
                ev.buttons = buttons;
                if push_fn(&ev as *const AsutraInputEvent) == 0 {
                    emitted += 1;
                }
                dev.prev_buttons = buttons;
            }
            if wheel != 0 {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseScroll as u16;
                ev.buttons = buttons;
                ev.wheel = wheel;
                if push_fn(&ev as *const AsutraInputEvent) == 0 {
                    emitted += 1;
                }
            }
        }
        HidKind::AbsoluteTablet => {
            if rpt.len() < 5 {
                return 0;
            }
            let buttons = rpt[0] & 0x07;
            let raw_x = u16::from_le_bytes([rpt[1], rpt[2]]);
            let raw_y = u16::from_le_bytes([rpt[3], rpt[4]]);
            let sx = scale_abs(raw_x, dev.abs_min_x, dev.abs_max_x, screen_w.max(1));
            let sy = scale_abs(raw_y, dev.abs_min_y, dev.abs_max_y, screen_h.max(1));
            let wheel = if dev.has_wheel && rpt.len() >= 6 {
                rpt[5] as i8
            } else {
                0
            };

            if sx != dev.last_abs_x || sy != dev.last_abs_y {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseMove as u16;
                ev.buttons = buttons;
                ev.dx = sx;
                ev.dy = sy;
                ev._pad = INPUT_FLAG_ABSOLUTE;
                if push_fn(&ev as *const AsutraInputEvent) == 0 {
                    emitted += 1;
                }
                dev.last_abs_x = sx;
                dev.last_abs_y = sy;
            }
            if buttons != dev.prev_buttons {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseButton as u16;
                ev.buttons = buttons;
                ev.dx = dev.last_abs_x;
                ev.dy = dev.last_abs_y;
                ev._pad = INPUT_FLAG_ABSOLUTE;
                if push_fn(&ev as *const AsutraInputEvent) == 0 {
                    emitted += 1;
                }
                dev.prev_buttons = buttons;
            }
            if wheel != 0 {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseScroll as u16;
                ev.buttons = buttons;
                ev.wheel = wheel;
                if push_fn(&ev as *const AsutraInputEvent) == 0 {
                    emitted += 1;
                }
            }
        }
        HidKind::None => {}
    }

    emitted
}

#[no_mangle]
#[link_section = ".text.module_init"]
pub extern "C" fn module_init(ctx: *mut DriverContext) -> i64 {
    if ctx.is_null() {
        return -4;
    }
    let d = unsafe { &mut *ctx };
    if d.abi_magic != ABANTO_ABI_MAGIC {
        return -9;
    }
    let ccap = d.console_cap.handle;

    if d.push_input_event.is_none() {
        log(ccap, b"[USB-HID] Missing push_input_event callback in DriverContext.\n");
        return -3;
    }

    if !d.mmio_cap.is_valid()
        || !matches!(d.mmio_cap.kind, CapabilityKind::PciDeviceBar)
        || !d.mmio_cap.rights.contains(CapabilityRights::READ)
        || d.mmio_cap.base_vaddr == 0
    {
        log(ccap, b"[USB-HID] No PCI xHCI controller (0C:03:30) detected; driver idle.\n");
        return 0;
    }

    if !d.dma_cap.is_valid() || d.dma_cap.byte_len < DMA_TOTAL_BYTES as u64 || d.dma_phys == 0 {
        log(ccap, b"[USB-HID] Insufficient DMA window for xHCI rings.\n");
        return -5;
    }

    let st = unsafe { &mut *core::ptr::addr_of_mut!(XHCI_STATE) };
    st.initialized = false;
    st.mmio_virt = d.mmio_cap.base_vaddr;
    st.dma_virt = d.dma_cap.base_vaddr;
    st.dma_phys = d.dma_phys;
    st.screen_width = d.screen_width.max(1);
    st.screen_height = d.screen_height.max(1);
    st.console_cap = ccap;
    st.push_fn = d.push_input_event;
    st.dev_count = 0;
    for slot in &mut st.devices {
        *slot = HidEndpoint::EMPTY;
    }

    if !unsafe { st.init_controller() } {
        log(ccap, b"[USB-HID] xHCI controller reset/init failed.\n");
        return 0;
    }

    st.probe_root_ports();
    st.initialized = true;

    let reg_rc = d.register_input_driver(poll_usb_hid);
    if reg_rc < 0 {
        st.initialized = false;
        log(ccap, b"[USB-HID] Kernel rejected input driver registration.\n");
        return reg_rc as i64;
    }
    d.status_flags |= 1;

    let mut msg = [0u8; 112];
    let mut n = 0usize;
    push_bytes(&mut msg, &mut n, b"[USB-HID] usb_xhci_hid.adm online (ports=");
    push_u8_dec(&mut msg, &mut n, st.max_ports);
    push_bytes(&mut msg, &mut n, b", hid_devs=");
    push_u8_dec(&mut msg, &mut n, st.dev_count as u8);
    push_bytes(&mut msg, &mut n, b", rel+abs-tablet).\n");
    log(ccap, &msg[..n]);
    0
}

#[no_mangle]
#[link_section = ".text.module_unload"]
pub extern "C" fn module_unload(ctx: *mut DriverContext) -> i64 {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(XHCI_STATE) };
    let ccap = st.console_cap;
    if st.initialized && st.op_virt != 0 {
        unsafe {
            let cmd = st.op_read32(0x00);
            st.op_write32(0x00, cmd & !1);
        }
    }
    st.initialized = false;
    st.dev_count = 0;
    st.push_fn = None;

    if !ctx.is_null() {
        let d = unsafe { &mut *ctx };
        d.unregister_input_driver();
        d.status_flags &= !1;
    }

    log(ccap, b"[USB-HID] Unloaded usb_xhci_hid.adm driver.\n");
    0
}

/// Non-blocking poll entry invoked by the kernel under this driver's CR3.
/// IMPORTANT: Never invoke syscalls (`sys_console_write`) inside this kernel-mode callback.
#[no_mangle]
pub extern "C" fn poll_usb_hid() -> usize {
    let st = unsafe { &mut *core::ptr::addr_of_mut!(XHCI_STATE) };
    if !st.initialized {
        return 0;
    }
    let Some(push_fn) = st.push_fn else {
        return 0;
    };

    let mut emitted = 0usize;
    for _ in 0..16 {
        let Some(ev) = st.pop_event() else {
            break;
        };
        if ev.trb_type() != TRB_TYPE_TRANSFER_EVENT {
            continue;
        }
        let slot_id = ((ev.control >> 24) & 0xFF) as u8;
        let cc = (ev.status >> 24) & 0xFF;

        let mut target_idx = None;
        for i in 0..st.dev_count {
            if st.devices[i].active && st.devices[i].slot_id == slot_id {
                target_idx = Some(i);
                break;
            }
        }
        let Some(idx) = target_idx else {
            continue;
        };

        let (slot_id, dci) = {
            let dev = &mut st.devices[idx];
            if cc == 1 || cc == 13 {
                emitted += decode_hid_report(dev, st.screen_width, st.screen_height, push_fn);
            }

            // Re-arm next Interrupt IN Transfer TRB
            UsbXhciState::push_trb(
                dev.tr_virt,
                dev.tr_phys,
                &mut dev.tr_enq,
                &mut dev.tr_cycle,
                XhciTrb {
                    param: dev.rpt_phys,
                    status: dev.mps as u32,
                    control: (TRB_TYPE_NORMAL << 10) | (1 << 2) | (1 << 5),
                },
            );
            (dev.slot_id, dev.dci)
        };
        fence(Ordering::Release);
        unsafe { st.db_write32(slot_id, dci as u32) };
    }

    emitted
}
