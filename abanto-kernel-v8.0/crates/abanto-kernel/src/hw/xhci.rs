//! xHCI (USB 3.0) Host Controller Driver & USB HID Keyboard/Mouse Poller (Tier 0)
//!
//! PCIe Class 0x0C, Subclass 0x03, ProgIF 0x30.
//! Implements BIOS/OS handoff, Controller Halt/Reset, DCBAAP, Command Ring, Event Ring,
//! Root Hub Port Reset, Slot/Address/Configure Endpoint, and Interrupt IN HID Boot-Protocol
//! decoding into `AsutraInputRing`.

use crate::hw::pcie::{enable_pci_bus_master_mmio, PciDeviceInfo};
use crate::mm::frame::{alloc_frame, hhdm_offset};
use abanto_abi::input_ring::{AsutraInputEvent, AsutraInputRing, InputEventKind};
use core::sync::atomic::{fence, Ordering};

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

#[repr(C, align(16))]
#[derive(Copy, Clone)]
pub struct XhciTrb {
    pub param: u64,
    pub status: u32,
    pub control: u32,
}

impl XhciTrb {
    pub const ZERO: Self = Self {
        param: 0,
        status: 0,
        control: 0,
    };

    #[inline]
    pub const fn trb_type(&self) -> u32 {
        (self.control >> 10) & 0x3F
    }

    #[inline]
    pub const fn cycle(&self) -> bool {
        (self.control & 1) != 0
    }
}

#[repr(C, align(64))]
#[derive(Copy, Clone)]
struct ErstEntry {
    pub ring_segment_base: u64,
    pub ring_segment_size: u32,
    pub _rsvd: u32,
}

#[derive(Copy, Clone, Eq, PartialEq)]
enum HidDeviceKind {
    None,
    Keyboard,
    Mouse,
    Tablet,
}

#[derive(Copy, Clone)]
struct HidEndpointBinding {
    active: bool,
    slot_id: u8,
    dci: u8,
    kind: HidDeviceKind,
    tr_ring_phys: u64,
    tr_enq: usize,
    tr_cycle: u32,
    report_buf_phys: u64,
    prev_keys: [u8; 6],
    prev_mods: u8,
    prev_buttons: u8,
}

impl HidEndpointBinding {
    const EMPTY: Self = Self {
        active: false,
        slot_id: 0,
        dci: 0,
        kind: HidDeviceKind::None,
        tr_ring_phys: 0,
        tr_enq: 0,
        tr_cycle: 1,
        report_buf_phys: 0,
        prev_keys: [0; 6],
        prev_mods: 0,
        prev_buttons: 0,
    };
}

pub struct XhciController {
    mmio_virt: u64,
    op_virt: u64,
    rt_virt: u64,
    db_virt: u64,
    max_slots: u8,
    max_ports: u8,
    context_size: usize,
    dcbaa_phys: u64,
    cmd_ring_phys: u64,
    cmd_enq: usize,
    cmd_cycle: u32,
    ev_ring_phys: u64,
    ev_deq: usize,
    ev_cycle: u32,
    hid_devices: [HidEndpointBinding; 8],
    hid_count: usize,
}

static mut PRIMARY_XHCI: Option<XhciController> = None;
static mut INPUT_RING_PHYS: u64 = 0;

pub fn init_input_ring(width: u32, height: u32) -> Option<u64> {
    let phys = alloc_frame()?;
    let ring = unsafe { &mut *((hhdm_offset() + phys) as *mut AsutraInputRing) };
    ring.init_in_place(width, height);
    unsafe {
        INPUT_RING_PHYS = phys;
    }
    Some(phys)
}

pub fn input_ring_phys() -> u64 {
    unsafe { INPUT_RING_PHYS }
}

impl XhciController {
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
    unsafe fn ring_doorbell(&self, slot: u8, target: u32) {
        fence(Ordering::SeqCst);
        unsafe {
            core::ptr::write_volatile((self.db_virt + (slot as u64) * 4) as *mut u32, target);
        }
    }

    pub fn init_from_pci(dev: &PciDeviceInfo) -> Result<Self, &'static str> {
        if dev.bar0 == 0 {
            return Err("xHCI BAR0 is zero");
        }
        enable_pci_bus_master_mmio(dev);

        let hhdm = hhdm_offset();
        let mmio_virt = hhdm + dev.bar0;
        let caplength = unsafe { core::ptr::read_volatile(mmio_virt as *const u8) } as u64;
        let hcs1 = unsafe { core::ptr::read_volatile((mmio_virt + 0x04) as *const u32) };
        let hcc1 = unsafe { core::ptr::read_volatile((mmio_virt + 0x10) as *const u32) };
        let dboff = unsafe { core::ptr::read_volatile((mmio_virt + 0x14) as *const u32) } & !0x3;
        let rtsoff = unsafe { core::ptr::read_volatile((mmio_virt + 0x18) as *const u32) } & !0x1F;

        let dcbaa_phys = alloc_frame().ok_or("OOM xHCI DCBAA")?;
        let cmd_ring_phys = alloc_frame().ok_or("OOM xHCI CmdRing")?;
        let ev_ring_phys = alloc_frame().ok_or("OOM xHCI EvRing")?;
        let erst_phys = alloc_frame().ok_or("OOM xHCI ERST")?;

        let mut ctrl = Self {
            mmio_virt,
            op_virt: mmio_virt + caplength,
            rt_virt: mmio_virt + rtsoff as u64,
            db_virt: mmio_virt + dboff as u64,
            max_slots: ((hcs1 & 0xFF) as u8).clamp(1, 32),
            max_ports: (((hcs1 >> 24) & 0xFF) as u8).min(32),
            context_size: if (hcc1 & (1 << 2)) != 0 { 64 } else { 32 },
            dcbaa_phys,
            cmd_ring_phys,
            cmd_enq: 0,
            cmd_cycle: 1,
            ev_ring_phys,
            ev_deq: 0,
            ev_cycle: 1,
            hid_devices: [HidEndpointBinding::EMPTY; 8],
            hid_count: 0,
        };

        // 1. BIOS-to-OS Ownership Handoff via xECP USBLEGSUP
        ctrl.perform_bios_handoff(hcc1);

        unsafe {
            // 2. Halt controller (USBCMD.RS = 0)
            let cmd = ctrl.op_read32(0x00) & !1;
            ctrl.op_write32(0x00, cmd);
            for _ in 0..500_000 {
                if (ctrl.op_read32(0x04) & 1) != 0 {
                    break;
                }
                core::hint::spin_loop();
            }

            // 3. Reset controller (USBCMD.HCRST = 1)
            ctrl.op_write32(0x00, ctrl.op_read32(0x00) | (1 << 1));
            for _ in 0..1_000_000 {
                let c = ctrl.op_read32(0x00);
                let s = ctrl.op_read32(0x04);
                if (c & (1 << 1)) == 0 && (s & (1 << 11)) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
            if (ctrl.op_read32(0x04) & (1 << 11)) != 0 {
                return Err("xHCI Controller Not Ready timeout");
            }

            // 4. Configure MaxSlotsEn, DCBAAP, Command Ring & Link TRB
            ctrl.op_write32(0x38, ctrl.max_slots as u32);
            ctrl.op_write64(0x30, dcbaa_phys);

            let cmd_ring_virt = (hhdm + cmd_ring_phys) as *mut XhciTrb;
            core::ptr::write_volatile(
                cmd_ring_virt.add(RING_TRBS - 1),
                XhciTrb {
                    param: cmd_ring_phys,
                    status: 0,
                    control: (TRB_TYPE_LINK << 10) | (1 << 1) | 1, // Toggle Cycle + Cycle=1
                },
            );
            ctrl.op_write64(0x18, cmd_ring_phys | 1);

            // 5. Configure Interrupter 0 Event Ring
            let erst_virt = (hhdm + erst_phys) as *mut ErstEntry;
            core::ptr::write_volatile(
                erst_virt,
                ErstEntry {
                    ring_segment_base: ev_ring_phys,
                    ring_segment_size: RING_TRBS as u32,
                    _rsvd: 0,
                },
            );
            ctrl.rt_write32(0x28, 1); // ERSTSZ = 1
            ctrl.rt_write64(0x38, ev_ring_phys | (1 << 3)); // ERDP
            ctrl.rt_write64(0x30, erst_phys); // ERSTBA
            let iman = ctrl.rt_read32(0x20);
            ctrl.rt_write32(0x20, iman | 0x2);

            // 6. Start Host Controller (USBCMD.RS = 1)
            ctrl.op_write32(0x00, ctrl.op_read32(0x00) | 1);
            for _ in 0..200_000 {
                if (ctrl.op_read32(0x04) & 1) == 0 {
                    break;
                }
                core::hint::spin_loop();
            }
        }

        // 7. Scan Root Hub Ports for connected USB HID Boot devices
        ctrl.probe_root_ports();
        let ring_phys = input_ring_phys();
        if ring_phys != 0 {
            let ring = unsafe { &*((hhdm + ring_phys) as *const AsutraInputRing) };
            ring.xhci_ports_active.store(ctrl.hid_count as u32, Ordering::Release);
        }

        Ok(ctrl)
    }

    fn perform_bios_handoff(&self, hcc1: u32) {
        let mut xecp_dwords = (hcc1 >> 16) & 0xFFFF;
        if xecp_dwords == 0 {
            return;
        }
        let mut offset = (xecp_dwords as usize) * 4;
        for _ in 0..16 {
            let reg = unsafe { self.cap_read32(offset) };
            let cap_id = reg & 0xFF;
            if cap_id == 1 {
                // USBLEGSUP: set OS Owned Semaphore (bit 24)
                unsafe {
                    core::ptr::write_volatile((self.mmio_virt + offset as u64) as *mut u32, reg | (1 << 24));
                    for _ in 0..100_000 {
                        let cur = self.cap_read32(offset);
                        if (cur & (1 << 16)) == 0 {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                }
                return;
            }
            let next = (reg >> 8) & 0xFF;
            if next == 0 {
                break;
            }
            xecp_dwords = next;
            offset += (xecp_dwords as usize) * 4;
        }
    }

    fn enqueue_cmd(&mut self, trb: XhciTrb) {
        let hhdm = hhdm_offset();
        let ring = (hhdm + self.cmd_ring_phys) as *mut XhciTrb;
        unsafe {
            core::ptr::write_volatile(
                ring.add(self.cmd_enq),
                XhciTrb {
                    param: trb.param,
                    status: trb.status,
                    control: (trb.control & !1) | (self.cmd_cycle & 1),
                },
            );
        }
        self.cmd_enq += 1;
        if self.cmd_enq >= RING_TRBS - 1 {
            // Update Link TRB cycle before wrapping
            unsafe {
                let link = ring.add(RING_TRBS - 1);
                let mut lc = core::ptr::read_volatile(link);
                lc.control = (lc.control & !1) | (self.cmd_cycle & 1);
                core::ptr::write_volatile(link, lc);
            }
            self.cmd_enq = 0;
            self.cmd_cycle ^= 1;
        }
        unsafe { self.ring_doorbell(0, 0) };
    }

    fn wait_command_completion(&mut self) -> Option<(u8, u8)> {
        let hhdm = hhdm_offset();
        let ev_ring = (hhdm + self.ev_ring_phys) as *const XhciTrb;
        for _ in 0..400_000 {
            let ev = unsafe { core::ptr::read_volatile(ev_ring.add(self.ev_deq)) };
            if ev.cycle() == (self.ev_cycle != 0) {
                self.advance_erdp();
                if ev.trb_type() == TRB_TYPE_COMMAND_COMPLETION {
                    let cc = ((ev.status >> 24) & 0xFF) as u8;
                    let slot = ((ev.control >> 24) & 0xFF) as u8;
                    return Some((cc, slot));
                }
            }
            core::hint::spin_loop();
        }
        None
    }

    fn advance_erdp(&mut self) {
        self.ev_deq += 1;
        if self.ev_deq >= RING_TRBS {
            self.ev_deq = 0;
            self.ev_cycle ^= 1;
        }
        let next_phys = self.ev_ring_phys + (self.ev_deq * core::mem::size_of::<XhciTrb>()) as u64;
        unsafe { self.rt_write64(0x38, next_phys | (1 << 3)) };
    }

    fn probe_root_ports(&mut self) {
        for port in 1..=self.max_ports {
            let port_off = 0x400 + ((port as usize - 1) * 0x10);
            let portsc = unsafe { self.op_read32(port_off) };
            if (portsc & 1) == 0 {
                continue; // Not connected
            }
            // If port not enabled, trigger Port Reset (bit 4) while preserving RW1C status bits
            if (portsc & (1 << 1)) == 0 {
                let write_val = (portsc & 0x0E00_C3E0) | (1 << 4);
                unsafe { self.op_write32(port_off, write_val) };
                for _ in 0..400_000 {
                    let ps = unsafe { self.op_read32(port_off) };
                    if (ps & (1 << 1)) != 0 {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
            let portsc_ready = unsafe { self.op_read32(port_off) };
            if (portsc_ready & (1 << 1)) == 0 {
                continue;
            }
            let speed_id = ((portsc_ready >> 10) & 0xF) as u8;
            self.setup_port_hid_device(port, speed_id);
        }
    }

    fn setup_port_hid_device(&mut self, root_port: u8, speed_id: u8) {
        if self.hid_count >= self.hid_devices.len() {
            return;
        }

        // 1. Enable Slot
        self.enqueue_cmd(XhciTrb {
            param: 0,
            status: 0,
            control: TRB_TYPE_ENABLE_SLOT << 10,
        });
        let Some((cc, slot_id)) = self.wait_command_completion() else {
            return;
        };
        if cc != 1 || slot_id == 0 {
            return;
        }

        let Some(dev_ctx_phys) = alloc_frame() else {
            return;
        };
        let Some(in_ctx_phys) = alloc_frame() else {
            return;
        };
        let Some(ep0_ring_phys) = alloc_frame() else {
            return;
        };
        let Some(desc_buf_phys) = alloc_frame() else {
            return;
        };

        let hhdm = hhdm_offset();
        unsafe {
            let dcbaa = (hhdm + self.dcbaa_phys) as *mut u64;
            core::ptr::write_volatile(dcbaa.add(slot_id as usize), dev_ctx_phys);

            let ep0_ring = (hhdm + ep0_ring_phys) as *mut XhciTrb;
            core::ptr::write_volatile(
                ep0_ring.add(RING_TRBS - 1),
                XhciTrb {
                    param: ep0_ring_phys,
                    status: 0,
                    control: (TRB_TYPE_LINK << 10) | (1 << 1) | 1,
                },
            );
        }

        // Build Input Context for Address Device:
        // Input Control Context (index 0): Add A0 (Slot) + A1 (EP0)
        let cs = self.context_size;
        let max_packet_ep0: u32 = match speed_id {
            4 | 5 => 512,
            3 => 64,
            _ => 8,
        };
        unsafe {
            let in_ctx = (hhdm + in_ctx_phys) as *mut u32;
            core::ptr::write_volatile(in_ctx.add(1), 0x3); // Add Context flags A0 | A1

            // Slot Context at offset `cs`: Route=0, Speed, ContextEntries=1
            let slot_ctx = (hhdm + in_ctx_phys + cs as u64) as *mut u32;
            core::ptr::write_volatile(slot_ctx, ((speed_id as u32) << 20) | (1 << 27));
            core::ptr::write_volatile(slot_ctx.add(1), (root_port as u32) << 16);

            // EP0 Context at offset `2*cs`: EPType=4 (Control), MaxPacketSize, CErr=3, TR Dequeue Ptr
            let ep0_ctx = (hhdm + in_ctx_phys + (2 * cs) as u64) as *mut u32;
            core::ptr::write_volatile(ep0_ctx.add(1), (max_packet_ep0 << 16) | (4 << 3) | (3 << 1));
            core::ptr::write_volatile(ep0_ctx.add(2), (ep0_ring_phys as u32) | 1);
            core::ptr::write_volatile(ep0_ctx.add(3), (ep0_ring_phys >> 32) as u32);
        }

        // 2. Address Device Command
        self.enqueue_cmd(XhciTrb {
            param: in_ctx_phys,
            status: 0,
            control: (TRB_TYPE_ADDRESS_DEVICE << 10) | ((slot_id as u32) << 24),
        });
        let Some((addr_cc, _)) = self.wait_command_completion() else {
            return;
        };
        if addr_cc != 1 {
            return;
        }

        // 3. Control Transfer: GET_DESCRIPTOR (Configuration, index 0, 64 bytes)
        let mut ep0_enq = 0usize;
        if !self.control_get_descriptor(slot_id, ep0_ring_phys, &mut ep0_enq, 2, 0, 64, desc_buf_phys) {
            return;
        }

        // Parse USB Configuration Descriptor to locate Boot HID Interface & Interrupt IN Endpoint
        let (hid_kind, ep_addr, mps, interval) = parse_usb_hid_config(hhdm + desc_buf_phys);
        if hid_kind == HidDeviceKind::None || ep_addr == 0 {
            return;
        }

        // Set Configuration 1 (bmRequestType=0x00, bRequest=9, wValue=1)
        let _ = self.control_set_config(slot_id, ep0_ring_phys, &mut ep0_enq, 1);

        // Allocate Interrupt IN Transfer Ring + 64-byte HID report buffer
        let Some(intr_ring_phys) = alloc_frame() else {
            return;
        };
        let Some(report_phys) = alloc_frame() else {
            return;
        };
        unsafe {
            let intr_ring = (hhdm + intr_ring_phys) as *mut XhciTrb;
            core::ptr::write_volatile(
                intr_ring.add(RING_TRBS - 1),
                XhciTrb {
                    param: intr_ring_phys,
                    status: 0,
                    control: (TRB_TYPE_LINK << 10) | (1 << 1) | 1,
                },
            );
        }

        // DCI for Interrupt IN endpoint `ep_num` = ep_num * 2 + 1
        let ep_num = ep_addr & 0x0F;
        let dci = ep_num * 2 + 1;
        unsafe {
            core::ptr::write_bytes((hhdm + in_ctx_phys) as *mut u8, 0, 4096);
            let in_ctx = (hhdm + in_ctx_phys) as *mut u32;
            core::ptr::write_volatile(in_ctx.add(1), 1 | (1u32 << dci)); // Add Slot + Interrupt IN EP

            let slot_ctx = (hhdm + in_ctx_phys + cs as u64) as *mut u32;
            core::ptr::write_volatile(slot_ctx, ((speed_id as u32) << 20) | ((dci as u32) << 27));
            core::ptr::write_volatile(slot_ctx.add(1), (root_port as u32) << 16);

            let ep_ctx = (hhdm + in_ctx_phys + ((dci as usize + 1) * cs) as u64) as *mut u32;
            // EPType = 7 (Interrupt IN), Interval, MaxPacketSize, CErr=3
            core::ptr::write_volatile(ep_ctx, ((interval as u32).clamp(1, 10)) << 16);
            core::ptr::write_volatile(ep_ctx.add(1), ((mps as u32).max(8) << 16) | (7 << 3) | (3 << 1));
            core::ptr::write_volatile(ep_ctx.add(2), (intr_ring_phys as u32) | 1);
            core::ptr::write_volatile(ep_ctx.add(3), (intr_ring_phys >> 32) as u32);
            core::ptr::write_volatile(ep_ctx.add(4), 8); // Average TRB Length = 8 bytes
        }

        self.enqueue_cmd(XhciTrb {
            param: in_ctx_phys,
            status: 0,
            control: (TRB_TYPE_CONFIGURE_ENDPOINT << 10) | ((slot_id as u32) << 24),
        });
        let Some((cfg_cc, _)) = self.wait_command_completion() else {
            return;
        };
        if cfg_cc != 1 {
            return;
        }

        let mut binding = HidEndpointBinding {
            active: true,
            slot_id,
            dci,
            kind: hid_kind,
            tr_ring_phys: intr_ring_phys,
            tr_enq: 0,
            tr_cycle: 1,
            report_buf_phys: report_phys,
            prev_keys: [0; 6],
            prev_mods: 0,
            prev_buttons: 0,
        };
        self.arm_hid_interrupt_trb(&mut binding);
        self.hid_devices[self.hid_count] = binding;
        self.hid_count += 1;
    }

    fn control_get_descriptor(
        &mut self,
        slot_id: u8,
        ep0_ring_phys: u64,
        ep0_enq: &mut usize,
        desc_type: u8,
        desc_idx: u8,
        len: u16,
        buf_phys: u64,
    ) -> bool {
        let hhdm = hhdm_offset();
        let ring = (hhdm + ep0_ring_phys) as *mut XhciTrb;
        let setup_pkt: u64 = 0x80
            | (6u64 << 8)
            | (((desc_type as u64) << 8 | (desc_idx as u64)) << 16)
            | ((len as u64) << 48);

        unsafe {
            // Setup Stage (TRT=3: IN Data Stage)
            core::ptr::write_volatile(
                ring.add(*ep0_enq),
                XhciTrb {
                    param: setup_pkt,
                    status: 8,
                    control: (TRB_TYPE_SETUP << 10) | (3 << 16) | (1 << 6) | 1,
                },
            );
            *ep0_enq += 1;

            // Data Stage (DIR=1 IN)
            core::ptr::write_volatile(
                ring.add(*ep0_enq),
                XhciTrb {
                    param: buf_phys,
                    status: len as u32,
                    control: (TRB_TYPE_DATA << 10) | (1 << 16) | 1,
                },
            );
            *ep0_enq += 1;

            // Status Stage (DIR=0 OUT + IOC)
            core::ptr::write_volatile(
                ring.add(*ep0_enq),
                XhciTrb {
                    param: 0,
                    status: 0,
                    control: (TRB_TYPE_STATUS << 10) | (1 << 5) | 1,
                },
            );
            *ep0_enq += 1;

            self.ring_doorbell(slot_id, 1);
        }

        let ev_ring = (hhdm + self.ev_ring_phys) as *const XhciTrb;
        for _ in 0..400_000 {
            let ev = unsafe { core::ptr::read_volatile(ev_ring.add(self.ev_deq)) };
            if ev.cycle() == (self.ev_cycle != 0) {
                self.advance_erdp();
                if ev.trb_type() == TRB_TYPE_TRANSFER_EVENT {
                    let cc = (ev.status >> 24) & 0xFF;
                    return cc == 1 || cc == 13; // Success or Short Packet
                }
            }
            core::hint::spin_loop();
        }
        false
    }

    fn control_set_config(&mut self, slot_id: u8, ep0_ring_phys: u64, ep0_enq: &mut usize, cfg_val: u8) -> bool {
        let hhdm = hhdm_offset();
        let ring = (hhdm + ep0_ring_phys) as *mut XhciTrb;
        let setup_pkt: u64 = 0x00 | (9u64 << 8) | ((cfg_val as u64) << 16);
        unsafe {
            core::ptr::write_volatile(
                ring.add(*ep0_enq),
                XhciTrb {
                    param: setup_pkt,
                    status: 8,
                    control: (TRB_TYPE_SETUP << 10) | (1 << 6) | 1,
                },
            );
            *ep0_enq += 1;
            core::ptr::write_volatile(
                ring.add(*ep0_enq),
                XhciTrb {
                    param: 0,
                    status: 0,
                    control: (TRB_TYPE_STATUS << 10) | (1 << 16) | (1 << 5) | 1,
                },
            );
            *ep0_enq += 1;
            self.ring_doorbell(slot_id, 1);
        }
        let ev_ring = (hhdm + self.ev_ring_phys) as *const XhciTrb;
        for _ in 0..200_000 {
            let ev = unsafe { core::ptr::read_volatile(ev_ring.add(self.ev_deq)) };
            if ev.cycle() == (self.ev_cycle != 0) {
                self.advance_erdp();
                if ev.trb_type() == TRB_TYPE_TRANSFER_EVENT {
                    return true;
                }
            }
            core::hint::spin_loop();
        }
        false
    }

    fn arm_hid_interrupt_trb(&self, dev: &mut HidEndpointBinding) {
        let hhdm = hhdm_offset();
        let ring = (hhdm + dev.tr_ring_phys) as *mut XhciTrb;
        unsafe {
            core::ptr::write_volatile(
                ring.add(dev.tr_enq),
                XhciTrb {
                    param: dev.report_buf_phys,
                    status: 8, // 8-byte Boot HID report
                    control: (TRB_TYPE_NORMAL << 10) | (1 << 5) | (dev.tr_cycle & 1),
                },
            );
            dev.tr_enq += 1;
            if dev.tr_enq >= RING_TRBS - 1 {
                let link = ring.add(RING_TRBS - 1);
                let mut lc = core::ptr::read_volatile(link);
                lc.control = (lc.control & !1) | (dev.tr_cycle & 1);
                core::ptr::write_volatile(link, lc);
                dev.tr_enq = 0;
                dev.tr_cycle ^= 1;
            }
            self.ring_doorbell(dev.slot_id, dev.dci as u32);
        }
    }

    /// Non-blocking poll draining pending USB HID Transfer Events into `AsutraInputRing`.
    pub fn poll_hid_events(&mut self) -> usize {
        let hhdm = hhdm_offset();
        let ev_ring = (hhdm + self.ev_ring_phys) as *const XhciTrb;
        let mut count = 0usize;

        for _ in 0..32 {
            let ev = unsafe { core::ptr::read_volatile(ev_ring.add(self.ev_deq)) };
            if ev.cycle() != (self.ev_cycle != 0) {
                break;
            }
            self.advance_erdp();
            if ev.trb_type() == TRB_TYPE_TRANSFER_EVENT {
                let slot_id = ((ev.control >> 24) & 0xFF) as u8;
                let ep_id = ((ev.control >> 16) & 0x1F) as u8;
                for i in 0..self.hid_count {
                    if self.hid_devices[i].active
                        && self.hid_devices[i].slot_id == slot_id
                        && self.hid_devices[i].dci == ep_id
                    {
                        let mut dev = self.hid_devices[i];
                        decode_hid_report(&mut dev, hhdm);
                        self.arm_hid_interrupt_trb(&mut dev);
                        self.hid_devices[i] = dev;
                        count += 1;
                        break;
                    }
                }
            }
        }
        count
    }
}

fn parse_usb_hid_config(buf_virt: u64) -> (HidDeviceKind, u8, u16, u8) {
    let bytes = unsafe { core::slice::from_raw_parts(buf_virt as *const u8, 64) };
    let mut i = 0usize;
    let mut current_kind = HidDeviceKind::None;
    while i + 2 <= bytes.len() {
        let len = bytes[i] as usize;
        if len < 2 || i + len > bytes.len() {
            break;
        }
        let desc_type = bytes[i + 1];
        if desc_type == 4 && len >= 9 {
            // Interface Descriptor: Class=0x03 (HID), SubClass=0x01 (Boot), Protocol 1=Kbd, 2=Mouse, 0=Tablet
            if bytes[i + 5] == 0x03 {
                current_kind = match bytes[i + 7] {
                    1 => HidDeviceKind::Keyboard,
                    2 => HidDeviceKind::Mouse,
                    0 => HidDeviceKind::Tablet,
                    _ => HidDeviceKind::None,
                };
            } else {
                current_kind = HidDeviceKind::None;
            }
        } else if desc_type == 5 && len >= 7 && current_kind != HidDeviceKind::None {
            // Endpoint Descriptor: bEndpointAddress bit 7 = IN
            let ep_addr = bytes[i + 2];
            if (ep_addr & 0x80) != 0 {
                let mps = u16::from_le_bytes([bytes[i + 4], bytes[i + 5]]);
                let interval = bytes[i + 6];
                return (current_kind, ep_addr, mps, interval);
            }
        }
        i += len;
    }
    (HidDeviceKind::None, 0, 0, 0)
}

fn decode_hid_report(dev: &mut HidEndpointBinding, hhdm: u64) {
    let ring_phys = input_ring_phys();
    if ring_phys == 0 {
        return;
    }
    let ring = unsafe { &*((hhdm + ring_phys) as *const AsutraInputRing) };
    let rpt = unsafe { core::slice::from_raw_parts((hhdm + dev.report_buf_phys) as *const u8, 8) };

    match dev.kind {
        HidDeviceKind::Keyboard => {
            let mods = rpt[0];
            let shift = (mods & 0x22) != 0;
            // Detect newly pressed keys in rpt[2..8]
            for &usage in &rpt[2..8] {
                if usage != 0 && !dev.prev_keys.contains(&usage) {
                    let mut ev = AsutraInputEvent::EMPTY;
                    ev.kind = InputEventKind::KeyPress as u16;
                    ev.hid_usage = usage as u16;
                    ev.modifiers = mods;
                    ev.ascii = hid_usage_to_ascii(usage, shift);
                    let _ = ring.push_event(ev);
                }
            }
            // Detect released keys
            for &old in &dev.prev_keys {
                if old != 0 && !rpt[2..8].contains(&old) {
                    let mut ev = AsutraInputEvent::EMPTY;
                    ev.kind = InputEventKind::KeyRelease as u16;
                    ev.hid_usage = old as u16;
                    ev.modifiers = mods;
                    let _ = ring.push_event(ev);
                }
            }
            dev.prev_mods = mods;
            dev.prev_keys.copy_from_slice(&rpt[2..8]);
        }
        HidDeviceKind::Mouse => {
            let buttons = rpt[0] & 0x07;
            let dx = rpt[1] as i8;
            let dy = rpt[2] as i8;
            let wheel = rpt[3] as i8;

            if dx != 0 || dy != 0 {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseMove as u16;
                ev.buttons = buttons;
                ev.dx = dx as i16;
                ev.dy = dy as i16;
                let _ = ring.push_event(ev);
            }
            if buttons != dev.prev_buttons {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseButton as u16;
                ev.buttons = buttons;
                let _ = ring.push_event(ev);
                dev.prev_buttons = buttons;
            }
            if wheel != 0 {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseScroll as u16;
                ev.wheel = wheel;
                let _ = ring.push_event(ev);
            }
        }
        HidDeviceKind::Tablet => {
            let buttons = rpt[0] & 0x07;
            let raw_x = u16::from_le_bytes([rpt[1], rpt[2]]);
            let raw_y = u16::from_le_bytes([rpt[3], rpt[4]]);
            let max_x = (ring.screen_width as i32).saturating_sub(1).max(1) as u32;
            let max_y = (ring.screen_height as i32).saturating_sub(1).max(1) as u32;
            let sx = ((raw_x as u32 * max_x) / 32767) as i16;
            let sy = ((raw_y as u32 * max_y) / 32767) as i16;

            let mut ev = AsutraInputEvent::EMPTY;
            ev.kind = InputEventKind::MouseMove as u16;
            ev.buttons = buttons;
            ev.dx = sx;
            ev.dy = sy;
            ev._pad = abanto_abi::input_ring::INPUT_FLAG_ABSOLUTE;
            let _ = ring.push_event(ev);

            if buttons != dev.prev_buttons {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseButton as u16;
                ev.buttons = buttons;
                ev.dx = sx;
                ev.dy = sy;
                ev._pad = abanto_abi::input_ring::INPUT_FLAG_ABSOLUTE;
                let _ = ring.push_event(ev);
                dev.prev_buttons = buttons;
            }
            if rpt.len() >= 6 && rpt[5] != 0 {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseScroll as u16;
                ev.wheel = rpt[5] as i8;
                let _ = ring.push_event(ev);
            }
        }
        HidDeviceKind::None => {}
    }
}

fn hid_usage_to_ascii(usage: u8, shift: bool) -> u8 {
    match usage {
        0x04..=0x1D => {
            let base = if shift { b'A' } else { b'a' };
            base + (usage - 0x04)
        }
        0x1E..=0x26 => {
            let normal = b"123456789";
            let shifted = b"!@#$%^&*(";
            let idx = (usage - 0x1E) as usize;
            if shift { shifted[idx] } else { normal[idx] }
        }
        0x27 => if shift { b')' } else { b'0' },
        0x28 => b'\n',
        0x29 => 0x1B, // Escape
        0x2A => 0x08, // Backspace
        0x2B => b'\t',
        0x2C => b' ',
        _ => 0,
    }
}

pub fn register_primary_xhci(ctrl: XhciController) {
    unsafe {
        PRIMARY_XHCI = Some(ctrl);
    }
}

pub fn poll_primary_xhci() -> usize {
    unsafe {
        if let Some(ctrl) = (*core::ptr::addr_of_mut!(PRIMARY_XHCI)).as_mut() {
            ctrl.poll_hid_events()
        } else {
            0
        }
    }
}

static mut PS2_SHIFT_HELD: bool = false;

fn ps2_scancode_to_ascii(sc: u8, shift: bool) -> u8 {
    match sc {
        0x02..=0x0A => {
            let norm = b"123456789";
            let sh = b"!@#$%^&*(";
            let i = (sc - 0x02) as usize;
            if shift { sh[i] } else { norm[i] }
        }
        0x0B => if shift { b')' } else { b'0' },
        0x0C => if shift { b'_' } else { b'-' },
        0x0D => if shift { b'+' } else { b'=' },
        0x0E => 0x08, // Backspace
        0x0F => b'\t',
        0x10 => if shift { b'Q' } else { b'q' },
        0x11 => if shift { b'W' } else { b'w' },
        0x12 => if shift { b'E' } else { b'e' },
        0x13 => if shift { b'R' } else { b'r' },
        0x14 => if shift { b'T' } else { b't' },
        0x15 => if shift { b'Y' } else { b'y' },
        0x16 => if shift { b'U' } else { b'u' },
        0x17 => if shift { b'I' } else { b'i' },
        0x18 => if shift { b'O' } else { b'o' },
        0x19 => if shift { b'P' } else { b'p' },
        0x1C => b'\n',
        0x1E => if shift { b'A' } else { b'a' },
        0x1F => if shift { b'S' } else { b's' },
        0x20 => if shift { b'D' } else { b'd' },
        0x21 => if shift { b'F' } else { b'f' },
        0x22 => if shift { b'G' } else { b'g' },
        0x23 => if shift { b'H' } else { b'h' },
        0x24 => if shift { b'J' } else { b'j' },
        0x25 => if shift { b'K' } else { b'k' },
        0x26 => if shift { b'L' } else { b'l' },
        0x2C => if shift { b'Z' } else { b'z' },
        0x2D => if shift { b'X' } else { b'x' },
        0x2E => if shift { b'C' } else { b'c' },
        0x2F => if shift { b'V' } else { b'v' },
        0x30 => if shift { b'B' } else { b'b' },
        0x31 => if shift { b'N' } else { b'n' },
        0x32 => if shift { b'M' } else { b'm' },
        0x33 => if shift { b'<' } else { b',' },
        0x34 => if shift { b'>' } else { b'.' },
        0x35 => if shift { b'?' } else { b'/' },
        0x39 => b' ',
        _ => 0,
    }
}

/// Polls USB 3.0 xHCI HID controllers plus legacy PS/2 (0x60/0x64) and COM1 UART RX
/// so keyboard input works seamlessly across both real UEFI hardware and `-machine pc`.
pub fn poll_all_input_sources() -> usize {
    let mut total = if crate::proc::adm_mgr::has_active_usb_hid_driver() {
        0
    } else {
        poll_primary_xhci()
    };
    let ring_phys = unsafe { INPUT_RING_PHYS };
    if ring_phys == 0 {
        return total;
    }
    let ring = unsafe { &*((hhdm_offset() + ring_phys) as *const AsutraInputRing) };

    // 1. Drain COM1 0x3F8 serial RX bytes (`-serial stdio`)
    for _ in 0..16 {
        let Some(raw) = crate::arch::serial::read_byte_nonblocking() else {
            break;
        };
        let ascii = match raw {
            b'\r' => b'\n',
            0x7F => 0x08, // DEL -> Backspace
            b => b,
        };
        let mut ev = AsutraInputEvent::EMPTY;
        ev.kind = InputEventKind::KeyPress as u16;
        ev.ascii = ascii;
        let _ = ring.push_event(ev);
        total += 1;
    }

    // 2. Drain PS/2 i8042 keyboard scancodes (leave AUX/mouse bytes for `ps2_mouse.adm` when active)
    let ps2_mouse_active = crate::proc::adm_mgr::has_active_ps2_mouse_driver() || crate::proc::adm_mgr::has_active_hybrid_input_driver();
    for _ in 0..8 {
        let status = unsafe { crate::arch::serial::inb(0x64) };
        if (status & 0x01) == 0 {
            break;
        }
        if (status & 0x20) != 0 {
            if ps2_mouse_active {
                break;
            }
            let _ = unsafe { crate::arch::serial::inb(0x60) };
            continue;
        }
        let data = unsafe { crate::arch::serial::inb(0x60) };
        match data {
            0x2A | 0x36 => unsafe { PS2_SHIFT_HELD = true },
            0xAA | 0xB6 => unsafe { PS2_SHIFT_HELD = false },
            sc if (sc & 0x80) == 0 => {
                let shift = unsafe { PS2_SHIFT_HELD };
                let ascii = ps2_scancode_to_ascii(sc, shift);
                if ascii != 0 {
                    let mut ev = AsutraInputEvent::EMPTY;
                    ev.kind = InputEventKind::KeyPress as u16;
                    ev.hid_usage = sc as u16;
                    ev.ascii = ascii;
                    let _ = ring.push_event(ev);
                    total += 1;
                }
            }
            _ => {}
        }
    }

    // 3. Poll active independent `.adm` input drivers (`ps2_mouse.adm`, `usb_xhci_hid.adm`)
    total += crate::proc::adm_mgr::poll_registered_input_drivers();

    total
}
