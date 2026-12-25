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
    mps: u16,
    has_wheel: bool,
    report_id_prefix: bool,
    abs_min_x: i32,
    abs_max_x: i32,
    abs_min_y: i32,
    abs_max_y: i32,
    last_abs_x: i16,
    last_abs_y: i16,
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
        mps: 8,
        has_wheel: false,
        report_id_prefix: false,
        abs_min_x: 0,
        abs_max_x: 32767,
        abs_min_y: 0,
        abs_max_y: 32767,
        last_abs_x: -1,
        last_abs_y: -1,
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

        // 3. Control Transfer: GET_DESCRIPTOR (Configuration, index 0, up to 255 bytes)
        let mut ep0_enq = 0usize;
        if !self.control_get_descriptor(slot_id, ep0_ring_phys, &mut ep0_enq, 2, 0, 255, desc_buf_phys) {
            return;
        }

        // Parse USB Configuration Descriptor to locate all HID interfaces (Keyboard, Mouse, Tablet/Touchpad)
        let ifaces = parse_usb_hid_configs(hhdm + desc_buf_phys);
        let mut found_any = false;
        for iface in &ifaces {
            if iface.active {
                found_any = true;
                break;
            }
        }
        if !found_any {
            return;
        }

        // Set Configuration 1 (bmRequestType=0x00, bRequest=9, wValue=1)
        let _ = self.control_set_config(slot_id, ep0_ring_phys, &mut ep0_enq, 1);

        let Some(rpt_desc_phys) = alloc_frame() else {
            return;
        };

        for iface in ifaces.iter() {
            if !iface.active || self.hid_count >= self.hid_devices.len() {
                continue;
            }

            let mut kind = iface.kind;
            let mut has_wheel = iface.protocol == 2 || iface.protocol == 0;
            let mut report_id_prefix = false;
            let mut abs_min_x = 0i32;
            let mut abs_max_x = 32767i32;
            let mut abs_min_y = 0i32;
            let mut abs_max_y = 32767i32;

            // For Report-Protocol HID devices (protocol == 0: QEMU usb-tablet, USB touchpads, non-boot mice),
            // inspect the HID Report Descriptor (0x22) to disambiguate Absolute Tablet vs Relative Mouse & Report ID.
            if iface.protocol == 0 && iface.report_desc_len > 0 {
                let rlen = iface.report_desc_len.min(512);
                unsafe { core::ptr::write_bytes((hhdm + rpt_desc_phys) as *mut u8, 0, 512) };
                if self.control_get_hid_report_desc(
                    slot_id,
                    ep0_ring_phys,
                    &mut ep0_enq,
                    iface.iface_num,
                    rlen,
                    rpt_desc_phys,
                ) {
                    let desc_slice = unsafe {
                        core::slice::from_raw_parts((hhdm + rpt_desc_phys) as *const u8, rlen as usize)
                    };
                    if let Some(prof) = parse_hid_report_descriptor(desc_slice) {
                        kind = prof.kind;
                        has_wheel = prof.has_wheel;
                        report_id_prefix = prof.report_id_prefix;
                        abs_min_x = prof.abs_min_x;
                        abs_max_x = prof.abs_max_x;
                        abs_min_y = prof.abs_min_y;
                        abs_max_y = prof.abs_max_y;
                    }
                }
            }

            if kind == HidDeviceKind::None {
                continue;
            }

            let Some(intr_ring_phys) = alloc_frame() else {
                break;
            };
            let Some(report_phys) = alloc_frame() else {
                break;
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
            let ep_num = iface.ep_addr & 0x0F;
            let dci = ep_num * 2 + 1;
            let mps = iface.mps.clamp(8, 64);
            let interval_enc: u32 = if speed_id == 3 || speed_id == 4 || speed_id == 5 {
                (iface.interval.saturating_sub(1)).clamp(1, 10) as u32
            } else {
                6 // 8ms (2^6 * 125us) for Low/Full-Speed Interrupt IN
            };

            unsafe {
                core::ptr::write_bytes((hhdm + in_ctx_phys) as *mut u8, 0, 4096);
                let in_ctx = (hhdm + in_ctx_phys) as *mut u32;
                core::ptr::write_volatile(in_ctx.add(1), 1 | (1u32 << dci)); // Add Slot + Interrupt IN EP

                let slot_ctx = (hhdm + in_ctx_phys + cs as u64) as *mut u32;
                core::ptr::write_volatile(slot_ctx, ((speed_id as u32) << 20) | ((dci as u32) << 27));
                core::ptr::write_volatile(slot_ctx.add(1), (root_port as u32) << 16);

                let ep_ctx = (hhdm + in_ctx_phys + ((dci as usize + 1) * cs) as u64) as *mut u32;
                // EPType = 7 (Interrupt IN), Interval, MaxPacketSize, CErr=3
                core::ptr::write_volatile(ep_ctx, interval_enc << 16);
                core::ptr::write_volatile(ep_ctx.add(1), ((mps as u32) << 16) | (7 << 3) | (3 << 1));
                core::ptr::write_volatile(ep_ctx.add(2), (intr_ring_phys as u32) | 1);
                core::ptr::write_volatile(ep_ctx.add(3), (intr_ring_phys >> 32) as u32);
                core::ptr::write_volatile(ep_ctx.add(4), mps as u32); // Average TRB Length
            }

            self.enqueue_cmd(XhciTrb {
                param: in_ctx_phys,
                status: 0,
                control: (TRB_TYPE_CONFIGURE_ENDPOINT << 10) | ((slot_id as u32) << 24),
            });
            let Some((cfg_cc, _)) = self.wait_command_completion() else {
                continue;
            };
            if cfg_cc != 1 {
                continue;
            }

            let mut binding = HidEndpointBinding {
                active: true,
                slot_id,
                dci,
                kind,
                mps,
                has_wheel,
                report_id_prefix,
                abs_min_x,
                abs_max_x,
                abs_min_y,
                abs_max_y,
                last_abs_x: -1,
                last_abs_y: -1,
                tr_ring_phys: intr_ring_phys,
                tr_enq: 0,
                tr_cycle: 1,
                report_buf_phys: report_phys,
                prev_keys: [0; 6],
                prev_mods: 0,
                prev_buttons: 0,
            };
            self.arm_hid_interrupt_trb(&mut binding);
            let kstr = match kind {
                HidDeviceKind::Keyboard => "Keyboard",
                HidDeviceKind::Mouse => "Mouse",
                HidDeviceKind::Tablet => "Tablet",
                HidDeviceKind::None => "None",
            };
            crate::kprintln!(
                "[xHCI] Bound USB HID {} (port={}, slot={}, dci={}, mps={}, proto={})",
                kstr,
                root_port,
                slot_id,
                dci,
                mps,
                iface.protocol
            );
            self.hid_devices[self.hid_count] = binding;
            self.hid_count += 1;
        }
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
        self.control_in_request(
            slot_id,
            ep0_ring_phys,
            ep0_enq,
            0x80,
            6,
            ((desc_type as u16) << 8) | (desc_idx as u16),
            0,
            len,
            buf_phys,
        )
    }

    fn control_get_hid_report_desc(
        &mut self,
        slot_id: u8,
        ep0_ring_phys: u64,
        ep0_enq: &mut usize,
        iface_num: u8,
        len: u16,
        buf_phys: u64,
    ) -> bool {
        self.control_in_request(
            slot_id,
            ep0_ring_phys,
            ep0_enq,
            0x81,
            6,
            0x2200,
            iface_num as u16,
            len,
            buf_phys,
        )
    }

    fn control_in_request(
        &mut self,
        slot_id: u8,
        ep0_ring_phys: u64,
        ep0_enq: &mut usize,
        bm_req_type: u8,
        b_request: u8,
        w_value: u16,
        w_index: u16,
        len: u16,
        buf_phys: u64,
    ) -> bool {
        if *ep0_enq + 4 >= RING_TRBS - 1 {
            return false;
        }
        let hhdm = hhdm_offset();
        let ring = (hhdm + ep0_ring_phys) as *mut XhciTrb;
        let setup_pkt: u64 = (bm_req_type as u64)
            | ((b_request as u64) << 8)
            | ((w_value as u64) << 16)
            | ((w_index as u64) << 32)
            | ((len as u64) << 48);

        unsafe {
            core::ptr::write_volatile(
                ring.add(*ep0_enq),
                XhciTrb {
                    param: setup_pkt,
                    status: 8,
                    control: (TRB_TYPE_SETUP << 10) | (3 << 16) | (1 << 6) | 1,
                },
            );
            *ep0_enq += 1;

            core::ptr::write_volatile(
                ring.add(*ep0_enq),
                XhciTrb {
                    param: buf_phys,
                    status: len as u32,
                    control: (TRB_TYPE_DATA << 10) | (1 << 16) | 1,
                },
            );
            *ep0_enq += 1;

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
                    return cc == 1 || cc == 13;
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
        let transfer_len = (dev.mps as u32).clamp(8, 64);
        unsafe {
            core::ptr::write_volatile(
                ring.add(dev.tr_enq),
                XhciTrb {
                    param: dev.report_buf_phys,
                    status: transfer_len,
                    control: (TRB_TYPE_NORMAL << 10) | (1 << 2) | (1 << 5) | (dev.tr_cycle & 1),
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
                let cc = (ev.status >> 24) & 0xFF;
                let slot_id = ((ev.control >> 24) & 0xFF) as u8;
                let ep_id = ((ev.control >> 16) & 0x1F) as u8;
                for i in 0..self.hid_count {
                    if self.hid_devices[i].active
                        && self.hid_devices[i].slot_id == slot_id
                        && self.hid_devices[i].dci == ep_id
                    {
                        let mut dev = self.hid_devices[i];
                        if cc == 1 || cc == 13 {
                            decode_hid_report(&mut dev, hhdm);
                        }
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

#[derive(Copy, Clone)]
struct ParsedUsbHidIface {
    active: bool,
    iface_num: u8,
    protocol: u8,
    kind: HidDeviceKind,
    ep_addr: u8,
    mps: u16,
    interval: u8,
    report_desc_len: u16,
}

impl ParsedUsbHidIface {
    const EMPTY: Self = Self {
        active: false,
        iface_num: 0,
        protocol: 0,
        kind: HidDeviceKind::None,
        ep_addr: 0,
        mps: 8,
        interval: 10,
        report_desc_len: 0,
    };
}

fn parse_usb_hid_configs(buf_virt: u64) -> [ParsedUsbHidIface; 4] {
    let bytes = unsafe { core::slice::from_raw_parts(buf_virt as *const u8, 255) };
    let total_len = if bytes.len() >= 4 && bytes[1] == 2 {
        (u16::from_le_bytes([bytes[2], bytes[3]]) as usize).clamp(9, bytes.len())
    } else {
        bytes.len()
    };
    let cfg = &bytes[..total_len];

    let mut out = [ParsedUsbHidIface::EMPTY; 4];
    let mut out_cnt = 0usize;
    let mut cur = ParsedUsbHidIface::EMPTY;
    let mut in_hid = false;
    let mut i = 0usize;

    while i + 2 <= cfg.len() {
        let len = cfg[i] as usize;
        if len < 2 || i + len > cfg.len() {
            break;
        }
        let desc_type = cfg[i + 1];
        if desc_type == 4 && len >= 9 {
            // Interface Descriptor: Class=0x03 (HID), Protocol 1=Kbd, 2=Mouse, 0=Tablet/Report
            if cfg[i + 5] == 0x03 {
                let proto = cfg[i + 7];
                let kind = match proto {
                    1 => HidDeviceKind::Keyboard,
                    2 => HidDeviceKind::Mouse,
                    0 => HidDeviceKind::Tablet,
                    _ => HidDeviceKind::None,
                };
                in_hid = kind != HidDeviceKind::None;
                cur = ParsedUsbHidIface {
                    active: false,
                    iface_num: cfg[i + 2],
                    protocol: proto,
                    kind,
                    ep_addr: 0,
                    mps: 8,
                    interval: 10,
                    report_desc_len: 0,
                };
            } else {
                in_hid = false;
            }
        } else if desc_type == 0x21 && in_hid && len >= 9 {
            if cfg[i + 6] == 0x22 {
                cur.report_desc_len = u16::from_le_bytes([cfg[i + 7], cfg[i + 8]]);
            }
        } else if desc_type == 5 && in_hid && len >= 7 {
            let ep_addr = cfg[i + 2];
            let attrs = cfg[i + 3];
            if (ep_addr & 0x80) != 0 && (attrs & 0x03) == 3 {
                cur.ep_addr = ep_addr;
                cur.mps = u16::from_le_bytes([cfg[i + 4], cfg[i + 5]]).clamp(4, 64);
                cur.interval = cfg[i + 6].max(1);
                cur.active = true;
                if out_cnt < out.len() {
                    out[out_cnt] = cur;
                    out_cnt += 1;
                }
                in_hid = false;
            }
        }
        i += len;
    }
    out
}

#[derive(Copy, Clone)]
struct ParsedHidReportProfile {
    kind: HidDeviceKind,
    has_wheel: bool,
    report_id_prefix: bool,
    abs_min_x: i32,
    abs_max_x: i32,
    abs_min_y: i32,
    abs_max_y: i32,
}

fn hid_item_u32(data: &[u8]) -> u32 {
    let mut v = 0u32;
    for (idx, &b) in data.iter().enumerate() {
        v |= (b as u32) << (idx * 8);
    }
    v
}

fn hid_item_i32(data: &[u8]) -> i32 {
    match data.len() {
        0 => 0,
        1 => (data[0] as i8) as i32,
        2 => i16::from_le_bytes([data[0], data[1]]) as i32,
        4 => i32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => hid_item_u32(data) as i32,
    }
}

fn parse_hid_report_descriptor(desc: &[u8]) -> Option<ParsedHidReportProfile> {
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
    let mut saw_kbd = false;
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
            if i + 2 > desc.len() {
                break;
            }
            let dlen = desc[i] as usize;
            i += 2 + dlen;
            continue;
        }
        let sc = prefix & 0x03;
        let dlen = if sc == 3 { 4 } else { sc as usize };
        if i + dlen > desc.len() {
            break;
        }
        let data = &desc[i..i + dlen];
        i += dlen;
        match prefix & 0xFC {
            0x04 => {
                usage_page = hid_item_u32(data);
                if usage_page == 0x07 {
                    saw_kbd = true;
                }
            }
            0x14 => logical_min = hid_item_i32(data),
            0x24 => logical_max = hid_item_i32(data),
            0x84 => saw_report_id = true,
            0x08 => {
                let u = hid_item_u32(data);
                if usage_page == 0x01 {
                    match u {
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
                let flags = hid_item_u32(data);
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
        Some(ParsedHidReportProfile {
            kind: HidDeviceKind::Tablet,
            has_wheel: saw_wheel,
            report_id_prefix: saw_report_id,
            abs_min_x,
            abs_max_x: abs_max_x.max(abs_min_x + 1),
            abs_min_y,
            abs_max_y: abs_max_y.max(abs_min_y + 1),
        })
    } else if saw_rel_xy && saw_x && saw_y {
        Some(ParsedHidReportProfile {
            kind: HidDeviceKind::Mouse,
            has_wheel: saw_wheel,
            report_id_prefix: saw_report_id,
            abs_min_x: 0,
            abs_max_x: 32767,
            abs_min_y: 0,
            abs_max_y: 32767,
        })
    } else if saw_kbd {
        Some(ParsedHidReportProfile {
            kind: HidDeviceKind::Keyboard,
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

#[inline]
fn scale_abs_coord(raw: u16, min_v: i32, max_v: i32, screen_dim: u32) -> i16 {
    let span = (max_v - min_v).max(1) as u64;
    let clamped = (raw as i32).clamp(min_v, max_v) - min_v;
    let target_max = screen_dim.saturating_sub(1) as u64;
    ((clamped as u64) * target_max / span).min(i16::MAX as u64) as i16
}

fn decode_hid_report(dev: &mut HidEndpointBinding, hhdm: u64) {
    let ring_phys = input_ring_phys();
    if ring_phys == 0 {
        return;
    }
    let ring = unsafe { &*((hhdm + ring_phys) as *const AsutraInputRing) };
    let rpt_len = (dev.mps as usize).clamp(8, 64);
    let rpt_raw = unsafe { core::slice::from_raw_parts((hhdm + dev.report_buf_phys) as *const u8, rpt_len) };
    let rpt = if dev.report_id_prefix && rpt_raw.len() > 1 {
        &rpt_raw[1..]
    } else {
        rpt_raw
    };
    if rpt.len() < 3 {
        return;
    }

    match dev.kind {
        HidDeviceKind::Keyboard => {
            if rpt.len() < 8 {
                return;
            }
            let mods = rpt[0];
            let shift = (mods & 0x22) != 0;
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
            let wheel = if rpt.len() >= 4 { rpt[3] as i8 } else { 0 };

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
            if rpt.len() < 5 {
                return;
            }
            let buttons = rpt[0] & 0x07;
            let raw_x = u16::from_le_bytes([rpt[1], rpt[2]]);
            let raw_y = u16::from_le_bytes([rpt[3], rpt[4]]);
            let sx = scale_abs_coord(raw_x, dev.abs_min_x, dev.abs_max_x, ring.screen_width.max(1));
            let sy = scale_abs_coord(raw_y, dev.abs_min_y, dev.abs_max_y, ring.screen_height.max(1));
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
                ev._pad = abanto_abi::input_ring::INPUT_FLAG_ABSOLUTE;
                let _ = ring.push_event(ev);
                dev.last_abs_x = sx;
                dev.last_abs_y = sy;
            }
            if buttons != dev.prev_buttons {
                let mut ev = AsutraInputEvent::EMPTY;
                ev.kind = InputEventKind::MouseButton as u16;
                ev.buttons = buttons;
                ev.dx = dev.last_abs_x.max(0);
                ev.dy = dev.last_abs_y.max(0);
                ev._pad = abanto_abi::input_ring::INPUT_FLAG_ABSOLUTE;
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
