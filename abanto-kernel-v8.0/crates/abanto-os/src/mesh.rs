//! Tier 3: Autonomous AMIS & Distributed Kernel Mesh over `AsutraNetRing` (EtherType 0xAB80)

use crate::afs_v30::crc32c_hw_fold;
use abanto_abi::handoff::HardwareInventoryHeader;
use abanto_abi::net_ring::{AsutraNetRing, ABANTO_MESH_ETHERTYPE, MAX_ETH_FRAME_BYTES};
use abanto_abi::syscall::{sys_ipc_send, sys_net_kick};

pub const MAX_MESH_PEERS: usize = 16;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct MeshFrameTelemetry {
    pub magic: u32,
    pub node_id: u32,
    pub epoch: u64,
    pub usable_ram_mib: u32,
    pub pci_devices: u32,
    pub nvme_ready: u8,
    pub afs_mounted: u8,
    pub _pad: [u8; 2],
}

impl MeshFrameTelemetry {
    pub const MAGIC: u32 = 0x4D45_5348;

    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            core::slice::from_raw_parts(
                self as *const Self as *const u8,
                core::mem::size_of::<Self>(),
            )
        }
    }
}

/// Wire payload encapsulated inside Ethernet II (`EtherType = 0xAB80`) for LAN Mesh Discovery.
#[repr(C, packed)]
#[derive(Copy, Clone)]
pub struct MeshWireDiscoveryPacket {
    pub magic: u32,
    pub version: u16,
    pub msg_type: u16, // 1 = HELLO_DISCOVERY, 2 = HEARTBEAT
    pub node_id: u32,
    pub online_cores: u32,
    pub active_epoch: u64,
    pub mesh_seq: u64,
    pub state_hash: u64,
    pub usable_ram_mib: u32,
    pub crc32c: u32,
}

impl MeshWireDiscoveryPacket {
    pub const MAGIC: u32 = 0x4142_4D38; // "ABM8"

    pub fn compute_crc(&self) -> u32 {
        let bytes = unsafe {
            core::slice::from_raw_parts(
                self as *const Self as *const u8,
                core::mem::size_of::<Self>() - 4,
            )
        };
        crc32c_hw_fold(bytes)
    }
}

#[derive(Copy, Clone)]
pub struct MeshPeerEntry {
    pub active: bool,
    pub mac: [u8; 6],
    pub node_id: u32,
    pub online_cores: u32,
    pub active_epoch: u64,
    pub last_seen_tick: u64,
}

impl MeshPeerEntry {
    pub const EMPTY: Self = Self {
        active: false,
        mac: [0; 6],
        node_id: 0,
        online_cores: 0,
        active_epoch: 0,
        last_seen_tick: 0,
    };
}

pub struct PeerMeshTable {
    pub peers: [MeshPeerEntry; MAX_MESH_PEERS],
    pub count: usize,
}

impl PeerMeshTable {
    pub const fn new() -> Self {
        Self {
            peers: [MeshPeerEntry::EMPTY; MAX_MESH_PEERS],
            count: 0,
        }
    }

    pub fn upsert(&mut self, mac: [u8; 6], pkt: &MeshWireDiscoveryPacket, tick: u64) {
        for i in 0..self.count {
            if self.peers[i].mac == mac {
                self.peers[i].node_id = pkt.node_id;
                self.peers[i].online_cores = pkt.online_cores;
                self.peers[i].active_epoch = pkt.active_epoch;
                self.peers[i].last_seen_tick = tick;
                return;
            }
        }
        if self.count < MAX_MESH_PEERS {
            self.peers[self.count] = MeshPeerEntry {
                active: true,
                mac,
                node_id: pkt.node_id,
                online_cores: pkt.online_cores,
                active_epoch: pkt.active_epoch,
                last_seen_tick: tick,
            };
            self.count += 1;
        }
    }
}

/// Broadcasts an Ethernet II (`0xAB80`) Distributed Kernel Mesh Discovery frame via `AsutraNetRing`.
pub fn broadcast_mesh_discovery(
    net_ring: &AsutraNetRing,
    net_cap: u64,
    node_id: u32,
    epoch: u64,
    mesh_seq: u64,
    state_hash: u64,
    hw: &HardwareInventoryHeader,
    msg_type: u16,
) -> bool {
    let mut payload = MeshWireDiscoveryPacket {
        magic: MeshWireDiscoveryPacket::MAGIC,
        version: 1,
        msg_type,
        node_id,
        online_cores: hw.online_cpu_count,
        active_epoch: epoch,
        mesh_seq,
        state_hash,
        usable_ram_mib: (hw.total_usable_ram_bytes / (1024 * 1024)) as u32,
        crc32c: 0,
    };
    payload.crc32c = payload.compute_crc();

    let eth_hdr_len = 14usize;
    let payload_len = core::mem::size_of::<MeshWireDiscoveryPacket>();
    let total_len = (eth_hdr_len + payload_len).max(60); // Minimum 60B Ethernet payload

    let mut frame = [0u8; 128];
    // Destination MAC: Broadcast FF:FF:FF:FF:FF:FF
    frame[0..6].copy_from_slice(&[0xFF; 6]);
    // Source MAC: Hardware NIC MAC from AsutraNetRing
    frame[6..12].copy_from_slice(&net_ring.mac_addr);
    // EtherType: 0xAB80 (Big-Endian)
    let et = ABANTO_MESH_ETHERTYPE.to_be_bytes();
    frame[12] = et[0];
    frame[13] = et[1];

    let payload_bytes = unsafe {
        core::slice::from_raw_parts(&payload as *const MeshWireDiscoveryPacket as *const u8, payload_len)
    };
    frame[eth_hdr_len..eth_hdr_len + payload_len].copy_from_slice(payload_bytes);

    let pushed = net_ring.try_push_tx(&frame[..total_len]).is_ok();
    if pushed {
        let _ = sys_net_kick(net_cap);
    }
    pushed
}

/// Polls `AsutraNetRing` RX queue for incoming `0xAB80` Distributed Mesh packets from peer nodes.
pub fn poll_mesh_rx(
    net_ring: &AsutraNetRing,
    net_cap: u64,
    peers: &mut PeerMeshTable,
    tick: u64,
) -> usize {
    let _ = sys_net_kick(net_cap);
    let mut buf = [0u8; MAX_ETH_FRAME_BYTES];
    let mut discovered = 0usize;

    while let Some(len) = net_ring.try_pop_rx(&mut buf) {
        let min_len = 14 + core::mem::size_of::<MeshWireDiscoveryPacket>();
        if len < min_len {
            continue;
        }
        let ethertype = u16::from_be_bytes([buf[12], buf[13]]);
        if ethertype != ABANTO_MESH_ETHERTYPE {
            continue;
        }
        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&buf[6..12]);
        if src_mac == net_ring.mac_addr {
            continue; // Ignore own loopback echo
        }
        let pkt = unsafe {
            core::ptr::read_unaligned(buf[14..].as_ptr() as *const MeshWireDiscoveryPacket)
        };
        if pkt.magic == MeshWireDiscoveryPacket::MAGIC && pkt.crc32c == pkt.compute_crc() {
            peers.upsert(src_mac, &pkt, tick);
            discovered += 1;
        }
    }
    discovered
}

pub fn broadcast_telemetry_to_gui(
    ipc_cap: u64,
    node_id: u32,
    epoch: u64,
    hw: &HardwareInventoryHeader,
    nvme_ready: bool,
    afs_mounted: bool,
) -> bool {
    let msg = MeshFrameTelemetry {
        magic: MeshFrameTelemetry::MAGIC,
        node_id,
        epoch,
        usable_ram_mib: (hw.total_usable_ram_bytes / (1024 * 1024)) as u32,
        pci_devices: hw.pci_device_count,
        nvme_ready: if nvme_ready { 1 } else { 0 },
        afs_mounted: if afs_mounted { 1 } else { 0 },
        _pad: [0; 2],
    };
    sys_ipc_send(ipc_cap, msg.as_bytes()) > 0
}
