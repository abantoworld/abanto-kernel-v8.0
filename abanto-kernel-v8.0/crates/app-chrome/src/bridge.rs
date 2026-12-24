//! 60 FPS Remote Chromium / V8 Bridge Protocol Codec (`CRB1`)

use abanto_abi::net_socket::{ChromiumBridgeHeader, ChromiumBridgeMsgKind, CHROMIUM_BRIDGE_MAGIC};

/// Encodes a 16-byte `CRB1` packet header followed by `payload` into `out`.
pub fn encode_bridge_packet(
    out: &mut [u8],
    kind: ChromiumBridgeMsgKind,
    target_fps: u16,
    frame_seq: u32,
    payload: &[u8],
) -> usize {
    let total = 16 + payload.len();
    if out.len() < total {
        return 0;
    }
    let hdr = ChromiumBridgeHeader {
        magic: CHROMIUM_BRIDGE_MAGIC,
        msg_kind: kind as u16,
        flags: target_fps,
        frame_seq,
        payload_len: payload.len() as u32,
    };
    let raw = unsafe {
        core::slice::from_raw_parts(&hdr as *const ChromiumBridgeHeader as *const u8, 16)
    };
    out[..16].copy_from_slice(raw);
    if !payload.is_empty() {
        out[16..total].copy_from_slice(payload);
    }
    total
}

/// Validates and decodes a `CRB1` packet header received from a headless Chromium/V8 server.
pub fn decode_bridge_header(raw: &[u8]) -> Option<(ChromiumBridgeHeader, &[u8])> {
    if raw.len() < 16 {
        return None;
    }
    let hdr = unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const ChromiumBridgeHeader) };
    let magic = hdr.magic;
    if magic != CHROMIUM_BRIDGE_MAGIC {
        return None;
    }
    let plen = hdr.payload_len as usize;
    if raw.len() < 16 + plen {
        return None;
    }
    Some((hdr, &raw[16..16 + plen]))
}
