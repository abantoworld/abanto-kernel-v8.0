//! Asutra Shader Bytecode (`ASBC`) Generator — GPU-Native Spatial Programs

use abanto_abi::asutra_ring::ASUTRA_SHADER_MAGIC;

/// Frosted Glass + Rounded SDF + Vertical Gradient + 1px Rim Border shader bytecode.
pub fn build_glass_sdf_shader(corner_radius_px: u8) -> [u8; 16] {
    let magic = ASUTRA_SHADER_MAGIC.to_le_bytes();
    [
        magic[0],
        magic[1],
        magic[2],
        magic[3],
        0x01, // Frosted Glass SDF pipeline
        corner_radius_px,
        0x02, // Shader ISA v2
        0x00,
        0x10, // EmitVertexQuad
        0x21, // SampleSpatialGradient
        0x22, // RoundedSdfClip
        0x23, // GlassAlphaComposite
        0x32, // CompositeBorderHairline
        0xFF, // EndProgram
        0,
        0,
    ]
}

/// Crisp High-Contrast Spatial Header Bar shader bytecode.
pub fn build_header_sdf_shader(corner_radius_px: u8) -> [u8; 16] {
    let magic = ASUTRA_SHADER_MAGIC.to_le_bytes();
    [
        magic[0],
        magic[1],
        magic[2],
        magic[3],
        0x02,
        corner_radius_px,
        0x02,
        0x00,
        0x10, // EmitVertexQuad
        0x22, // RoundedSdfClip
        0x32, // CompositeBorderHairline
        0xFF, // EndProgram
        0,
        0,
        0,
        0,
    ]
}

/// Soft translucent Aero Glass sheen shader bytecode (slot 2).
pub fn build_soft_glass_shader(corner_radius_px: u8) -> [u8; 16] {
    let magic = ASUTRA_SHADER_MAGIC.to_le_bytes();
    [
        magic[0],
        magic[1],
        magic[2],
        magic[3],
        0x03, // Soft Aero Gloss overlay pipeline
        corner_radius_px,
        0x02, // Shader ISA v2
        0x00,
        0x10, // EmitVertexQuad
        0x21, // SampleSpatialGradient
        0x22, // RoundedSdfClip
        0x23, // GlassAlphaComposite
        0xFF, // EndProgram
        0,
        0,
        0,
    ]
}
