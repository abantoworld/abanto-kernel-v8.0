#!/usr/bin/env python3
"""
Abanto Kernel Tier-1 / Tier-2 AI Behavioral Shield & NPU Adaptive Scheduler Patcher
- Strict `#![no_std]`, zero-heap, fixed-point Q16.16 Perceptron & Anomaly Detector.
- Runs in Ring-0 (`crates/abanto-kernel/src/proc/ai_shield.rs`) with NPU MMIO telemetry fallback.
- Monitors per-domain syscall bursts, page faults, capability violations, and IPC ring pressure.
- Dynamically adapts CPU time-slice quantum and quarantines anomalous `.adm`/`.aep` sandboxes.
"""

import sys
from pathlib import Path

AI_SHIELD_RS = """#![no_std]
//! Tier-1/Tier-2 AI Behavioral Shield & NPU Adaptive Scheduler (#![no_std])
//! Zero-heap fixed-point Q16.16 neural inference engine for Ring-0 anomaly detection
//! and dynamic per-core quantum scheduling.

/// Fixed-point Q16.16 scalar representation (no FPU/SSE required in Ring-0)
pub type Q16 = i32;

#[inline]
pub const fn q16_from_int(v: i32) -> Q16 {
    v << 16
}

#[inline]
pub const fn q16_mul(a: Q16, b: Q16) -> Q16 {
    (((a as i64) * (b as i64)) >> 16) as i32
}

/// Hardware NPU / AI Accelerator MMIO Telemetry Interface (with deterministic CPU fallback)
#[repr(C)]
pub struct NpuHardwareTelemeter {
    pub mmio_base: u64,
    pub npu_present: bool,
    pub inference_cycles: u64,
}

impl NpuHardwareTelemeter {
    pub const fn new(mmio_base: u64, npu_present: bool) -> Self {
        Self {
            mmio_base,
            npu_present,
            inference_cycles: 0,
        }
    }

    /// Evaluates a 4-feature behavioral vector using NPU MMIO or fixed-point Q16.16 perceptron.
    #[inline]
    pub fn infer_threat_score(&mut self, features: &[Q16; 4], weights: &[Q16; 4], bias: Q16) -> Q16 {
        self.inference_cycles = self.inference_cycles.wrapping_add(1);
        if self.npu_present && self.mmio_base != 0 {
            let reg_ptr = self.mmio_base as *const u32;
            let hw_hint = unsafe { core::ptr::read_volatile(reg_ptr) } as i32;
            let cpu_dot = Self::fixed_point_dot(features, weights, bias);
            cpu_dot.saturating_add(hw_hint & 0x0FFF)
        } else {
            Self::fixed_point_dot(features, weights, bias)
        }
    }

    #[inline]
    fn fixed_point_dot(features: &[Q16; 4], weights: &[Q16; 4], bias: Q16) -> Q16 {
        let mut acc = bias;
        let mut i = 0;
        while i < 4 {
            acc = acc.saturating_add(q16_mul(features[i], weights[i]));
            i += 1;
        }
        if acc < 0 {
            0
        } else if acc > q16_from_int(10) {
            q16_from_int(10)
        } else {
            acc
        }
    }
}

/// Behavioral security verdict produced by the AI Shield
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BehavioralVerdict {
    Healthy,
    Throttled,
    Quarantined,
}

/// Per-Domain (`.adm` / `.aep`) Behavioral Telemetry Window
#[derive(Clone, Copy)]
pub struct DomainBehaviorProfile {
    pub domain_id: u64,
    pub active: bool,
    pub syscall_rate: u32,
    pub cap_violations: u32,
    pub page_fault_burst: u32,
    pub ipc_ring_drops: u32,
    pub ewma_risk_q16: Q16,
    pub recommended_quantum_ticks: u32,
    pub verdict: BehavioralVerdict,
}

impl DomainBehaviorProfile {
    pub const fn empty() -> Self {
        Self {
            domain_id: 0,
            active: false,
            syscall_rate: 0,
            cap_violations: 0,
            page_fault_burst: 0,
            ipc_ring_drops: 0,
            ewma_risk_q16: 0,
            recommended_quantum_ticks: 8,
            verdict: BehavioralVerdict::Healthy,
        }
    }
}

/// Ring-0 AI Behavioral Shield & Adaptive Quantum Scheduler
pub struct AiBehavioralShield {
    profiles: [DomainBehaviorProfile; 64],
    npu: NpuHardwareTelemeter,
    weights: [Q16; 4],
    bias: Q16,
    pub total_quarantined: u64,
}

impl AiBehavioralShield {
    pub const BASE_QUANTUM_TICKS: u32 = 8;
    pub const BOOST_QUANTUM_TICKS: u32 = 16;
    pub const THROTTLE_QUANTUM_TICKS: u32 = 2;

    const THROTTLE_THRESHOLD: Q16 = 0x0002_8000;   // 2.50
    const QUARANTINE_THRESHOLD: Q16 = 0x0005_0000; // 5.00

    pub const fn new() -> Self {
        Self {
            profiles: [DomainBehaviorProfile::empty(); 64],
            npu: NpuHardwareTelemeter::new(0, false),
            weights: [
                0x0000_0400, // ~0.0156 per syscall burst unit
                0x0003_0000, // 3.0000 heavy penalty per capability violation
                0x0000_8000, // 0.5000 per page fault burst
                0x0000_4000, // 0.2500 per AIMA zero-copy ring drop
            ],
            bias: -0x0000_8000, // -0.5000 baseline noise floor
            total_quarantined: 0,
        }
    }

    pub fn bind_npu_mmio(&mut self, mmio_base: u64) {
        self.npu = NpuHardwareTelemeter::new(mmio_base, mmio_base != 0);
    }

    pub fn register_domain(&mut self, domain_id: u64) {
        let slot = (domain_id as usize) & 63;
        self.profiles[slot] = DomainBehaviorProfile {
            domain_id,
            active: true,
            syscall_rate: 0,
            cap_violations: 0,
            page_fault_burst: 0,
            ipc_ring_drops: 0,
            ewma_risk_q16: 0,
            recommended_quantum_ticks: Self::BASE_QUANTUM_TICKS,
            verdict: BehavioralVerdict::Healthy,
        };
    }

    #[inline]
    pub fn record_syscall(&mut self, domain_id: u64) {
        let slot = (domain_id as usize) & 63;
        if self.profiles[slot].active && self.profiles[slot].domain_id == domain_id {
            self.profiles[slot].syscall_rate = self.profiles[slot].syscall_rate.saturating_add(1);
        }
    }

    #[inline]
    pub fn record_capability_violation(&mut self, domain_id: u64) {
        let slot = (domain_id as usize) & 63;
        if self.profiles[slot].active && self.profiles[slot].domain_id == domain_id {
            self.profiles[slot].cap_violations = self.profiles[slot].cap_violations.saturating_add(1);
        }
    }

    #[inline]
    pub fn record_page_fault(&mut self, domain_id: u64) {
        let slot = (domain_id as usize) & 63;
        if self.profiles[slot].active && self.profiles[slot].domain_id == domain_id {
            self.profiles[slot].page_fault_burst = self.profiles[slot].page_fault_burst.saturating_add(1);
        }
    }

    #[inline]
    pub fn record_ring_drop(&mut self, domain_id: u64) {
        let slot = (domain_id as usize) & 63;
        if self.profiles[slot].active && self.profiles[slot].domain_id == domain_id {
            self.profiles[slot].ipc_ring_drops = self.profiles[slot].ipc_ring_drops.saturating_add(1);
        }
    }

    pub fn evaluate_and_adapt(&mut self, domain_id: u64, is_interactive_ui: bool) -> (BehavioralVerdict, u32) {
        let slot = (domain_id as usize) & 63;
        if !self.profiles[slot].active || self.profiles[slot].domain_id != domain_id {
            return (BehavioralVerdict::Healthy, Self::BASE_QUANTUM_TICKS);
        }

        let p = &mut self.profiles[slot];
        let features: [Q16; 4] = [
            q16_from_int((p.syscall_rate.min(255)) as i32),
            q16_from_int((p.cap_violations.min(32)) as i32),
            q16_from_int((p.page_fault_burst.min(64)) as i32),
            q16_from_int((p.ipc_ring_drops.min(64)) as i32),
        ];

        let instant_score = self.npu.infer_threat_score(&features, &self.weights, self.bias);
        p.ewma_risk_q16 = ((p.ewma_risk_q16 * 3) + instant_score) >> 2;

        p.syscall_rate >>= 1;
        p.page_fault_burst >>= 1;
        p.ipc_ring_drops >>= 1;

        if p.ewma_risk_q16 >= Self::QUARANTINE_THRESHOLD || p.cap_violations >= 2 {
            if p.verdict != BehavioralVerdict::Quarantined {
                self.total_quarantined = self.total_quarantined.saturating_add(1);
            }
            p.verdict = BehavioralVerdict::Quarantined;
            p.recommended_quantum_ticks = 0;
        } else if p.ewma_risk_q16 >= Self::THROTTLE_THRESHOLD {
            p.verdict = BehavioralVerdict::Throttled;
            p.recommended_quantum_ticks = Self::THROTTLE_QUANTUM_TICKS;
        } else {
            p.verdict = BehavioralVerdict::Healthy;
            p.recommended_quantum_ticks = if is_interactive_ui {
                Self::BOOST_QUANTUM_TICKS
            } else {
                Self::BASE_QUANTUM_TICKS
            };
        }

        (p.verdict, p.recommended_quantum_ticks)
    }

    pub fn get_domain_snapshot(&self, domain_id: u64) -> Option<DomainBehaviorProfile> {
        let slot = (domain_id as usize) & 63;
        let p = self.profiles[slot];
        if p.active && p.domain_id == domain_id {
            Some(p)
        } else {
            None
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_cap_violation_triggers_quarantine() {
        let mut shield = AiBehavioralShield::new();
        shield.register_domain(42);
        shield.record_capability_violation(42);
        shield.record_capability_violation(42);
        let (verdict, quantum) = shield.evaluate_and_adapt(42, false);
        assert_eq!(verdict, BehavioralVerdict::Quarantined);
        assert_eq!(quantum, 0);
    }
}
"""

def patch_ai_shield(root: Path):
    proc_dir = root / "crates" / "abanto-kernel" / "src" / "proc"
    if not proc_dir.exists():
        print(f"[ERROR] Kernel proc directory not found: {proc_dir}")
        sys.exit(1)

    shield_file = proc_dir / "ai_shield.rs"
    shield_file.write_text(AI_SHIELD_RS, encoding="utf-8")
    print(f"  + Created {shield_file}")

    mod_rs = proc_dir / "mod.rs"
    if mod_rs.exists():
        text = mod_rs.read_text(encoding="utf-8")
        if "pub mod ai_shield;" not in text:
            text = "pub mod ai_shield;
" + text
            mod_rs.write_text(text, encoding="utf-8")
            print(f"  + Registered `pub mod ai_shield;` in {mod_rs}")

    print("[AI-SHIELD] Ring-0 AI Behavioral Shield & Adaptive Scheduler generated successfully!")

if __name__ == "__main__":
    project_root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("abanto-kernel-v8.0")
    print(f"[AI-SHIELD] Installing into: {project_root}")
    patch_ai_shield(project_root)
