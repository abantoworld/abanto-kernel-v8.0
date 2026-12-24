use crate::drivers::BlockError;

/// Engine 09: RAE-X — Resource & Adaptive Engine (32 MiB / 32,768 KiB Dynamic Ceiling)
pub struct ResourceAdaptiveEngine {
    ceiling_kib: u32,
    subsystem_kib: [u32; 16],
}

impl ResourceAdaptiveEngine {
    pub const fn new() -> Self {
        Self {
            ceiling_kib: crate::AFS_V24_RAM_BUDGET_KIB,
            subsystem_kib: [0u32; 16],
        }
    }

    pub fn request_budget(&mut self, engine_index: usize, kib: u32) -> Result<(), BlockError> {
        if engine_index >= 16 {
            return Err(BlockError::OutOfBounds);
        }
        let current_other: u32 = self
            .subsystem_kib
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != engine_index)
            .map(|(_, &v)| v)
            .sum();
        if current_other.saturating_add(kib) > self.ceiling_kib {
            return Err(BlockError::BudgetExceeded);
        }
        self.subsystem_kib[engine_index] = kib;
        Ok(())
    }

    pub fn total_allocated_kib(&self) -> u32 {
        self.subsystem_kib.iter().sum()
    }
}
