//! Pure-Rust IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial) used for ZIP verification.

const POLY: u32 = 0xEDB8_8320;

/// Incremental IEEE CRC-32 hasher.
#[derive(Debug, Clone, Copy, Default)]
pub struct Crc32Hasher {
    state: u32,
}

impl Crc32Hasher {
    /// Creates a new hasher initialized to `0`.
    #[must_use]
    pub const fn new() -> Self {
        Self { state: 0 }
    }

    /// Updates the running CRC-32 with `bytes`.
    pub fn update(&mut self, bytes: &[u8]) {
        let mut crc = !self.state;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (POLY & mask);
            }
        }
        self.state = !crc;
    }

    /// Returns the finalized CRC-32 checksum.
    #[must_use]
    pub const fn finalize(self) -> u32 {
        self.state
    }
}

/// Computes the IEEE CRC-32 checksum of `bytes`.
#[must_use]
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut h = Crc32Hasher::new();
    h.update(bytes);
    h.finalize()
}
