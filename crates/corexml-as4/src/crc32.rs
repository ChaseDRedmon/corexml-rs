//! Pure-Rust, zero-`unsafe`, slicing-by-8 IEEE 802.3 CRC-32 (RFC 1952) implementation.

use std::sync::LazyLock;

const POLYNOMIAL: u32 = 0xEDB8_8320;

static TABLES: LazyLock<[[u32; 256]; 8]> = LazyLock::new(|| {
    let mut tables = [[0u32; 256]; 8];
    if let Some(t0) = tables.first_mut() {
        for (i, slot) in t0.iter_mut().enumerate() {
            let mut crc = i as u32;
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ POLYNOMIAL;
                } else {
                    crc >>= 1;
                }
            }
            *slot = crc;
        }
    }

    for t in 1..8 {
        for j in 0..256 {
            let prev = tables
                .get(t - 1)
                .and_then(|row| row.get(j))
                .copied()
                .unwrap_or(0);
            let low = tables
                .first()
                .and_then(|row| row.get((prev & 0xFF) as usize))
                .copied()
                .unwrap_or(0);
            if let Some(dst) = tables.get_mut(t).and_then(|row| row.get_mut(j)) {
                *dst = (prev >> 8) ^ low;
            }
        }
    }

    tables
});

/// Updates a running IEEE 802.3 CRC-32 checksum over `data` using slicing-by-8.
#[must_use]
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    if data.is_empty() {
        return crc;
    }
    let tables = &*TABLES;
    let mut c = !crc;
    let (chunks, remainder) = data.as_chunks::<8>();
    for &[b0, b1, b2, b3, b4, b5, b6, b7] in chunks {
        let d0 = u32::from_le_bytes([b0, b1, b2, b3]) ^ c;
        let d1 = u32::from_le_bytes([b4, b5, b6, b7]);
        let t7 = tables
            .get(7)
            .and_then(|t| t.get((d0 & 0xFF) as usize))
            .copied()
            .unwrap_or(0);
        let t6 = tables
            .get(6)
            .and_then(|t| t.get(((d0 >> 8) & 0xFF) as usize))
            .copied()
            .unwrap_or(0);
        let t5 = tables
            .get(5)
            .and_then(|t| t.get(((d0 >> 16) & 0xFF) as usize))
            .copied()
            .unwrap_or(0);
        let t4 = tables
            .get(4)
            .and_then(|t| t.get(((d0 >> 24) & 0xFF) as usize))
            .copied()
            .unwrap_or(0);
        let t3 = tables
            .get(3)
            .and_then(|t| t.get((d1 & 0xFF) as usize))
            .copied()
            .unwrap_or(0);
        let t2 = tables
            .get(2)
            .and_then(|t| t.get(((d1 >> 8) & 0xFF) as usize))
            .copied()
            .unwrap_or(0);
        let t1 = tables
            .get(1)
            .and_then(|t| t.get(((d1 >> 16) & 0xFF) as usize))
            .copied()
            .unwrap_or(0);
        let t0 = tables
            .first()
            .and_then(|t| t.get(((d1 >> 24) & 0xFF) as usize))
            .copied()
            .unwrap_or(0);
        c = t7 ^ t6 ^ t5 ^ t4 ^ t3 ^ t2 ^ t1 ^ t0;
    }

    for &b in remainder {
        let idx = ((c ^ u32::from(b)) & 0xFF) as usize;
        let entry = tables
            .first()
            .and_then(|t| t.get(idx))
            .copied()
            .unwrap_or(0);
        c = entry ^ (c >> 8);
    }

    !c
}

/// Computes the one-shot IEEE 802.3 CRC-32 checksum over `data`.
#[must_use]
pub fn crc32_compute(data: &[u8]) -> u32 {
    crc32_update(0, data)
}
