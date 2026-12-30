#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

#[must_use]
pub fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    debug_assert!(b > 0 && b <= 32);

    let mut result = Vec::with_capacity(out_len);
    let mask = (1u64 << b) - 1;

    let mut bits: u64 = 0;
    let mut num_bits: usize = 0;
    let mut byte_idx: usize = 0;

    for _ in 0..out_len {
        while num_bits < b && byte_idx < x.len() {
            bits = (bits << 8) | u64::from(x[byte_idx]);
            num_bits += 8;
            byte_idx += 1;
        }

        if num_bits >= b {
            num_bits -= b;
            result.push(((bits >> num_bits) & mask) as u32);
        } else {
            result.push(((bits << (b - num_bits)) & mask) as u32);
            num_bits = 0;
        }
    }

    result
}

#[must_use]
pub fn wots_checksum(msg: &[u32], w: u32) -> u32 {
    let mut csum: u32 = 0;
    for &m in msg {
        csum += w - 1 - m;
    }
    csum
}

#[cfg(test)]
#[allow(clippy::unreadable_literal)]
mod tests {
    use super::*;
    use alloc::vec;

    fn to_int(x: &[u8]) -> u64 {
        let mut total: u64 = 0;
        for &byte in x {
            total = (total << 8) | u64::from(byte);
        }
        total
    }

    fn to_byte<const N: usize>(x: u64) -> [u8; N] {
        let mut result = [0u8; N];
        let mut val = x;
        for i in (0..N).rev() {
            result[i] = (val & 0xFF) as u8;
            val >>= 8;
        }
        result
    }

    fn concat(slices: &[&[u8]]) -> Vec<u8> {
        let total_len: usize = slices.iter().map(|s| s.len()).sum();
        let mut result = Vec::with_capacity(total_len);
        for slice in slices {
            result.extend_from_slice(slice);
        }
        result
    }

    #[test]
    fn test_to_int() {
        assert_eq!(to_int(&[0x01, 0x02, 0x03, 0x04]), 0x01020304);
        assert_eq!(to_int(&[0xFF]), 0xFF);
        assert_eq!(to_int(&[]), 0);
    }

    #[test]
    fn test_to_byte() {
        assert_eq!(to_byte::<4>(0x01020304), [0x01, 0x02, 0x03, 0x04]);
        assert_eq!(to_byte::<2>(0xFF), [0x00, 0xFF]);
        assert_eq!(to_byte::<1>(0x100), [0x00]);
    }

    #[test]
    fn test_base_2b_4bit() {
        let result = base_2b(&[0xAB], 4, 2);
        assert_eq!(result, vec![0xA, 0xB]);
    }

    #[test]
    fn test_base_2b_8bit() {
        let result = base_2b(&[0x12, 0x34], 8, 2);
        assert_eq!(result, vec![0x12, 0x34]);
    }

    #[test]
    fn test_wots_checksum() {
        assert_eq!(wots_checksum(&[0, 0, 0, 0], 16), 60);

        assert_eq!(wots_checksum(&[15, 15, 15, 15], 16), 0);

        assert_eq!(wots_checksum(&[8, 8, 8, 8], 16), 28);
    }

    #[test]
    fn test_concat() {
        let a = [1u8, 2, 3];
        let b = [4u8, 5];
        let c = [6u8];
        assert_eq!(concat(&[&a, &b, &c]), vec![1, 2, 3, 4, 5, 6]);
    }
}
