use core::net::Ipv4Addr;

pub fn accumulate(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);

    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    sum
}

pub fn ipv4_pseudo_header(src: &Ipv4Addr, dst: &Ipv4Addr, proto: u8, len: u16) -> u32 {
    accumulate(&src.octets()) + accumulate(&dst.octets()) + proto as u32 + len as u32
}

pub fn finalize(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn data(bytes: &[u8]) -> u16 {
    finalize(accumulate(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_accumulate_even_and_odd() {
        assert_eq!(accumulate(&[]), 0);
        assert_eq!(accumulate(&[0x01, 0x02]), 0x0102);
        assert_eq!(accumulate(&[0x01, 0x02, 0x03]), 0x0102 + 0x0300);
        assert_eq!(accumulate(&[0xFF]), 0xFF00);
    }

    #[test]
    fn test_data_rfc1071_ipv4_header() {
        let header: [u8; 20] = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(data(&header), 0);

        let mut zeroed = header;
        zeroed[10] = 0;
        zeroed[11] = 0;
        assert_eq!(data(&zeroed), 0xb861);
    }

    #[test]
    fn test_ipv4_pseudo_header() {
        let src = Ipv4Addr::new(192, 168, 0, 1);
        let dst = Ipv4Addr::new(192, 168, 0, 199);
        let sum = ipv4_pseudo_header(&src, &dst, 17, 13);
        assert_eq!(sum, 0xc0a8 + 0x0001 + 0xc0a8 + 0x00c7 + 17 + 13);
    }

    #[test]
    fn test_finalize_carry_folding() {
        // 0x1FFFF -> 0x10000 -> 0x0001 -> !0x0001 = 0xFFFE
        assert_eq!(finalize(0x1FFFF), 0xFFFE);
        // 0x2FFFD -> 0xFFFF -> !0xFFFF = 0x0000
        assert_eq!(finalize(0x2FFFD), 0x0000);
    }
}
