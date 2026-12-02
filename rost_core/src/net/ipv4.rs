pub const IPV4_HDR_LEN: usize = 20;
pub struct Ipv4Frame<T: AsRef<[u8]>> {
    bytes: T,
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Ipv4Frame<T> {
    pub fn set_ipv4_checksum(&mut self) {
        let mut sum: u32 = self
            .bytes
            .as_ref()
            .chunks_exact(2)
            .enumerate()
            // Index 5 corresponds to bytes 10 and 11 (the checksum field)
            .filter(|&(idx, _)| idx != 5)
            .map(|(_, chunk)| u16::from_be_bytes([chunk[0], chunk[1]]) as u32)
            .sum();

        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        let checksum = !(sum as u16);
        self.bytes.as_mut()[10..12].copy_from_slice(&checksum.to_be_bytes());
    }
}
