use core::net::Ipv4Addr;

use super::*;

const IP_DF: u16 = 0x4000;
pub const IPV4_HDR_LEN: usize = 20;

mod field {
    use core::ops::Range;

    pub const VER_IHL: usize = 0;
    pub const DSCP_ECN: usize = 1;
    pub const LENGTH: Range<usize> = 2..4;
    pub const IDENT: Range<usize> = 4..6;
    pub const FLG_OFF: Range<usize> = 6..8;
    pub const TTL: usize = 8;
    pub const PROTOCOL: usize = 9;
    pub const CHECKSUM: Range<usize> = 10..12;
    pub const SRC_ADDR: Range<usize> = 12..16;
    pub const DST_ADDR: Range<usize> = 16..20;
}

pub struct Ipv4Packet<T: AsRef<[u8]>> {
    bytes: T,
}

impl<T: AsRef<[u8]>> Ipv4Packet<T> {
    pub fn new_unchecked(bytes: T) -> Self {
        Self { bytes }
    }

    pub fn new_checked(bytes: T) -> Result<Self, ParserError> {
        let pkt = Self::new_unchecked(bytes);
        pkt.check_len()?;
        Ok(pkt)
    }

    fn check_len(&self) -> Result<(), ParserError> {
        let len = self.bytes.as_ref().len();

        if len < field::DST_ADDR.end {
            return Err(ParserError::InvalidLength);
        }
        let header_len = self.header_len() as usize;
        if header_len < field::DST_ADDR.end || len < header_len {
            return Err(ParserError::InvalidLength);
        }
        let total_len = self.total_length() as usize;
        if len < total_len || header_len > total_len {
            return Err(ParserError::InvalidLength);
        }

        Ok(())
    }

    pub fn into_inner(self) -> T {
        self.bytes
    }

    pub fn version(&self) -> u8 {
        let data = self.bytes.as_ref();
        data[field::VER_IHL] >> 4
    }

    pub fn header_len(&self) -> u8 {
        let data = self.bytes.as_ref();
        (data[field::VER_IHL] & 0x0F) * 4
    }

    pub fn dscp(&self) -> u8 {
        let data = self.bytes.as_ref();
        data[field::DSCP_ECN] >> 2
    }

    pub fn ecn(&self) -> u8 {
        let data = self.bytes.as_ref();
        data[field::DSCP_ECN] & 0x03
    }

    pub fn total_length(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::LENGTH]
            .as_ref()
            .try_into()
            .expect("Invalid Ipv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn ident(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::IDENT]
            .as_ref()
            .try_into()
            .expect("Invalid Ipv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn df(&self) -> bool {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::FLG_OFF]
            .as_ref()
            .try_into()
            .expect("Invalid Ipv4Packet");
        let flags = u16::from_be_bytes(bytes);
        (flags & IP_DF) != 0
    }

    pub fn next_header(&self) -> u8 {
        let data = self.bytes.as_ref();
        data[field::PROTOCOL]
    }

    pub fn ttl(&self) -> u8 {
        let data = self.bytes.as_ref();
        data[field::TTL]
    }

    /// Return the header checksum field.
    #[inline]
    pub fn checksum(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::CHECKSUM]
            .as_ref()
            .try_into()
            .expect("Invalid Ipv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn src_addr(&self) -> Ipv4Addr {
        let bytes: [u8; 4] = self.bytes.as_ref()[field::SRC_ADDR]
            .as_ref()
            .try_into()
            .expect("Invalid Ipv4Packet");
        Ipv4Addr::from_octets(bytes)
    }

    pub fn dst_addr(&self) -> Ipv4Addr {
        let bytes: [u8; 4] = self.bytes.as_ref()[field::DST_ADDR]
            .as_ref()
            .try_into()
            .expect("Invalid Ipv4Packet");
        Ipv4Addr::from_octets(bytes)
    }

    pub fn verify_checksum(&self) -> bool {
        self.calc_checksum() == self.checksum()
    }

    pub fn calc_checksum(&self) -> u16 {
        let header = &self.bytes.as_ref()[..self.header_len() as usize];
        let mut sum: u32 = header
            .chunks_exact(2)
            .enumerate()
            // Index 5 corresponds to bytes 10 and 11 (the checksum field)
            .filter(|&(idx, _)| idx != 5)
            .map(|(_, chunk)| u16::from_be_bytes([chunk[0], chunk[1]]) as u32)
            .sum();

        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        !(sum as u16)
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> Ipv4Packet<&'a T> {
    pub fn payload(&self) -> &'a [u8] {
        let range = self.header_len() as usize..self.total_length() as usize;
        &self.bytes.as_ref()[range]
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Ipv4Packet<T> {
    pub fn set_version(&mut self, ver: u8) {
        let data = self.bytes.as_mut();
        let byte = data[field::VER_IHL];
        data[field::VER_IHL] = (byte & !0xF0) | ((ver & 0x0F) << 4)
    }

    pub fn set_header_len(&mut self, len: u8) {
        let data = self.bytes.as_mut();
        let byte = data[field::VER_IHL];
        data[field::VER_IHL] = (byte & !0x0F) | ((len / 4) & 0x0F)
    }

    pub fn set_dscp(&mut self, val: u8) {
        let data = self.bytes.as_mut();
        let byte = data[field::DSCP_ECN];
        data[field::DSCP_ECN] = (byte & !0xFC) | (val << 2)
    }

    pub fn set_ecn(&mut self, val: u8) {
        let data = self.bytes.as_mut();
        let byte = data[field::DSCP_ECN];
        data[field::DSCP_ECN] = (byte & !0x03) | (val & 0x03)
    }

    pub fn set_length(&mut self, length: u16) {
        let data = self.bytes.as_mut();
        data[field::LENGTH].copy_from_slice(&u16::to_be_bytes(length));
    }

    pub fn set_ttl(&mut self, value: u8) {
        let data = self.bytes.as_mut();
        data[field::TTL] = value;
    }

    pub fn set_next_header(&mut self, value: u8) {
        let data = self.bytes.as_mut();
        data[field::PROTOCOL] = value;
    }

    pub fn set_src_addr(&mut self, addr: Ipv4Addr) {
        let bytes = &mut self.bytes.as_mut()[field::SRC_ADDR];
        bytes.copy_from_slice(&addr.octets());
    }

    pub fn set_dst_addr(&mut self, addr: Ipv4Addr) {
        let bytes = &mut self.bytes.as_mut()[field::DST_ADDR];
        bytes.copy_from_slice(&addr.octets());
    }

    pub fn set_ipv4_checksum(&mut self) {
        let checksum = self.calc_checksum();
        self.bytes.as_mut()[field::CHECKSUM].copy_from_slice(&checksum.to_be_bytes());
    }

    pub fn payload_mut(&mut self) -> &mut [u8] {
        let range = self.header_len() as usize..self.total_length() as usize;
        let bytes = self.bytes.as_mut();
        &mut bytes[range]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repr {
    pub ttl: u8,
    pub next_hdr: u8,
    pub len: u16,
    pub src_addr: Ipv4Addr,
    pub dst_addr: Ipv4Addr,
}

impl Repr {
    pub const fn buffer_len(&self) -> usize {
        field::DST_ADDR.end
    }

    pub fn parse<T: AsRef<[u8]>>(pkt: &Ipv4Packet<T>) -> Result<Self, ParserError> {
        if pkt.version() != 4 {
            return Err(ParserError::Malformed);
        }

        if !pkt.verify_checksum() {
            return Err(ParserError::InvalidChecksum);
        }

        let ttl = pkt.ttl();
        let next_hdr = pkt.next_header();
        let len = pkt
            .total_length()
            .checked_sub(pkt.header_len() as u16)
            .ok_or(ParserError::InvalidLength)?;

        let src_addr = pkt.src_addr();
        let dst_addr = pkt.dst_addr();

        Ok(Self {
            ttl,
            next_hdr,
            len,
            src_addr,
            dst_addr,
        })
    }

    pub fn emit<T: AsRef<[u8]> + AsMut<[u8]>>(&self, pkt: &mut Ipv4Packet<T>) {
        pkt.set_version(4);
        pkt.set_header_len(field::DST_ADDR.end as u8);
        pkt.set_dscp(0);
        pkt.set_ecn(0);
        pkt.set_length(self.len + pkt.header_len() as u16);
        pkt.set_next_header(self.next_hdr);
        pkt.set_ttl(self.ttl);
        pkt.set_src_addr(self.src_addr);
        pkt.set_dst_addr(self.dst_addr);
        pkt.set_ipv4_checksum();
    }
}

impl Display for Repr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "IPv4 src={} dst={} proto={}, len:{}",
            self.src_addr, self.dst_addr, self.next_hdr, self.len
        )
    }
}

impl<T: AsRef<[u8]> + ?Sized> Display for Ipv4Packet<&T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match Repr::parse(self) {
            Ok(repr) => write!(f, "{repr}"),
            Err(_) => write!(f, "Invalid Ipv4 packet"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 1);
    const DST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 0, 199);

    // Well-known RFC 1071 / Wikipedia IPv4 header example:
    // Version=4, IHL=5 (20 bytes), DSCP=0, ECN=0, Total Length=115 (0x0073),
    // Identification=0x0000, Flags=DF (0x4000), TTL=64 (0x40), Protocol=UDP (17 / 0x11),
    // Checksum=0xb861, Src=192.168.0.1, Dst=192.168.0.199
    const SAMPLE_HEADER: [u8; 20] = [
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00,
        0x01, 0xc0, 0xa8, 0x00, 0xc7,
    ];

    fn make_sample_packet_with_payload() -> [u8; 115] {
        let mut buf = [0xAAu8; 115];
        buf[..20].copy_from_slice(&SAMPLE_HEADER);
        buf
    }

    #[test]
    fn test_parse_known_wire_vector() {
        let buf = make_sample_packet_with_payload();
        let pkt = Ipv4Packet::new_checked(&buf[..]).unwrap();

        assert_eq!(pkt.version(), 4);
        assert_eq!(pkt.header_len(), 20);
        assert_eq!(pkt.dscp(), 0);
        assert_eq!(pkt.ecn(), 0);
        assert_eq!(pkt.total_length(), 115);
        assert_eq!(pkt.ident(), 0);
        assert!(pkt.df());
        assert_eq!(pkt.ttl(), 64);
        assert_eq!(pkt.next_header(), 17);
        assert_eq!(pkt.checksum(), 0xb861);
        assert_eq!(pkt.src_addr(), SRC_IP);
        assert_eq!(pkt.dst_addr(), DST_IP);
        assert_eq!(pkt.calc_checksum(), 0xb861);
        assert!(pkt.verify_checksum());
    }

    #[test]
    fn test_new_checked_length_validation() {
        // Too short (< 20 bytes)
        assert_eq!(
            Ipv4Packet::new_checked(&[][..]).err(),
            Some(ParserError::InvalidLength)
        );
        assert_eq!(
            Ipv4Packet::new_checked(&[0u8; 19][..]).err(),
            Some(ParserError::InvalidLength)
        );

        // IHL < 5 (header_len = 0 and header_len = 16)
        let mut bad_ihl = [0u8; 20];
        bad_ihl[0] = 0x40;
        bad_ihl[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(
            Ipv4Packet::new_checked(&bad_ihl[..]).err(),
            Some(ParserError::InvalidLength)
        );
        bad_ihl[0] = 0x44;
        assert_eq!(
            Ipv4Packet::new_checked(&bad_ihl[..]).err(),
            Some(ParserError::InvalidLength)
        );

        // total_length < header_len
        let mut bad_total = SAMPLE_HEADER;
        bad_total[2..4].copy_from_slice(&16u16.to_be_bytes());
        assert_eq!(
            Ipv4Packet::new_checked(&bad_total[..]).err(),
            Some(ParserError::InvalidLength)
        );

        // Buffer shorter than total_length (header says 115, buffer is 20)
        assert_eq!(
            Ipv4Packet::new_checked(&SAMPLE_HEADER[..]).err(),
            Some(ParserError::InvalidLength)
        );

        // Buffer longer than total_length (e.g. Ethernet frame padding) is valid
        let mut padded = [0u8; 128];
        padded[..115].copy_from_slice(&make_sample_packet_with_payload());
        assert!(Ipv4Packet::new_checked(&padded[..]).is_ok());
    }

    #[test]
    fn test_getters_and_setters_isolation() {
        let mut buf = [0u8; 28];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf[..]);

        pkt.set_version(4);
        pkt.set_header_len(20);
        pkt.set_dscp(0b101110); // EF (46)
        pkt.set_ecn(0b11); // CE (3)
        pkt.set_length(28);
        pkt.set_ttl(64);
        pkt.set_next_header(6); // TCP
        pkt.set_src_addr(SRC_IP);
        pkt.set_dst_addr(DST_IP);
        pkt.payload_mut().copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        pkt.set_ipv4_checksum();

        // Verify getters
        assert_eq!(pkt.version(), 4);
        assert_eq!(pkt.header_len(), 20);
        assert_eq!(pkt.dscp(), 0b101110);
        assert_eq!(pkt.ecn(), 0b11);
        assert_eq!(pkt.total_length(), 28);
        assert_eq!(pkt.ttl(), 64);
        assert_eq!(pkt.next_header(), 6);
        assert_eq!(pkt.src_addr(), SRC_IP);
        assert_eq!(pkt.dst_addr(), DST_IP);
        assert!(pkt.verify_checksum());

        // Verify wire bytes directly (ensures DSCP/ECN didn't clobber VER_IHL)
        let inner = pkt.into_inner();
        assert_eq!(inner[0], 0x45);
        assert_eq!(inner[1], (0b101110 << 2) | 0b11);
        assert_eq!(&inner[2..4], &28u16.to_be_bytes());
        assert_eq!(inner[8], 64);
        assert_eq!(inner[9], 6);
        assert_eq!(&inner[12..16], &SRC_IP.octets());
        assert_eq!(&inner[16..20], &DST_IP.octets());
        assert_eq!(&inner[20..28], &[1, 2, 3, 4, 5, 6, 7, 8]);
    }

    #[test]
    fn test_checksum_with_options_and_corruption() {
        // 24-byte header (IHL = 6) + 4-byte payload
        let mut buf = [0u8; 28];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf[..]);
        pkt.set_version(4);
        pkt.set_header_len(24);
        pkt.set_length(28);
        pkt.set_ttl(64);
        pkt.set_next_header(17);
        pkt.set_src_addr(SRC_IP);
        pkt.set_dst_addr(DST_IP);
        pkt.payload_mut().copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        pkt.set_ipv4_checksum();

        let checked = Ipv4Packet::new_checked(&buf[..]).unwrap();
        assert!(checked.verify_checksum());

        // Modifying payload must not affect IPv4 header checksum
        buf[24] ^= 0xFF;
        assert!(Ipv4Packet::new_checked(&buf[..]).unwrap().verify_checksum());

        // Flipping a bit in the header must invalidate checksum
        buf[8] ^= 0x01;
        assert!(!Ipv4Packet::new_checked(&buf[..]).unwrap().verify_checksum());
    }

    #[test]
    fn test_repr_emit_and_parse_roundtrip() {
        let repr = Repr {
            ttl: 64,
            next_hdr: 17,
            len: 8,
            src_addr: SRC_IP,
            dst_addr: DST_IP,
        };
        assert_eq!(repr.buffer_len(), IPV4_HDR_LEN);

        let mut buf = [0u8; IPV4_HDR_LEN + 8];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf[..]);
        repr.emit(&mut pkt);
        pkt.payload_mut().copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);

        let parsed_pkt = Ipv4Packet::new_checked(&buf[..]).unwrap();
        assert!(parsed_pkt.verify_checksum());
        assert_eq!(parsed_pkt.total_length(), (IPV4_HDR_LEN + 8) as u16);

        let parsed = Repr::parse(&parsed_pkt).unwrap();
        assert_eq!(parsed, repr);
    }

    #[test]
    fn test_repr_parse_errors() {
        // Invalid version
        let mut bad_ver = make_sample_packet_with_payload();
        bad_ver[0] = 0x65; // version 6, IHL 5
        let pkt = Ipv4Packet::new_checked(&bad_ver[..]).unwrap();
        assert_eq!(Repr::parse(&pkt), Err(ParserError::Malformed));

        // Invalid checksum
        let mut bad_csum = make_sample_packet_with_payload();
        bad_csum[10] ^= 0xFF;
        let pkt = Ipv4Packet::new_checked(&bad_csum[..]).unwrap();
        assert_eq!(Repr::parse(&pkt), Err(ParserError::InvalidChecksum));
    }

    #[test]
    fn test_display_repr_and_packet() {
        let buf = make_sample_packet_with_payload();
        let pkt = Ipv4Packet::new_checked(&buf[..]).unwrap();
        let repr = Repr::parse(&pkt).unwrap();

        let expected = "IPv4 src=192.168.0.1 dst=192.168.0.199 proto=17, len:95";
        assert_eq!(format!("{repr}"), expected);
        assert_eq!(format!("{pkt}"), expected);

        let mut bad = buf;
        bad[10] ^= 0xFF;
        let bad_pkt = Ipv4Packet::new_checked(&bad[..]).unwrap();
        assert_eq!(format!("{bad_pkt}"), "Invalid Ipv4 packet");
    }
}
