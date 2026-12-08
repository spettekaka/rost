use core::net::Ipv4Addr;

use super::*;
use crate::virtio::net::proto::NetError;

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

    pub fn new_checked(bytes: T) -> Result<Self, NetError> {
        let pkt = Self::new_unchecked(bytes);
        pkt.check_len()?;
        Ok(pkt)
    }

    fn check_len(&self) -> Result<(), NetError> {
        let len = self.bytes.as_ref().len();

        if len < field::DST_ADDR.end {
            return Err(NetError::InvalidLength);
        }
        if len < self.header_len() as usize {
            return Err(NetError::InvalidLength);
        }
        if (len as u16) < self.total_length() {
            return Err(NetError::InvalidLength);
        }
        if self.header_len() as u16 > self.total_length() {
            return Err(NetError::InvalidLength);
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
        let bytes: [u8; 2] = self.bytes.as_ref()[field::FLG_OFF]
            .as_ref()
            .try_into()
            .expect("Invalid Ipv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn src_addr(&self) -> Ipv4Addr {
        let bytes: [u8; 4] = self.bytes.as_ref()[field::SRC_ADDR]
            .as_ref()
            .try_into()
            .expect("Invalid ArpPacket");
        Ipv4Addr::from_octets(bytes)
    }

    pub fn dst_addr(&self) -> Ipv4Addr {
        let bytes: [u8; 4] = self.bytes.as_ref()[field::DST_ADDR]
            .as_ref()
            .try_into()
            .expect("Invalid ArpPacket");
        Ipv4Addr::from_octets(bytes)
    }

    pub fn verify_checksum(&self) -> bool {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::CHECKSUM]
            .as_ref()
            .try_into()
            .expect("Invalid ArpPacket");
        let checksum = u16::from_be_bytes(bytes);
        self.calc_checksum() == checksum
    }

    pub fn calc_checksum(&self) -> u16 {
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

        !(sum as u16)
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> Ipv4Packet<T> {
    pub fn set_version(&mut self, ver: u8) {
        let data = self.bytes.as_mut();
        let byte = data[field::VER_IHL];
        data[field::VER_IHL] = (byte & !0xF0) | ((ver & 0xF0) << 4)
    }

    pub fn set_header_len(&mut self, len: u8) {
        let data = self.bytes.as_mut();
        let byte = data[field::VER_IHL];
        data[field::VER_IHL] = (byte & !0x0F) | ((len / 4) & 0x0F)
    }

    pub fn set_dscp(&mut self, val: u8) {
        let data = self.bytes.as_mut();
        let byte = data[field::DSCP_ECN];
        data[field::VER_IHL] = (byte & !0xFC) | (val << 2)
    }

    pub fn set_ecn(&mut self, val: u8) {
        let data = self.bytes.as_mut();
        let byte = data[field::DSCP_ECN];
        data[field::VER_IHL] = (byte & !0x03) | (val & 0x03)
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
        self.bytes.as_mut()[10..12].copy_from_slice(&checksum.to_be_bytes());
    }

    pub fn payload_mut(&mut self) -> &mut [u8] {
        let range = self.header_len() as usize..self.total_length() as usize;
        let bytes = self.bytes.as_mut();
        &mut bytes[range]
    }
}

#[derive(Debug, Clone, Copy)]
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

    pub fn parse<T: AsRef<[u8]>>(pkt: &Ipv4Packet<T>) -> Result<Self, NetError> {
        if pkt.version() != 4 {
            return Err(NetError::MalforedPacket);
        }

        if !pkt.verify_checksum() {
            return Err(NetError::InvalidChecksum);
        }

        let ttl = pkt.ttl();
        let next_hdr = pkt.next_header();
        let len = pkt.total_length();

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
