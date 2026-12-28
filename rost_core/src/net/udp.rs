use core::net::Ipv4Addr;

use super::*;

pub const UDP_HDR_LEN: usize = 8;
const UDP_PROTO: u8 = 17;

mod field {
    use core::ops::Range;

    pub const SRC_PORT: Range<usize> = 0..2;
    pub const DST_PORT: Range<usize> = 2..4;
    pub const LENGTH: Range<usize> = 4..6;
    pub const CHECKSUM: Range<usize> = 6..8;
}

pub struct UdpPacket<T: AsRef<[u8]>> {
    bytes: T,
}

impl<T: AsRef<[u8]>> UdpPacket<T> {
    pub fn new_unchecked(bytes: T) -> Self {
        Self { bytes }
    }

    pub fn new_checked(bytes: T) -> Result<Self, ParserError> {
        let pkt = Self::new_unchecked(bytes);
        pkt.check_len()?;
        Ok(pkt)
    }

    pub fn check_len(&self) -> Result<(), ParserError> {
        let len = self.bytes.as_ref().len();

        if len < field::CHECKSUM.end {
            return Err(ParserError::InvalidLength);
        }
        let udp_len = self.length() as usize;
        if udp_len < field::CHECKSUM.end || len < udp_len {
            return Err(ParserError::InvalidLength);
        }

        Ok(())
    }

    pub fn src_port(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::SRC_PORT]
            .as_ref()
            .try_into()
            .expect("Invalid UdpPacket");
        u16::from_be_bytes(bytes)
    }

    pub fn dst_port(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::DST_PORT]
            .as_ref()
            .try_into()
            .expect("Invalid UdpPacket");
        u16::from_be_bytes(bytes)
    }

    pub fn length(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::LENGTH]
            .as_ref()
            .try_into()
            .expect("Invalid UdpPacket");
        u16::from_be_bytes(bytes)
    }

    pub fn header_len(&self) -> usize {
        field::CHECKSUM.end
    }

    pub fn checksum(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::CHECKSUM]
            .as_ref()
            .try_into()
            .expect("Invalid UdpPacket");
        u16::from_be_bytes(bytes)
    }

    pub fn verify_checksum(&self, src_addr: Ipv4Addr, dst_addr: Ipv4Addr) -> bool {
        if self.checksum() == 0 {
            return true;
        }
        let udp_len = self.length();
        let bytes = &self.bytes.as_ref()[..udp_len as usize];
        let sum = checksum::ipv4_pseudo_header(&src_addr, &dst_addr, UDP_PROTO, udp_len)
            + checksum::accumulate(bytes);
        checksum::finalize(sum) == 0
    }

    pub fn calc_checksum(&self, src_addr: &Ipv4Addr, dst_addr: &Ipv4Addr) -> u16 {
        let udp_len = self.length();
        let bytes = &self.bytes.as_ref()[..udp_len as usize];
        let sum = checksum::ipv4_pseudo_header(src_addr, dst_addr, UDP_PROTO, udp_len)
            + checksum::accumulate(&bytes[..field::CHECKSUM.start])
            + checksum::accumulate(&bytes[field::CHECKSUM.end..]);
        let csum = checksum::finalize(sum);
        if csum == 0 { 0xFFFF } else { csum }
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> UdpPacket<&'a T> {
    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        let data = self.bytes.as_ref();
        &data[self.header_len()..self.length() as usize]
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> UdpPacket<T> {
    pub fn set_src_port(&mut self, port: u16) {
        self.bytes.as_mut()[field::SRC_PORT].copy_from_slice(&port.to_be_bytes());
    }

    pub fn set_dst_port(&mut self, port: u16) {
        self.bytes.as_mut()[field::DST_PORT].copy_from_slice(&port.to_be_bytes());
    }

    pub fn set_length(&mut self, length: u16) {
        self.bytes.as_mut()[field::LENGTH].copy_from_slice(&length.to_be_bytes());
    }

    pub fn set_payload(&mut self, payload: &[u8]) {
        self.bytes.as_mut()[field::CHECKSUM.end..field::CHECKSUM.end + payload.len()]
            .copy_from_slice(payload);
    }

    pub fn set_checksum(&mut self, src_addr: &Ipv4Addr, dst_addr: &Ipv4Addr) {
        let checksum = self.calc_checksum(src_addr, dst_addr);
        self.bytes.as_mut()[field::CHECKSUM].copy_from_slice(&checksum.to_be_bytes());
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]> + ?Sized> UdpPacket<&mut T> {
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let hdr_len = self.header_len();
        let udp_len = self.length() as usize;
        let data = self.bytes.as_mut();
        &mut data[hdr_len..udp_len]
    }
}

/// A high-level representation of a User Datagram Protocol packet.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Repr<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub data: &'a [u8],
}

impl<'a> Repr<'a> {
    pub const fn buffer_len(&self) -> usize {
        field::CHECKSUM.end + self.data.len()
    }

    pub fn parse<T: AsRef<[u8]> + ?Sized>(
        pkt: &UdpPacket<&'a T>,
        src_addr: Ipv4Addr,
        dst_addr: Ipv4Addr,
    ) -> Result<Repr<'a>, ParserError> {
        pkt.check_len()?;

        if !pkt.verify_checksum(src_addr, dst_addr) {
            return Err(ParserError::InvalidChecksum);
        }

        Ok(Self {
            src_port: pkt.src_port(),
            dst_port: pkt.dst_port(),
            data: pkt.payload(),
        })
    }

    pub fn emit<T: AsRef<[u8]> + AsMut<[u8]> + ?Sized>(
        &self,
        pkt: &mut UdpPacket<&mut T>,
        src_addr: &Ipv4Addr,
        dst_addr: &Ipv4Addr,
    ) {
        pkt.set_src_port(self.src_port);
        pkt.set_dst_port(self.dst_port);
        pkt.set_length((field::CHECKSUM.end + self.data.len()) as u16);
        pkt.payload_mut().copy_from_slice(self.data);
        pkt.set_checksum(src_addr, dst_addr);
    }
}

impl<'a> Display for Repr<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "UDP src port={} dst port={} len:{}",
            self.src_port,
            self.dst_port,
            self.data.len()
        )
    }
}

impl<T: AsRef<[u8]>> Display for UdpPacket<&T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.check_len() {
            Ok(()) => write!(
                f,
                "UDP src port={} dst port={} len:{}",
                self.src_port(),
                self.dst_port(),
                self.length() as usize - self.header_len()
            ),
            Err(_) => write!(f, "Invalid UDP packet"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const DST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

    #[test]
    fn test_udp_roundtrip_even_and_odd_payload() {
        for payload in [&b""[..], &b"hello!"[..], &b"hello"[..]] {
            let repr = Repr {
                src_port: 68,
                dst_port: 67,
                data: payload,
            };
            let mut buf = vec![0u8; repr.buffer_len()];
            let mut pkt = UdpPacket::new_unchecked(&mut buf[..]);
            repr.emit(&mut pkt, &SRC_IP, &DST_IP);

            let parsed_pkt = UdpPacket::new_checked(&buf[..]).unwrap();
            assert_eq!(parsed_pkt.length() as usize, UDP_HDR_LEN + payload.len());
            assert!(parsed_pkt.verify_checksum(SRC_IP, DST_IP));
            assert!(!parsed_pkt.verify_checksum(SRC_IP, Ipv4Addr::new(10, 0, 2, 99)));

            let parsed = Repr::parse(&parsed_pkt, SRC_IP, DST_IP).unwrap();
            assert_eq!(parsed, repr);
        }
    }

    #[test]
    fn test_udp_zero_checksum_valid_on_rx() {
        let repr = Repr {
            src_port: 1234,
            dst_port: 5678,
            data: b"test",
        };
        let mut buf = vec![0u8; repr.buffer_len()];
        let mut pkt = UdpPacket::new_unchecked(&mut buf[..]);
        repr.emit(&mut pkt, &SRC_IP, &DST_IP);

        // Zero checksum means omitted in IPv4 UDP
        buf[6] = 0;
        buf[7] = 0;

        let parsed_pkt = UdpPacket::new_checked(&buf[..]).unwrap();
        assert!(parsed_pkt.verify_checksum(SRC_IP, DST_IP));
        assert_eq!(Repr::parse(&parsed_pkt, SRC_IP, DST_IP).unwrap(), repr);
    }

    #[test]
    fn test_udp_length_validation_and_padding() {
        assert_eq!(
            UdpPacket::new_checked(&[0u8; 7][..]).err(),
            Some(ParserError::InvalidLength)
        );

        // Header claims length 12, buffer has only 10 bytes
        let mut short = [0u8; 10];
        short[4..6].copy_from_slice(&12u16.to_be_bytes());
        assert_eq!(
            UdpPacket::new_checked(&short[..]).err(),
            Some(ParserError::InvalidLength)
        );

        // Header claims length 7 (< 8)
        let mut too_small = [0u8; 8];
        too_small[4..6].copy_from_slice(&7u16.to_be_bytes());
        assert_eq!(
            UdpPacket::new_checked(&too_small[..]).err(),
            Some(ParserError::InvalidLength)
        );

        // Trailing Ethernet padding must not appear in payload()
        let repr = Repr {
            src_port: 68,
            dst_port: 67,
            data: b"abc",
        };
        let mut buf = vec![0xAAu8; repr.buffer_len() + 6];
        {
            let slice = &mut buf[..repr.buffer_len()];
            let mut pkt = UdpPacket::new_unchecked(slice);
            repr.emit(&mut pkt, &SRC_IP, &DST_IP);
        }
        let parsed_pkt = UdpPacket::new_checked(&buf[..]).unwrap();
        assert_eq!(parsed_pkt.payload(), b"abc");
        assert!(parsed_pkt.verify_checksum(SRC_IP, DST_IP));
    }
}
