use core::{fmt::Display, net::Ipv4Addr};

use crate::net::{EtherType, MacAddr};

use super::ParserError;

/// Note only IPv4 is supported
mod field {
    use core::ops::Range;

    pub(crate) const HTYPE: Range<usize> = 0..2;
    pub(crate) const PTYPE: Range<usize> = 2..4;
    pub(crate) const HLEN: usize = 4;
    pub(crate) const PLEN: usize = 5;
    pub(crate) const OPER: Range<usize> = 6..8;
    pub(crate) const SHA: Range<usize> = 8..14;
    pub(crate) const SPA: Range<usize> = 14..18;
    pub(crate) const THA: Range<usize> = 18..24;
    pub(crate) const TPA: Range<usize> = 24..28;
}

#[repr(u16)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum HardwareType {
    Ethernet = 1,
    Unknown(u16),
}

impl Display for HardwareType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ethernet => write!(f, "Ethernet"),
            Self::Unknown(val) => write!(f, "Unknown({val})"),
        }
    }
}

impl From<HardwareType> for u16 {
    fn from(value: HardwareType) -> Self {
        match value {
            HardwareType::Ethernet => 1,
            HardwareType::Unknown(val) => val,
        }
    }
}

impl From<u16> for HardwareType {
    fn from(value: u16) -> Self {
        match value {
            1 => Self::Ethernet,
            val => Self::Unknown(val),
        }
    }
}

#[repr(u16)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Operation {
    Request = 1,
    Reply = 2,
    Unknown(u16),
}

impl Display for Operation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Request => write!(f, "Request"),
            Self::Reply => write!(f, "Reply"),
            Self::Unknown(val) => write!(f, "Unknown({val})"),
        }
    }
}

impl From<Operation> for u16 {
    fn from(value: Operation) -> Self {
        match value {
            Operation::Request => 1,
            Operation::Reply => 2,
            Operation::Unknown(val) => val,
        }
    }
}

impl From<u16> for Operation {
    fn from(value: u16) -> Self {
        match value {
            1 => Self::Request,
            2 => Self::Reply,
            val => Self::Unknown(val),
        }
    }
}

pub struct ArpPacket<T: AsRef<[u8]>> {
    bytes: T,
}

impl<T: AsRef<[u8]>> ArpPacket<T> {
    pub const fn new_unchecked(buffer: T) -> ArpPacket<T> {
        ArpPacket { bytes: buffer }
    }

    pub fn new_checked(bytes: T) -> Result<Self, ParserError> {
        let packet = Self::new_unchecked(bytes);
        packet.check_len()?;
        Ok(packet)
    }

    pub fn check_len(&self) -> Result<(), ParserError> {
        let len = self.bytes.as_ref().len();
        if len < field::OPER.end {
            Err(ParserError::InvalidLength)
        } else if len < field::TPA.end {
            Err(ParserError::InvalidLength)
        } else {
            Ok(())
        }
    }

    pub fn into_inner(self) -> T {
        self.bytes
    }

    pub fn hardware_type(&self) -> HardwareType {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::HTYPE]
            .as_ref()
            .try_into()
            .expect("Invalid ArpPacket");
        HardwareType::from(u16::from_be_bytes(bytes))
    }

    pub fn protocol_type(&self) -> EtherType {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::PTYPE]
            .as_ref()
            .try_into()
            .expect("Invalid ArpPacket");
        EtherType::from(u16::from_be_bytes(bytes))
    }

    pub fn hardware_len(&self) -> u8 {
        let data = self.bytes.as_ref();
        data[field::HLEN]
    }

    pub fn protocol_len(&self) -> u8 {
        let data = self.bytes.as_ref();
        data[field::PLEN]
    }

    pub fn operation(&self) -> Operation {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::OPER]
            .as_ref()
            .try_into()
            .expect("Invalid ArpPacket");
        Operation::from(u16::from_be_bytes(bytes))
    }

    pub fn src_hw_addr(&self) -> MacAddr {
        let bytes = &self.bytes.as_ref()[field::SHA];
        MacAddr::from_bytes(bytes)
    }

    pub fn src_protocol_addr(&self) -> Ipv4Addr {
        let bytes: [u8; 4] = self.bytes.as_ref()[field::SPA]
            .as_ref()
            .try_into()
            .expect("Invalid ArpPacket");
        Ipv4Addr::from_octets(bytes)
    }

    pub fn dst_hw_addr(&self) -> MacAddr {
        let bytes = &self.bytes.as_ref()[field::THA];
        MacAddr::from_bytes(bytes)
    }

    pub fn dst_protocol_addr(&self) -> Ipv4Addr {
        let bytes: [u8; 4] = self.bytes.as_ref()[field::TPA]
            .as_ref()
            .try_into()
            .expect("Invalid ArpPacket");
        Ipv4Addr::from_octets(bytes)
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> ArpPacket<T> {
    pub fn set_hardware_type(&mut self, hw_type: HardwareType) {
        let data = self.bytes.as_mut();
        data[field::HTYPE].copy_from_slice(&u16::from(hw_type).to_be_bytes());
    }

    pub fn set_protocol_type(&mut self, eth_type: EtherType) {
        let data = self.bytes.as_mut();
        data[field::PTYPE].copy_from_slice(&u16::from(eth_type).to_be_bytes());
    }

    pub fn set_hardware_len(&mut self, len: u8) {
        let data = self.bytes.as_mut();
        data[field::HLEN] = len;
    }

    pub fn set_protocol_len(&mut self, len: u8) {
        let data = self.bytes.as_mut();
        data[field::PLEN] = len;
    }

    pub fn set_operation(&mut self, op: Operation) {
        let data = self.bytes.as_mut();
        data[field::OPER].copy_from_slice(&u16::from(op).to_be_bytes());
    }

    pub fn set_src_hw_addr(&mut self, addr: MacAddr) {
        let bytes = &mut self.bytes.as_mut()[field::SHA];
        bytes.copy_from_slice(&addr.as_bytes());
    }

    pub fn set_src_protocol_addr(&mut self, addr: Ipv4Addr) {
        let bytes = &mut self.bytes.as_mut()[field::SPA];
        bytes.copy_from_slice(&addr.octets());
    }

    pub fn set_dst_hw_addr(&mut self, addr: MacAddr) {
        let bytes = &mut self.bytes.as_mut()[field::THA];
        bytes.copy_from_slice(&addr.as_bytes());
    }

    pub fn set_dst_protocol_addr(&mut self, addr: Ipv4Addr) {
        let bytes = &mut self.bytes.as_mut()[field::TPA];
        bytes.copy_from_slice(&addr.octets());
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Repr {
    pub operation: Operation,
    pub src_hardware_addr: MacAddr,
    pub src_protocol_addr: Ipv4Addr,
    pub dst_hardware_addr: MacAddr,
    pub dst_protocol_addr: Ipv4Addr,
}

impl Repr {
    pub fn parse<T: AsRef<[u8]>>(pkt: &ArpPacket<T>) -> Self {
        Self {
            operation: pkt.operation(),
            src_hardware_addr: pkt.src_hw_addr(),
            src_protocol_addr: pkt.src_protocol_addr(),
            dst_hardware_addr: pkt.dst_hw_addr(),
            dst_protocol_addr: pkt.dst_protocol_addr(),
        }
    }

    pub fn buffer_len() -> usize {
        field::TPA.end
    }

    pub fn emit<T: AsRef<[u8]> + AsMut<[u8]>>(&self, pkt: &mut ArpPacket<T>) {
        pkt.set_hardware_type(HardwareType::Ethernet);
        pkt.set_protocol_type(EtherType::Ipv4);
        pkt.set_hardware_len(6);
        pkt.set_protocol_len(4);
        pkt.set_operation(self.operation);
        pkt.set_src_hw_addr(self.src_hardware_addr);
        pkt.set_src_protocol_addr(self.src_protocol_addr);
        pkt.set_dst_hw_addr(self.dst_hardware_addr);
        pkt.set_dst_protocol_addr(self.dst_protocol_addr);
    }
}

impl core::fmt::Display for Repr {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(
            f,
            "ARP type=Ethernet+IPv4 src={}/{} tgt={}/{} op={}",
            self.src_hardware_addr,
            self.src_protocol_addr,
            self.dst_hardware_addr,
            self.dst_protocol_addr,
            self.operation
        )
    }
}

impl<T: AsRef<[u8]>> core::fmt::Display for ArpPacket<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        let repr = Repr::parse(self);
        write!(f, "{repr}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    const DST_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    const SRC_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const DST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

    #[test]
    fn test_hardware_type_conversions_and_display() {
        assert_eq!(HardwareType::from(1), HardwareType::Ethernet);
        assert_eq!(u16::from(HardwareType::Ethernet), 1);
        assert_eq!(format!("{}", HardwareType::Ethernet), "Ethernet");

        assert_eq!(HardwareType::from(6), HardwareType::Unknown(6));
        assert_eq!(u16::from(HardwareType::Unknown(6)), 6);
        assert_eq!(format!("{}", HardwareType::Unknown(6)), "Unknown(6)");
    }

    #[test]
    fn test_operation_conversions_and_display() {
        assert_eq!(Operation::from(1), Operation::Request);
        assert_eq!(u16::from(Operation::Request), 1);
        assert_eq!(format!("{}", Operation::Request), "Request");

        assert_eq!(Operation::from(2), Operation::Reply);
        assert_eq!(u16::from(Operation::Reply), 2);
        assert_eq!(format!("{}", Operation::Reply), "Reply");

        assert_eq!(Operation::from(99), Operation::Unknown(99));
        assert_eq!(u16::from(Operation::Unknown(99)), 99);
        assert_eq!(format!("{}", Operation::Unknown(99)), "Unknown(99)");
    }

    #[test]
    fn test_new_checked_length_validation() {
        assert_eq!(
            ArpPacket::new_checked(&[][..]).err(),
            Some(ParserError::InvalidLength)
        );
        assert_eq!(
            ArpPacket::new_checked(&[0u8; 7][..]).err(),
            Some(ParserError::InvalidLength)
        );
        assert_eq!(
            ArpPacket::new_checked(&[0u8; 27][..]).err(),
            Some(ParserError::InvalidLength)
        );

        assert!(ArpPacket::new_checked(&[0u8; 28][..]).is_ok());
        assert!(ArpPacket::new_checked(&[0u8; 46][..]).is_ok());
    }

    #[test]
    fn test_packet_getters_and_setters() {
        let mut buf = [0u8; 28];
        let mut pkt = ArpPacket::new_checked(&mut buf[..]).unwrap();

        pkt.set_hardware_type(HardwareType::Ethernet);
        pkt.set_protocol_type(EtherType::Ipv4);
        pkt.set_hardware_len(6);
        pkt.set_protocol_len(4);
        pkt.set_operation(Operation::Request);
        pkt.set_src_hw_addr(SRC_MAC);
        pkt.set_src_protocol_addr(SRC_IP);
        pkt.set_dst_hw_addr(DST_MAC);
        pkt.set_dst_protocol_addr(DST_IP);

        assert_eq!(pkt.hardware_type(), HardwareType::Ethernet);
        assert_eq!(pkt.protocol_type(), EtherType::Ipv4);
        assert_eq!(pkt.hardware_len(), 6);
        assert_eq!(pkt.protocol_len(), 4);
        assert_eq!(pkt.operation(), Operation::Request);
        assert_eq!(pkt.src_hw_addr(), SRC_MAC);
        assert_eq!(pkt.src_protocol_addr(), SRC_IP);
        assert_eq!(pkt.dst_hw_addr(), DST_MAC);
        assert_eq!(pkt.dst_protocol_addr(), DST_IP);

        let inner = pkt.into_inner();
        assert_eq!(inner.len(), 28);
    }

    #[test]
    fn test_repr_emit_and_parse_roundtrip() {
        assert_eq!(Repr::buffer_len(), 28);

        let repr = Repr {
            operation: Operation::Reply,
            src_hardware_addr: SRC_MAC,
            src_protocol_addr: SRC_IP,
            dst_hardware_addr: DST_MAC,
            dst_protocol_addr: DST_IP,
        };

        let mut buf = [0u8; 28];
        let mut pkt = ArpPacket::new_unchecked(&mut buf[..]);
        repr.emit(&mut pkt);

        // Verify wire format
        assert_eq!(&buf[0..2], &[0x00, 0x01]); // HTYPE = Ethernet
        assert_eq!(&buf[2..4], &[0x08, 0x00]); // PTYPE = IPv4
        assert_eq!(buf[4], 6); // HLEN
        assert_eq!(buf[5], 4); // PLEN
        assert_eq!(&buf[6..8], &[0x00, 0x02]); // OPER = Reply
        assert_eq!(&buf[8..14], SRC_MAC.as_bytes());
        assert_eq!(&buf[14..18], &SRC_IP.octets());
        assert_eq!(&buf[18..24], DST_MAC.as_bytes());
        assert_eq!(&buf[24..28], &DST_IP.octets());

        let parsed_pkt = ArpPacket::new_checked(&buf[..]).unwrap();
        let parsed = Repr::parse(&parsed_pkt);
        assert_eq!(parsed, repr);
    }

    #[test]
    fn test_display_repr_and_packet() {
        let repr = Repr {
            operation: Operation::Request,
            src_hardware_addr: SRC_MAC,
            src_protocol_addr: SRC_IP,
            dst_hardware_addr: MacAddr::BROADCAST,
            dst_protocol_addr: DST_IP,
        };

        let mut buf = [0u8; 28];
        let mut pkt = ArpPacket::new_unchecked(&mut buf[..]);
        repr.emit(&mut pkt);

        let expected =
            "ARP type=Ethernet+IPv4 src=02:00:00:00:00:01/10.0.2.15 tgt=ff:ff:ff:ff:ff:ff/10.0.2.2 op=Request";
        assert_eq!(format!("{repr}"), expected);
        assert_eq!(format!("{pkt}"), expected);
    }
}
