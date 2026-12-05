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
