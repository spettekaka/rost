use log::warn;

use super::*;

#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Type {
    EchoReply = 0,
    DstUnreachable = 3,
    Redirect = 5,
    EchoRequest = 8,
    RouterAdvert = 9,
    RouterSolicit = 10,
    TimeExceeded = 11,
    ParamProblem = 12,
    Timestamp = 13,
    TimestampReply = 14,
    Unknown(u8) = 15,
}

impl From<Type> for u8 {
    fn from(value: Type) -> Self {
        match value {
            Type::EchoReply => 0,
            Type::DstUnreachable => 3,
            Type::Redirect => 5,
            Type::EchoRequest => 8,
            Type::RouterAdvert => 9,
            Type::RouterSolicit => 10,
            Type::TimeExceeded => 11,
            Type::ParamProblem => 12,
            Type::Timestamp => 13,
            Type::TimestampReply => 14,
            Type::Unknown(val) => val,
        }
    }
}

impl From<u8> for Type {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::EchoReply,
            3 => Self::DstUnreachable,
            5 => Self::Redirect,
            8 => Self::EchoRequest,
            9 => Self::RouterAdvert,
            10 => Self::RouterSolicit,
            11 => Self::TimeExceeded,
            12 => Self::ParamProblem,
            13 => Self::Timestamp,
            14 => Self::TimestampReply,
            val => Self::Unknown(val),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum DstUnreachable {
    NetUnreachable = 0,
    HostUnreachable = 1,
    PortUnreachable = 3,
    FragRequired = 4,
    SrcRouteFailed = 5,
    DstNetUnknown = 6,
    DstHostUnknown = 7,
    SrcHostIsolated = 8,
    NetProhibited = 9,
    HostProhibited = 10,
    HostUnreachToS = 12,
    CommProhibited = 13,
    HostPrecedViol = 14,
    PrecedCutoff = 15,
    Unknown(u8),
}

impl From<DstUnreachable> for u8 {
    fn from(value: DstUnreachable) -> Self {
        match value {
            DstUnreachable::NetUnreachable => 0,
            DstUnreachable::HostUnreachable => 1,
            DstUnreachable::PortUnreachable => 3,
            DstUnreachable::FragRequired => 4,
            DstUnreachable::SrcRouteFailed => 5,
            DstUnreachable::DstNetUnknown => 6,
            DstUnreachable::DstHostUnknown => 7,
            DstUnreachable::SrcHostIsolated => 8,
            DstUnreachable::NetProhibited => 9,
            DstUnreachable::HostProhibited => 10,
            DstUnreachable::HostUnreachToS => 12,
            DstUnreachable::CommProhibited => 13,
            DstUnreachable::HostPrecedViol => 14,
            DstUnreachable::PrecedCutoff => 15,
            DstUnreachable::Unknown(val) => val,
        }
    }
}
impl From<u8> for DstUnreachable {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::NetUnreachable,
            1 => Self::HostUnreachable,
            3 => Self::PortUnreachable,
            4 => Self::FragRequired,
            5 => Self::SrcRouteFailed,
            6 => Self::DstNetUnknown,
            7 => Self::DstHostUnknown,
            8 => Self::SrcHostIsolated,
            9 => Self::NetProhibited,
            10 => Self::HostProhibited,
            12 => Self::HostUnreachToS,
            13 => Self::CommProhibited,
            14 => Self::HostPrecedViol,
            15 => Self::PrecedCutoff,
            val => Self::Unknown(val),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum TimeExceeded {
    TtlExpired = 0,
    FragExpired = 1,
    Unknown(u8),
}

impl From<TimeExceeded> for u8 {
    fn from(value: TimeExceeded) -> Self {
        match value {
            TimeExceeded::TtlExpired => 0,
            TimeExceeded::FragExpired => 1,
            TimeExceeded::Unknown(val) => val,
        }
    }
}

impl From<u8> for TimeExceeded {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::TtlExpired,
            1 => Self::FragExpired,
            val => Self::Unknown(val),
        }
    }
}

#[repr(u8)]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ParamProblem {
    AtPointer = 0,
    MissingOption = 1,
    BadLength = 2,
    Unknown(u8),
}

impl From<ParamProblem> for u8 {
    fn from(value: ParamProblem) -> Self {
        match value {
            ParamProblem::AtPointer => 0,
            ParamProblem::MissingOption => 1,
            ParamProblem::BadLength => 2,
            ParamProblem::Unknown(val) => val,
        }
    }
}
impl From<u8> for ParamProblem {
    fn from(value: u8) -> Self {
        match value {
            0 => Self::AtPointer,
            1 => Self::MissingOption,
            2 => Self::BadLength,
            val => Self::Unknown(val),
        }
    }
}

mod field {
    use core::ops::Range;

    pub const TYPE: usize = 0;
    pub const CODE: usize = 1;
    pub const CHECKSUM: Range<usize> = 2..4;

    pub const UNUSED: Range<usize> = 4..8;

    pub const ECHO_IDENT: Range<usize> = 4..6;
    pub const ECHO_SEQNO: Range<usize> = 6..8;

    pub const HEADER_END: usize = 8;
}

pub struct IcmpPacket<T: AsRef<[u8]>> {
    bytes: T,
}

impl<T: AsRef<[u8]>> IcmpPacket<T> {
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

        if len < field::HEADER_END {
            Err(ParserError::InvalidLength)
        } else {
            Ok(())
        }
    }

    pub fn icmp_type(&self) -> Type {
        let bytes = self.bytes.as_ref();
        bytes[field::TYPE].into()
    }

    pub fn icmp_code(&self) -> u8 {
        let bytes = self.bytes.as_ref();
        bytes[field::CODE]
    }

    pub fn echo_ident(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::ECHO_IDENT]
            .as_ref()
            .try_into()
            .expect("Invalid ICMPv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn echo_seq_no(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::ECHO_SEQNO]
            .as_ref()
            .try_into()
            .expect("Invalid ICMPv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn header_len(&self) -> usize {
        match self.icmp_type() {
            Type::EchoRequest => field::ECHO_SEQNO.end,
            Type::EchoReply => field::ECHO_SEQNO.end,
            _ => field::UNUSED.end,
        }
    }

    pub fn checksum(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::CHECKSUM]
            .as_ref()
            .try_into()
            .expect("Invalid ICMPv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn verify_checksum(&self) -> bool {
        self.calc_checksum() == self.checksum()
    }

    pub fn calc_checksum(&self) -> u16 {
        let mut sum: u32 = self
            .bytes
            .as_ref()
            .chunks_exact(2)
            .enumerate()
            // Index 2 corresponds to bytes 2 and 3 (the checksum field)
            .filter(|&(idx, _)| idx != 1)
            .map(|(_, chunk)| u16::from_be_bytes([chunk[0], chunk[1]]) as u32)
            .sum();

        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        !(sum as u16)
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> IcmpPacket<&'a T> {
    /// Return a pointer to the type-specific data.
    #[inline]
    pub fn data(&self) -> &'a [u8] {
        let data = self.bytes.as_ref();
        &data[self.header_len()..]
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> IcmpPacket<T> {
    pub fn set_icmp_type(&mut self, icmp_type: Type) {
        let bytes = self.bytes.as_mut();
        bytes[field::TYPE] = icmp_type.into();
    }

    pub fn set_icmp_code(&mut self, icmp_code: u8) {
        let bytes = self.bytes.as_mut();
        bytes[field::CODE] = icmp_code.into();
    }

    pub fn set_echo_ident(&mut self, ident: u16) {
        self.bytes.as_mut()[field::ECHO_IDENT].copy_from_slice(&ident.to_be_bytes());
    }

    pub fn set_echo_seq_no(&mut self, ident: u16) {
        self.bytes.as_mut()[field::ECHO_SEQNO].copy_from_slice(&ident.to_be_bytes());
    }

    pub fn set_checksum(&mut self) {
        let checksum = self.calc_checksum();
        self.bytes.as_mut()[field::CHECKSUM].copy_from_slice(&checksum.to_be_bytes());
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]> + ?Sized> IcmpPacket<&mut T> {
    pub fn data_mut(&mut self) -> &mut [u8] {
        let hdr_len = self.header_len();
        let data = self.bytes.as_mut();
        &mut data[hdr_len..]
    }
}

/// A high-level representation of an Internet Control Message Protocol version 4 packet header.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Repr<'a> {
    EchoRequest {
        ident: u16,
        seq_no: u16,
        data: &'a [u8],
    },
    EchoReply {
        ident: u16,
        seq_no: u16,
        data: &'a [u8],
    },
}

impl<'a> Repr<'a> {
    pub const fn buffer_len(&self) -> usize {
        match self {
            &Repr::EchoRequest { data, .. } | &Repr::EchoReply { data, .. } => {
                field::ECHO_SEQNO.end + data.len()
            }
        }
    }

    pub fn parse<T: AsRef<[u8]> + ?Sized>(
        pkt: &IcmpPacket<&'a T>,
    ) -> Result<Repr<'a>, ParserError> {
        pkt.check_len()?;

        if !pkt.verify_checksum() {
            return Err(ParserError::InvalidChecksum);
        }

        match (pkt.icmp_type(), pkt.icmp_code()) {
            (Type::EchoRequest, 0) => Ok(Repr::EchoRequest {
                ident: pkt.echo_ident(),
                seq_no: pkt.echo_seq_no(),
                data: pkt.data(),
            }),

            (Type::EchoReply, 0) => Ok(Repr::EchoReply {
                ident: pkt.echo_ident(),
                seq_no: pkt.echo_seq_no(),
                data: pkt.data(),
            }),
            _ => {
                log::error!("Unsupported value");
                return Err(ParserError::Malformed);
            }
        }
    }

    pub fn emit<T: AsRef<[u8]> + AsMut<[u8]> + ?Sized>(&self, pkt: &mut IcmpPacket<&mut T>) {
        match *self {
            Self::EchoRequest {
                ident,
                seq_no,
                data,
            } => {
                pkt.set_icmp_type(Type::EchoRequest);
                pkt.set_icmp_code(0);
                pkt.set_echo_ident(ident);
                pkt.set_echo_seq_no(seq_no);
                pkt.data_mut().copy_from_slice(data);
            }
            Self::EchoReply {
                ident,
                seq_no,
                data,
            } => {
                pkt.set_icmp_type(Type::EchoReply);
                pkt.set_icmp_code(0);
                pkt.set_echo_ident(ident);
                pkt.set_echo_seq_no(seq_no);
                pkt.data_mut().copy_from_slice(data);
            }
        }
        pkt.set_checksum();
    }
}

impl<'a> Display for Repr<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::EchoRequest {
                ident,
                seq_no,
                data,
            } => {
                write!(
                    f,
                    "ICMPv4::EchoRequest id:{} seq:{} len:{}",
                    ident,
                    seq_no,
                    data.len()
                )
            }
            Self::EchoReply {
                ident,
                seq_no,
                data,
            } => {
                write!(
                    f,
                    "ICMPv4::EchoReply id:{} seq:{} len:{}",
                    ident,
                    seq_no,
                    data.len()
                )
            }
        }
    }
}

impl<T: AsRef<[u8]>> Display for IcmpPacket<&T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match Repr::parse(self) {
            Ok(repr) => write!(f, "{repr}"),
            Err(_) => write!(f, "Invalid ICMPv4 packet"),
        }
    }
}
