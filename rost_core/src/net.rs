use core::{
    fmt::{self, Display},
    net::Ipv4Addr,
};

use crate::net::interface::Ipv4Config;

pub mod arp;
pub mod arp_cache;
pub mod checksum;
pub mod device;
pub mod dhcpv4;
pub mod ethernet;
pub mod icmp;
pub mod interface;
pub mod ipv4;
pub mod routing;
pub mod socket;
pub mod udp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParserError {
    Malformed,
    InvalidLength,
    InvalidChecksum,
    UnknownValue,
    MissingLength,
    TruncatedValue,
    Truncated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    NotInitialized,
    FrameTooLarge,
    NoFreeBuffers,
    RateLimited,
    DeviceError,
    Parse(ParserError),
    ResourceExhausted,
    WouldBlock,
    Timeout,
    InvalidArgument,
    AddressInUse,
    NoRouteToHost,
}

impl From<ParserError> for NetError {
    fn from(err: ParserError) -> Self {
        Self::Parse(err)
    }
}

#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtherType {
    Ipv4 = 0x0800,
    Arp = 0x0806,
    Ipv6 = 0x86DD,
    Unknown(u16),
}

impl From<u16> for EtherType {
    fn from(value: u16) -> Self {
        match value {
            0x0800 => EtherType::Ipv4,
            0x0806 => EtherType::Arp,
            0x86DD => EtherType::Ipv6,
            val => EtherType::Unknown(val),
        }
    }
}

impl From<EtherType> for u16 {
    fn from(ether_type: EtherType) -> Self {
        match ether_type {
            EtherType::Ipv4 => 0x0800,
            EtherType::Arp => 0x0806,
            EtherType::Ipv6 => 0x86DD,
            EtherType::Unknown(val) => val,
        }
    }
}

impl Display for EtherType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            EtherType::Ipv4 => write!(f, "IPv4"),
            EtherType::Ipv6 => write!(f, "IPv6"),
            EtherType::Arp => write!(f, "ARP"),
            EtherType::Unknown(id) => write!(f, "0x{id:04x}"),
        }
    }
}

#[derive(Debug, Hash, PartialEq, Eq, PartialOrd, Ord, Clone, Copy, Default)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const BROADCAST: MacAddr = MacAddr([0xff; 6]);
    pub const EMPTY: MacAddr = MacAddr([0u8; 6]);

    pub fn from_bytes(data: &[u8]) -> Self {
        let mut bytes = [0; 6];
        bytes.copy_from_slice(data);
        MacAddr(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn is_broadcast(&self) -> bool {
        *self == Self::BROADCAST
    }

    pub fn is_multicast(&self) -> bool {
        (self.0[0] & 1) != 0
    }

    pub const fn len() -> u8 {
        6
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let bytes = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
        )
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Ipv4Network {
    addr: Ipv4Addr,
    prefix: u8,
}

impl Ipv4Network {
    pub fn new(addr: Ipv4Addr, netmask: u8) -> Self {
        Self {
            addr,
            prefix: netmask,
        }
    }

    pub fn addr(&self) -> Ipv4Addr {
        self.addr
    }

    pub fn from_netmask(addr: Ipv4Addr, netmask: Ipv4Addr) -> Result<Self, NetError> {
        let netmask = netmask.to_bits();
        if netmask.leading_zeros() == 0 && netmask.trailing_zeros() == netmask.count_zeros() {
            Ok(Self {
                addr,
                prefix: netmask.count_ones() as u8,
            })
        } else {
            Err(NetError::InvalidArgument)
        }
    }

    pub const fn prefix_len(&self) -> u8 {
        self.prefix
    }

    pub const fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from_bits(self.addr.to_bits() & self.netmask().to_bits())
    }

    pub const fn netmask(&self) -> Ipv4Addr {
        if self.prefix == 0 {
            return Ipv4Addr::new(0, 0, 0, 0);
        }

        let number = 0xffffffffu32 << (32 - self.prefix);
        Ipv4Addr::from_bits(number)
    }

    pub const fn contains(&self, target: Ipv4Addr) -> bool {
        (target.to_bits() & self.netmask().to_bits()) == self.network().to_bits()
    }
}

impl From<Ipv4Config> for Ipv4Network {
    fn from(cfg: Ipv4Config) -> Self {
        Self {
            addr: cfg.addr,
            prefix: cfg.netmask,
        }
    }
}
