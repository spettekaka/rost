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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv4_network_netmask_and_network() {
        let n0 = Ipv4Network::new(Ipv4Addr::new(10, 0, 2, 15), 0);
        assert_eq!(n0.prefix_len(), 0);
        assert_eq!(n0.netmask(), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(n0.network(), Ipv4Addr::new(0, 0, 0, 0));

        let n24 = Ipv4Network::new(Ipv4Addr::new(192, 168, 1, 42), 24);
        assert_eq!(n24.addr(), Ipv4Addr::new(192, 168, 1, 42));
        assert_eq!(n24.prefix_len(), 24);
        assert_eq!(n24.netmask(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(n24.network(), Ipv4Addr::new(192, 168, 1, 0));

        let n26 = Ipv4Network::new(Ipv4Addr::new(10, 0, 2, 130), 26);
        assert_eq!(n26.netmask(), Ipv4Addr::new(255, 255, 255, 192));
        assert_eq!(n26.network(), Ipv4Addr::new(10, 0, 2, 128));

        let n32 = Ipv4Network::new(Ipv4Addr::new(10, 0, 2, 15), 32);
        assert_eq!(n32.netmask(), Ipv4Addr::new(255, 255, 255, 255));
        assert_eq!(n32.network(), Ipv4Addr::new(10, 0, 2, 15));
    }

    #[test]
    fn test_ipv4_network_contains() {
        let net = Ipv4Network::new(Ipv4Addr::new(10, 0, 2, 15), 24);
        assert!(net.contains(Ipv4Addr::new(10, 0, 2, 0)));
        assert!(net.contains(Ipv4Addr::new(10, 0, 2, 1)));
        assert!(net.contains(Ipv4Addr::new(10, 0, 2, 255)));
        assert!(!net.contains(Ipv4Addr::new(10, 0, 3, 1)));
        assert!(!net.contains(Ipv4Addr::new(192, 168, 1, 1)));

        let default_net = Ipv4Network::new(Ipv4Addr::UNSPECIFIED, 0);
        assert!(default_net.contains(Ipv4Addr::new(1, 2, 3, 4)));
        assert!(default_net.contains(Ipv4Addr::BROADCAST));

        let host_net = Ipv4Network::new(Ipv4Addr::new(10, 0, 2, 15), 32);
        assert!(host_net.contains(Ipv4Addr::new(10, 0, 2, 15)));
        assert!(!host_net.contains(Ipv4Addr::new(10, 0, 2, 16)));
    }

    #[test]
    fn test_ipv4_network_from_netmask() {
        let net =
            Ipv4Network::from_netmask(Ipv4Addr::new(10, 0, 2, 15), Ipv4Addr::new(255, 255, 255, 0))
                .unwrap();
        assert_eq!(net, Ipv4Network::new(Ipv4Addr::new(10, 0, 2, 15), 24));

        let host = Ipv4Network::from_netmask(
            Ipv4Addr::new(10, 0, 2, 15),
            Ipv4Addr::new(255, 255, 255, 255),
        )
        .unwrap();
        assert_eq!(host.prefix_len(), 32);

        // Non-contiguous netmask rejected
        assert_eq!(
            Ipv4Network::from_netmask(Ipv4Addr::new(10, 0, 2, 15), Ipv4Addr::new(255, 0, 255, 0)),
            Err(NetError::InvalidArgument)
        );
        assert_eq!(
            Ipv4Network::from_netmask(Ipv4Addr::new(10, 0, 2, 15), Ipv4Addr::new(0, 255, 255, 0)),
            Err(NetError::InvalidArgument)
        );
    }

    #[test]
    fn test_ipv4_network_from_config() {
        let cfg = Ipv4Config {
            addr: Ipv4Addr::new(10, 0, 2, 15),
            netmask: 24,
            gw: Some(Ipv4Addr::new(10, 0, 2, 2)),
        };
        assert_eq!(
            Ipv4Network::from(cfg),
            Ipv4Network::new(Ipv4Addr::new(10, 0, 2, 15), 24)
        );
    }
}
