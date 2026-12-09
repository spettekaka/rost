use super::*;
use crate::net::MacAddr;

pub const ETH_HDR_LEN: usize = 14;
pub const ETH_MAX_LEN: usize = 1524;

pub struct EthFrame<T: AsRef<[u8]>> {
    bytes: T,
}

impl<T: AsRef<[u8]>> EthFrame<T> {
    pub fn new_unchecked(bytes: T) -> Self {
        Self { bytes }
    }

    pub fn new_checked(bytes: T) -> Result<Self, ParserError> {
        if bytes.as_ref().len() < ETH_HDR_LEN {
            return Err(ParserError::Malformed);
        }
        Ok(Self { bytes })
    }

    pub fn into_inner(self) -> T {
        self.bytes
    }

    pub fn parse(bytes: T) -> Option<Self> {
        (bytes.as_ref().len() >= 14).then_some(Self { bytes })
    }

    pub fn dst_mac(&self) -> MacAddr {
        MacAddr(self.bytes.as_ref()[0..6].try_into().unwrap())
    }

    pub fn src_mac(&self) -> MacAddr {
        MacAddr(self.bytes.as_ref()[6..12].try_into().unwrap())
    }

    pub fn ethertype(&self) -> EtherType {
        let val = u16::from_be_bytes([self.bytes.as_ref()[12], self.bytes.as_ref()[13]]);
        EtherType::from(val)
    }
}

impl<'a, T: AsRef<[u8]> + ?Sized> EthFrame<&'a T> {
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes.as_ref()[ETH_HDR_LEN..]
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> EthFrame<T> {
    pub fn set_dst_mac(&mut self, mac: MacAddr) {
        self.bytes.as_mut()[0..6].copy_from_slice(&mac.0);
    }

    pub fn set_src_mac(&mut self, mac: MacAddr) {
        self.bytes.as_mut()[6..12].copy_from_slice(&mac.0);
    }

    pub fn set_ethertype(&mut self, eth_type: EtherType) {
        self.bytes.as_mut()[12..14].copy_from_slice(&u16::from(eth_type).to_be_bytes());
    }

    pub fn payload_mut(&mut self) -> &mut [u8] {
        &mut self.bytes.as_mut()[ETH_HDR_LEN..]
    }
}

impl<T: AsRef<[u8]>> fmt::Display for EthFrame<T> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "EthernetII dst:{} src:{} type:{}",
            self.dst_mac(),
            self.src_mac(),
            self.ethertype()
        )
    }
}

pub struct EthRepr {
    pub dst_mac: MacAddr,
    pub src_mac: MacAddr,
    pub ethertype: EtherType,
}

impl EthRepr {
    pub fn parse<T: AsRef<[u8]>>(frame: &EthFrame<T>) -> Self {
        Self {
            dst_mac: frame.dst_mac(),
            src_mac: frame.src_mac(),
            ethertype: frame.ethertype(),
        }
    }

    pub fn buffer_len() -> usize {
        ETH_HDR_LEN
    }

    pub fn emit<T: AsRef<[u8]> + AsMut<[u8]>>(&self, frame: &mut EthFrame<T>) {
        frame.set_dst_mac(self.dst_mac);
        frame.set_src_mac(self.src_mac);
        frame.set_ethertype(self.ethertype);
    }
}
