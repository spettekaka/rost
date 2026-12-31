use core::net::Ipv4Addr;

use super::*;

pub const UDP_PROTO: u8 = 17;
pub const SERVER_PORT: u16 = 67;
pub const CLIENT_PORT: u16 = 68;

pub const DHCP_HEADER_LEN: usize = 236;
pub const MAX_DNS_SERVER_COUNT: usize = 3;

const DHCP_MAGIC_NUMBER: u32 = 0x63825363;

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum OpCode {
    Request = 1,
    Reply = 2,
    Unknown(u8),
}

impl From<u8> for OpCode {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::Request,
            2 => Self::Reply,
            val => Self::Unknown(val),
        }
    }
}

impl From<OpCode> for u8 {
    fn from(value: OpCode) -> Self {
        match value {
            OpCode::Request => 1,
            OpCode::Reply => 2,
            OpCode::Unknown(val) => val,
        }
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[repr(u8)]
pub enum MessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
    Unknown(u8),
}

impl From<u8> for MessageType {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            val => Self::Unknown(val),
        }
    }
}

impl From<MessageType> for u8 {
    fn from(value: MessageType) -> Self {
        match value {
            MessageType::Discover => 1,
            MessageType::Offer => 2,
            MessageType::Request => 3,
            MessageType::Decline => 4,
            MessageType::Ack => 5,
            MessageType::Nak => 6,
            MessageType::Release => 7,
            MessageType::Inform => 8,
            MessageType::Unknown(val) => val,
        }
    }
}

impl MessageType {
    const fn opcode(&self) -> OpCode {
        match *self {
            MessageType::Discover
            | MessageType::Inform
            | MessageType::Request
            | MessageType::Decline
            | MessageType::Release => OpCode::Request,
            MessageType::Offer | MessageType::Ack | MessageType::Nak => OpCode::Reply,
            MessageType::Unknown(val) => OpCode::Unknown(val),
        }
    }
}

mod field {
    use core::ops::Range;

    pub const OP: usize = 0;
    pub const HTYPE: usize = 1;
    pub const HLEN: usize = 2;
    pub const HOPS: usize = 3;
    pub const XID: Range<usize> = 4..8;
    pub const SECS: Range<usize> = 8..10;
    pub const FLAGS: Range<usize> = 10..12;
    pub const CIADDR: Range<usize> = 12..16;
    pub const YIADDR: Range<usize> = 16..20;
    pub const SIADDR: Range<usize> = 20..24;
    pub const GIADDR: Range<usize> = 24..28;
    pub const CHADDR: Range<usize> = 28..34;
    pub const SNAME: Range<usize> = 34..108;
    pub const BFILE: Range<usize> = 108..236;
    pub const MCOOKIE: Range<usize> = 236..240;
    pub const OPTIONS: usize = 240;

    pub const OPT_PAD: u8 = 0;
    pub const OPT_SUBNET_MASK: u8 = 1;
    pub const OPT_ROUTER: u8 = 3;
    pub const OPT_DOMAIN_NAME_SERVER: u8 = 6;
    pub const OPT_REQUESTED_IP_ADDRESS: u8 = 50;
    pub const OPT_IP_LEASE_TIME: u8 = 51;
    pub const OPT_DHCP_MESSAGE_TYPE: u8 = 53;
    pub const OPT_SERVER_IDENTIFIER: u8 = 54;
    pub const OPT_PARAMETER_REQUEST_LIST: u8 = 55;
    pub const OPT_RENEWAL_TIME_VALUE: u8 = 58;
    pub const OPT_REBINDING_TIME_VALUE: u8 = 59;
    pub const OPT_END: u8 = 255;
}

pub const DEFAULT_PARAM_REQUEST_LIST: &[u8] = &[
    field::OPT_SUBNET_MASK,
    field::OPT_ROUTER,
    field::OPT_DOMAIN_NAME_SERVER,
];

/// A representation of a single DHCP option.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct DhcpOption<'a> {
    pub code: u8,
    pub data: &'a [u8],
}

pub struct OptionsIter<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> OptionsIter<'a> {
    /// Creates an iterator over the options field (starting right after the 4-byte magic cookie).
    pub fn new(options: &'a [u8]) -> Self {
        Self {
            rest: options,
            done: false,
        }
    }
}

impl<'a> Iterator for OptionsIter<'a> {
    type Item = Result<DhcpOption<'a>, ParserError>;

    fn next(&mut self) -> Option<Self::Item> {
        while !self.done {
            let (&code, after_code) = self.rest.split_first()?;

            match code {
                // Option 0: Pad (1 byte, no length field). Skip and keep looping.
                field::OPT_PAD => {
                    self.rest = after_code;
                    continue;
                }
                // Option 255: End sentinel (1 byte, no length field). Stop iterating.
                field::OPT_END => {
                    self.done = true;
                    return None;
                }
                code => {
                    let Some((&len, after_len)) = after_code.split_first() else {
                        self.done = true;
                        return Some(Err(ParserError::MissingLength));
                    };

                    let Some((data, remaining)) = after_len.split_at_checked(len as usize) else {
                        self.done = true;
                        return Some(Err(ParserError::TruncatedValue));
                    };

                    self.rest = remaining;
                    return Some(Ok(DhcpOption { code, data }));
                }
            }
        }

        None
    }
}

pub struct DhcpPacket<T: AsRef<[u8]>> {
    bytes: T,
}

impl<T: AsRef<[u8]>> DhcpPacket<T> {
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
        if len < field::MCOOKIE.end {
            Err(ParserError::InvalidLength)
        } else {
            Ok(())
        }
    }

    pub fn opcode(&self) -> OpCode {
        self.bytes.as_ref()[field::OP].into()
    }

    pub fn hardware_type(&self) -> u8 {
        self.bytes.as_ref()[field::HTYPE]
    }

    pub fn hardware_length(&self) -> u8 {
        self.bytes.as_ref()[field::HLEN]
    }

    pub fn hops(&self) -> u8 {
        self.bytes.as_ref()[field::HOPS]
    }

    pub fn transaction_id(&self) -> u32 {
        let bytes: [u8; 4] = self.bytes.as_ref()[field::XID]
            .as_ref()
            .try_into()
            .expect("Invalid DHCPv4Packet");
        u32::from_be_bytes(bytes)
    }

    pub fn secs(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::SECS]
            .as_ref()
            .try_into()
            .expect("Invalid DHCPv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn flags(&self) -> u16 {
        let bytes: [u8; 2] = self.bytes.as_ref()[field::FLAGS]
            .as_ref()
            .try_into()
            .expect("Invalid DHCPv4Packet");
        u16::from_be_bytes(bytes)
    }

    pub fn client_ip(&self) -> Ipv4Addr {
        let field = &self.bytes.as_ref()[field::CIADDR];
        Ipv4Addr::from_octets(field.try_into().unwrap())
    }

    pub fn your_ip(&self) -> Ipv4Addr {
        let field = &self.bytes.as_ref()[field::YIADDR];
        Ipv4Addr::from_octets(field.try_into().unwrap())
    }

    pub fn server_ip(&self) -> Ipv4Addr {
        let field = &self.bytes.as_ref()[field::SIADDR];
        Ipv4Addr::from_octets(field.try_into().unwrap())
    }

    pub fn gateway_ip(&self) -> Ipv4Addr {
        let field = &self.bytes.as_ref()[field::GIADDR];
        Ipv4Addr::from_octets(field.try_into().unwrap())
    }

    pub fn client_hardware_address(&self) -> MacAddr {
        let field = &self.bytes.as_ref()[field::CHADDR];
        MacAddr::from_bytes(field)
    }

    pub fn sname(&self) -> Result<Option<&str>, ParserError> {
        parse_c_str(&self.bytes.as_ref()[field::SNAME])
    }

    pub fn file(&self) -> Result<Option<&str>, ParserError> {
        parse_c_str(&self.bytes.as_ref()[field::BFILE])
    }

    pub fn magic_number(&self) -> u32 {
        let bytes: [u8; 4] = self.bytes.as_ref()[field::MCOOKIE]
            .as_ref()
            .try_into()
            .expect("Invalid DHCPv4Packet");
        u32::from_be_bytes(bytes)
    }

    pub fn options(&self) -> OptionsIter<'_> {
        OptionsIter::new(&self.bytes.as_ref()[240..])
    }

    pub fn option(&self, code: u8) -> Option<&[u8]> {
        for item in self.options() {
            let opt = item.ok()?;
            if opt.code == code {
                return Some(opt.data);
            }
        }
        None
    }
}

fn parse_c_str(data: &[u8]) -> Result<Option<&str>, ParserError> {
    let len = data.iter().position(|&x| x == 0).unwrap_or(data.len());
    if len == 0 {
        return Ok(None);
    }

    let bytes = &data[..len];
    if !bytes.is_ascii() {
        return Err(ParserError::Malformed);
    }

    let s = core::str::from_utf8(bytes).map_err(|_| ParserError::Malformed)?;
    Ok(Some(s))
}

impl<T: AsRef<[u8]> + AsMut<[u8]>> DhcpPacket<T> {
    pub fn set_opcode(&mut self, code: OpCode) {
        self.bytes.as_mut()[field::OP] = code.into();
    }

    pub fn set_hardware_type(&mut self) {
        self.bytes.as_mut()[field::HTYPE] = 1; // Ethernet
    }

    pub fn set_hardware_length(&mut self, len: u8) {
        self.bytes.as_mut()[field::HLEN] = len;
    }

    pub fn set_hops(&mut self, hops: u8) {
        self.bytes.as_mut()[field::HOPS] = hops;
    }

    pub fn set_transaction_id(&mut self, xid: u32) {
        self.bytes.as_mut()[field::XID].copy_from_slice(&xid.to_be_bytes());
    }

    pub fn set_secs(&mut self, secs: u16) {
        self.bytes.as_mut()[field::SECS].copy_from_slice(&secs.to_be_bytes());
    }

    pub fn set_flags(&mut self, flags: u16) {
        self.bytes.as_mut()[field::FLAGS].copy_from_slice(&flags.to_be_bytes());
    }

    pub fn set_client_ip(&mut self, ip: Ipv4Addr) {
        self.bytes.as_mut()[field::CIADDR].copy_from_slice(&ip.octets());
    }

    pub fn set_your_ip(&mut self, ip: Ipv4Addr) {
        self.bytes.as_mut()[field::YIADDR].copy_from_slice(&ip.octets());
    }

    pub fn set_server_ip(&mut self, ip: Ipv4Addr) {
        self.bytes.as_mut()[field::SIADDR].copy_from_slice(&ip.octets());
    }

    pub fn set_gateway_ip(&mut self, ip: Ipv4Addr) {
        self.bytes.as_mut()[field::GIADDR].copy_from_slice(&ip.octets());
    }

    pub fn set_client_hardware_address(&mut self, mac: MacAddr) {
        self.bytes.as_mut()[field::CHADDR].copy_from_slice(&mac.as_bytes());
    }

    /// Sets the optional `sname` (“server name”) to 0. Typically unused.
    pub fn set_sname(&mut self) {
        let data = self.bytes.as_mut();
        for byte in &mut data[field::SNAME] {
            *byte = 0;
        }
    }

    /// Sets the optional `file` (“boot file name”) to 0. Typically unused.
    pub fn set_file(&mut self) {
        let data = self.bytes.as_mut();
        for byte in &mut data[field::BFILE] {
            *byte = 0;
        }
    }

    pub fn set_magic_number(&mut self) {
        self.bytes.as_mut()[field::MCOOKIE].copy_from_slice(&DHCP_MAGIC_NUMBER.to_be_bytes());
    }
}

impl<T: AsRef<[u8]> + AsMut<[u8]> + ?Sized> DhcpPacket<&mut T> {
    /// Return a pointer to the options.
    #[inline]
    pub fn options_mut(&mut self) -> OptionWriter<'_> {
        OptionWriter::new(&mut self.bytes.as_mut()[field::OPTIONS..])
    }
}

/// A high-level representation of a User Datagram Protocol packet.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Repr<'a> {
    // Fixed header fields
    pub message_type: MessageType, // Option 53 (required)
    pub transaction_id: u32,
    pub secs: u16,
    pub client_hardware_address: MacAddr,
    pub client_ip: Ipv4Addr, // CIADDR
    pub your_ip: Ipv4Addr,   // YIADDR
    pub server_ip: Ipv4Addr, // SIADDR
    pub gateway: Ipv4Addr,   // GIADDR

    // Core DHCPv4 options promoted to typed fields
    pub subnet_mask: Option<Ipv4Addr>,       // Option 1
    pub router: Option<Ipv4Addr>,            // Option 3
    pub dns_servers: [Option<Ipv4Addr>; 2],  // Option 6
    pub requested_ip: Option<Ipv4Addr>,      // Option 50
    pub lease_duration: Option<u32>,         // Option 51
    pub server_identifier: Option<Ipv4Addr>, // Option 54
    pub renewal_time: Option<u32>,           // Option 58 (T1)
    pub rebinding_time: Option<u32>,         // Option 59 (T2)
    pub parameter_request_list: Option<&'a [u8]>,
}

impl<'a> Repr<'a> {
    pub fn buffer_len(&self) -> usize {
        let mut len = DHCP_HEADER_LEN + 4; // 236 + magic cookie
        len += 3; // Option 53 (Message Type): code + len(1) + val(1)

        if self.subnet_mask.is_some() {
            len += 6;
        }
        if self.router.is_some() {
            len += 6;
        }
        if self.requested_ip.is_some() {
            len += 6;
        }
        if self.lease_duration.is_some() {
            len += 6;
        }
        if self.server_identifier.is_some() {
            len += 6;
        }
        if self.renewal_time.is_some() {
            len += 6;
        }
        if self.rebinding_time.is_some() {
            len += 6;
        }
        if matches!(
            self.message_type,
            MessageType::Discover | MessageType::Request
        ) {
            len += 5;
        }

        let dns_count = self.dns_servers.iter().flatten().count();
        if dns_count > 0 {
            len += 2 + dns_count * 4;
        }

        len += 1; // Option 255 (End)
        len
    }

    pub fn parse<T: AsRef<[u8]> + ?Sized>(
        pkt: &'a DhcpPacket<&'a T>,
    ) -> Result<Repr<'a>, ParserError> {
        pkt.check_len()?;

        if pkt.magic_number() != DHCP_MAGIC_NUMBER {
            return Err(ParserError::Malformed);
        }

        let mut message_type = MessageType::Unknown(0xFF);
        let mut server_identifier = None;
        let mut router = None;
        let mut subnet_mask = None;
        let mut lease_duration = None;

        let mut dns_servers: [Option<Ipv4Addr>; 2] = [None; 2];
        let mut requested_ip = None;
        let mut renewal_time = None;
        let mut rebinding_time = None;
        let mut parameter_request_list = None;

        for option in pkt.options() {
            let opt = option.map_err(|_| ParserError::Malformed)?;
            match (opt.code, opt.data) {
                (field::OPT_SUBNET_MASK, [a, b, c, d]) => {
                    subnet_mask = Some(Ipv4Addr::new(*a, *b, *c, *d))
                }
                (field::OPT_ROUTER, v) if v.len() >= 4 && v.len() % 4 == 0 => {
                    if router.is_none() {
                        router = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
                    }
                }
                (field::OPT_IP_LEASE_TIME, [a, b, c, d]) => {
                    lease_duration = Some(u32::from_be_bytes([*a, *b, *c, *d]));
                }
                (field::OPT_DHCP_MESSAGE_TYPE, [t]) => {
                    message_type = MessageType::from(*t);
                }
                (field::OPT_RENEWAL_TIME_VALUE, [a, b, c, d]) => {
                    renewal_time = Some(u32::from_be_bytes([*a, *b, *c, *d]))
                }
                (field::OPT_REQUESTED_IP_ADDRESS, [a, b, c, d]) => {
                    requested_ip = Some(Ipv4Addr::new(*a, *b, *c, *d))
                }
                (field::OPT_SERVER_IDENTIFIER, [a, b, c, d]) => {
                    server_identifier = Some(Ipv4Addr::new(*a, *b, *c, *d))
                }
                (field::OPT_REBINDING_TIME_VALUE, [a, b, c, d]) => {
                    rebinding_time = Some(u32::from_be_bytes([*a, *b, *c, *d]))
                }
                (field::OPT_DOMAIN_NAME_SERVER, v) if v.len() >= 4 && v.len() % 4 == 0 => {
                    for chunk in v.chunks_exact(4) {
                        if let Some(slot) = dns_servers.iter_mut().find(|s| s.is_none()) {
                            *slot = Some(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
                        }
                    }
                }
                (field::OPT_PARAMETER_REQUEST_LIST, list) if !list.is_empty() => {
                    parameter_request_list = Some(list);
                }
                _ => {}
            }
        }

        Ok(Self {
            message_type,
            transaction_id: pkt.transaction_id(),
            secs: pkt.secs(),
            client_hardware_address: pkt.client_hardware_address(),
            client_ip: pkt.client_ip(),
            your_ip: pkt.your_ip(),
            server_ip: pkt.server_ip(),
            gateway: pkt.gateway_ip(),
            subnet_mask,
            router,
            dns_servers,
            requested_ip,
            lease_duration,
            server_identifier,
            renewal_time,
            rebinding_time,
            parameter_request_list,
        })
    }

    pub fn emit<T: AsRef<[u8]> + AsMut<[u8]> + ?Sized>(
        &self,
        pkt: &mut DhcpPacket<&mut T>,
    ) -> Result<(), ParserError> {
        pkt.set_opcode(self.message_type.opcode());
        pkt.set_hardware_type();
        pkt.set_hardware_length(MacAddr::len());
        pkt.set_hops(0); // Default start value
        pkt.set_transaction_id(self.transaction_id);
        pkt.set_secs(self.secs);
        pkt.set_flags(0);
        pkt.set_client_ip(self.client_ip);
        pkt.set_your_ip(self.your_ip);
        pkt.set_server_ip(self.server_ip);
        pkt.set_gateway_ip(self.gateway);
        pkt.set_client_hardware_address(self.client_hardware_address);
        pkt.set_sname();
        pkt.set_file();
        pkt.set_magic_number();

        let mut writer = pkt.options_mut();

        writer.write(field::OPT_DHCP_MESSAGE_TYPE, &[u8::from(self.message_type)])?;

        if let Some(ip) = self.subnet_mask {
            writer.write_ipv4(field::OPT_SUBNET_MASK, ip)?;
        }
        if let Some(ip) = self.router {
            writer.write_ipv4(field::OPT_ROUTER, ip)?;
        }
        writer.write_dns_servers(&self.dns_servers)?;
        if let Some(ip) = self.requested_ip {
            writer.write_ipv4(field::OPT_REQUESTED_IP_ADDRESS, ip)?;
        }
        if let Some(time) = self.lease_duration {
            writer.write_u32(field::OPT_IP_LEASE_TIME, time)?;
        }
        if let Some(ip) = self.server_identifier {
            writer.write_ipv4(field::OPT_SERVER_IDENTIFIER, ip)?;
        }
        if let Some(time) = self.renewal_time {
            writer.write_u32(field::OPT_RENEWAL_TIME_VALUE, time)?;
        }
        if let Some(time) = self.rebinding_time {
            writer.write_u32(field::OPT_REBINDING_TIME_VALUE, time)?;
        }
        if matches!(
            self.message_type,
            MessageType::Discover | MessageType::Request
        ) {
            writer.write_parameter_request_list(DEFAULT_PARAM_REQUEST_LIST)?;
        }

        writer.finish()?;

        Ok(())
    }
}

pub struct OptionWriter<'a> {
    rest: &'a mut [u8],
}

impl<'a> OptionWriter<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { rest: buf }
    }

    pub fn write(&mut self, code: u8, value: &[u8]) -> Result<(), ParserError> {
        let len = u8::try_from(value.len()).map_err(|_| ParserError::Malformed)?;
        let total = 2 + value.len();

        let (slot, remaining) = core::mem::take(&mut self.rest)
            .split_at_mut_checked(total)
            .ok_or(ParserError::Truncated)?;

        slot[0] = code;
        slot[1] = len;
        slot[2..].copy_from_slice(value);
        self.rest = remaining;
        Ok(())
    }

    pub fn write_ipv4(&mut self, code: u8, addr: Ipv4Addr) -> Result<(), ParserError> {
        self.write(code, &addr.octets())
    }

    pub fn write_u32(&mut self, code: u8, val: u32) -> Result<(), ParserError> {
        self.write(code, &val.to_be_bytes())
    }

    pub fn write_dns_servers(
        &mut self,
        servers: &[Option<Ipv4Addr>; 2],
    ) -> Result<(), ParserError> {
        let count = servers.iter().flatten().count();
        if count == 0 {
            return Ok(());
        }

        let val_len = count * 4; // size of Ipv4Addr (u32)
        let total = 2 + val_len;
        let (slot, remaining) = core::mem::take(&mut self.rest)
            .split_at_mut_checked(total)
            .ok_or(ParserError::Truncated)?;

        slot[0] = field::OPT_DOMAIN_NAME_SERVER;
        slot[1] = val_len as u8;

        let mut offset = 2;
        for addr in servers.iter().flatten() {
            slot[offset..offset + 4].copy_from_slice(&addr.octets());
            offset += 4;
        }

        self.rest = remaining;
        Ok(())
    }

    pub fn write_parameter_request_list(&mut self, list: &[u8]) -> Result<(), ParserError> {
        if list.is_empty() {
            return Ok(());
        }
        self.write(field::OPT_PARAMETER_REQUEST_LIST, list)
    }

    pub fn finish(self) -> Result<(), ParserError> {
        let (end, _) = self.rest.split_first_mut().ok_or(ParserError::Truncated)?;
        *end = field::OPT_END;
        Ok(())
    }
}

impl<'a> Display for Repr<'a> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DHCPv4 type {:?}", self.message_type)
    }
}

impl<T: AsRef<[u8]>> Display for DhcpPacket<&T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.check_len() {
            Ok(()) => write!(
                f,
                "DHCPv4 type {:?} xid {}",
                self.opcode(),
                self.transaction_id()
            ),
            Err(_) => write!(f, "Invalid DHCPv4 packet"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    const MAC: MacAddr = MacAddr([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

    fn base_repr(message_type: MessageType) -> Repr<'static> {
        Repr {
            message_type,
            transaction_id: 0x1234_5678,
            secs: 7,
            client_hardware_address: MAC,
            client_ip: Ipv4Addr::UNSPECIFIED,
            your_ip: Ipv4Addr::new(10, 0, 2, 15),
            server_ip: Ipv4Addr::new(10, 0, 2, 2),
            gateway: Ipv4Addr::UNSPECIFIED,
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            router: Some(Ipv4Addr::new(10, 0, 2, 2)),
            dns_servers: [
                Some(Ipv4Addr::new(10, 0, 2, 3)),
                Some(Ipv4Addr::new(8, 8, 8, 8)),
            ],
            requested_ip: Some(Ipv4Addr::new(10, 0, 2, 15)),
            lease_duration: Some(3600),
            server_identifier: Some(Ipv4Addr::new(10, 0, 2, 2)),
            renewal_time: Some(1800),
            rebinding_time: Some(3150),
            parameter_request_list: None,
        }
    }

    #[test]
    fn test_opcode_and_message_type_conversions() {
        assert_eq!(OpCode::from(1), OpCode::Request);
        assert_eq!(OpCode::from(2), OpCode::Reply);
        assert_eq!(OpCode::from(9), OpCode::Unknown(9));
        assert_eq!(u8::from(OpCode::Request), 1);
        assert_eq!(u8::from(OpCode::Reply), 2);
        assert_eq!(u8::from(OpCode::Unknown(9)), 9);

        for (raw, ty) in [
            (1, MessageType::Discover),
            (2, MessageType::Offer),
            (3, MessageType::Request),
            (4, MessageType::Decline),
            (5, MessageType::Ack),
            (6, MessageType::Nak),
            (7, MessageType::Release),
            (8, MessageType::Inform),
            (42, MessageType::Unknown(42)),
        ] {
            assert_eq!(MessageType::from(raw), ty);
            assert_eq!(u8::from(ty), raw);
        }
    }

    #[test]
    fn test_repr_emit_and_parse_roundtrip_ack() {
        let repr = base_repr(MessageType::Ack);
        let len = repr.buffer_len();
        let mut buf = vec![0u8; len];

        let mut pkt = DhcpPacket::new_checked(&mut buf[..]).unwrap();
        repr.emit(&mut pkt).unwrap();

        let parsed_pkt = DhcpPacket::new_checked(&buf[..]).unwrap();
        assert_eq!(parsed_pkt.opcode(), OpCode::Reply);
        assert_eq!(parsed_pkt.hardware_type(), 1);
        assert_eq!(parsed_pkt.hardware_length(), 6);
        assert_eq!(parsed_pkt.magic_number(), DHCP_MAGIC_NUMBER);
        assert_eq!(parsed_pkt.sname().unwrap(), None);
        assert_eq!(parsed_pkt.file().unwrap(), None);

        let parsed = Repr::parse(&parsed_pkt).unwrap();
        assert_eq!(parsed, repr);
    }

    #[test]
    fn test_repr_emit_and_parse_discover_includes_param_list() {
        let mut repr = base_repr(MessageType::Discover);
        repr.subnet_mask = None;
        repr.router = None;
        repr.dns_servers = [None, None];
        repr.requested_ip = None;
        repr.lease_duration = None;
        repr.server_identifier = None;
        repr.renewal_time = None;
        repr.rebinding_time = None;

        let mut buf = vec![0u8; repr.buffer_len()];
        let mut pkt = DhcpPacket::new_checked(&mut buf[..]).unwrap();
        repr.emit(&mut pkt).unwrap();

        let parsed_pkt = DhcpPacket::new_checked(&buf[..]).unwrap();
        assert_eq!(parsed_pkt.opcode(), OpCode::Request);
        let parsed = Repr::parse(&parsed_pkt).unwrap();
        assert_eq!(parsed.message_type, MessageType::Discover);
        assert_eq!(
            parsed.parameter_request_list,
            Some(DEFAULT_PARAM_REQUEST_LIST)
        );
        assert_eq!(parsed.transaction_id, repr.transaction_id);
        assert_eq!(parsed.client_hardware_address, MAC);
    }

    #[test]
    fn test_options_iter_pad_end_and_errors() {
        let data = [
            0, 0, // PAD
            53, 1, 2, // MessageType = Offer
            54, 4, 10, 0, 2, 2,   // Server ID
            255, // END
            51, 4, 0, 0, 0, 10, // Trailing bytes after END ignored
        ];
        let opts: Vec<_> = OptionsIter::new(&data).collect();
        assert_eq!(opts.len(), 2);
        assert_eq!(
            opts[0].unwrap(),
            DhcpOption {
                code: 53,
                data: &[2]
            }
        );
        assert_eq!(
            opts[1].unwrap(),
            DhcpOption {
                code: 54,
                data: &[10, 0, 2, 2]
            }
        );

        let missing_len = [53];
        assert_eq!(
            OptionsIter::new(&missing_len).next(),
            Some(Err(ParserError::MissingLength))
        );

        let truncated = [54, 4, 10, 0];
        assert_eq!(
            OptionsIter::new(&truncated).next(),
            Some(Err(ParserError::TruncatedValue))
        );
    }

    #[test]
    fn test_parse_rejects_short_packet_and_bad_magic() {
        let short = [0u8; DHCP_HEADER_LEN];
        assert_eq!(
            DhcpPacket::new_checked(&short[..]).err(),
            Some(ParserError::InvalidLength)
        );

        let mut bad_magic = vec![0u8; DHCP_HEADER_LEN + 5];
        bad_magic[field::MCOOKIE].copy_from_slice(&0xdead_beefu32.to_be_bytes());
        let pkt = DhcpPacket::new_checked(&bad_magic[..]).unwrap();
        assert_eq!(Repr::parse(&pkt).err(), Some(ParserError::Malformed));
    }
}
