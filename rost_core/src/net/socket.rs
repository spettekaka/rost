extern crate alloc;

use core::net::Ipv4Addr;

use alloc::vec;
use alloc::vec::Vec;

use crate::net::interface::IpPayload;
use crate::net::socket::dhcpv4::DhcpSocket;
use crate::net::socket::icmp::IcmpSocket;
use crate::net::socket::udp::UdpSocket;
use crate::net::{NetError, ipv4};

pub mod dhcpv4;
pub mod icmp;
pub mod udp;

const MAX_SOCKETS: usize = 128;
const MAX_PACKETS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketHandle(usize);

pub enum Socket {
    Icmp(IcmpSocket),
    Udp(UdpSocket),
    Dhcp(DhcpSocket),
}

pub struct SocketSet {
    sockets: Vec<Option<Socket>>,
}

impl Default for SocketSet {
    fn default() -> Self {
        Self::new()
    }
}

impl SocketSet {
    pub fn new() -> Self {
        Self {
            sockets: (0..MAX_SOCKETS).map(|_| None).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.sockets.iter().flatten().count()
    }

    pub fn add(&mut self, socket: Socket) -> Result<SocketHandle, NetError> {
        if self.len() == MAX_SOCKETS {
            return Err(NetError::ResourceExhausted);
        }

        let (index, slot) = self
            .sockets
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
            .ok_or(NetError::ResourceExhausted)?;

        *slot = Some(socket);
        Ok(SocketHandle(index))
    }

    pub fn remove(&mut self, handle: SocketHandle) -> Option<Socket> {
        self.sockets.get_mut(handle.0)?.take()
    }

    pub fn get(&self, handle: SocketHandle) -> Option<&Socket> {
        self.sockets.get(handle.0).and_then(Option::as_ref)
    }

    pub fn get_mut(&mut self, handle: SocketHandle) -> Option<&mut Socket> {
        self.sockets.get_mut(handle.0).and_then(Option::as_mut)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Socket> {
        self.sockets.iter_mut().flatten()
    }
}

impl Socket {
    pub(crate) fn dispatch<F>(&mut self, src_addr: Ipv4Addr, now: u64, emit: F)
    where
        F: FnMut(ipv4::Repr, IpPayload<'_>) -> Result<(), NetError>,
    {
        match self {
            Socket::Icmp(s) => s.dispatch(src_addr, emit),
            Socket::Udp(s) => s.dispatch(src_addr, emit),
            Socket::Dhcp(s) => s.dispatch(now, emit),
        }
    }
}
