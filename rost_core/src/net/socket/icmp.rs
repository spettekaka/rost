extern crate alloc;
use alloc::collections::VecDeque;

use core::net::Ipv4Addr;

use super::*;

use crate::net::{icmp, ipv4};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IcmpEndpoint {
    Unspecified,
    Ident(u16),
}

pub struct IcmpDatagram {
    pub addr: Ipv4Addr,
    pub payload: Vec<u8>,
}

pub struct IcmpSocket {
    endpoint: IcmpEndpoint,
    rx_queue: VecDeque<IcmpDatagram>,
    tx_queue: VecDeque<IcmpDatagram>,
}

impl IcmpSocket {
    pub fn new() -> Self {
        Self {
            endpoint: IcmpEndpoint::Unspecified,
            rx_queue: VecDeque::with_capacity(MAX_PACKETS),
            tx_queue: VecDeque::with_capacity(MAX_PACKETS),
        }
    }

    pub fn bind(&mut self, endpoint: IcmpEndpoint) {
        self.endpoint = endpoint;
    }

    pub fn send(&mut self, dst: Ipv4Addr, seq_no: u16, data: &[u8]) -> Result<(), NetError> {
        if self.tx_queue.len() >= MAX_PACKETS {
            return Err(NetError::ResourceExhausted);
        }
        let ident = match self.endpoint {
            IcmpEndpoint::Ident(val) => val,
            IcmpEndpoint::Unspecified => return Err(NetError::NotInitialized),
        };

        let icmp_repr = icmp::Repr::EchoRequest {
            ident,
            seq_no,
            data,
        };

        let mut buffer = vec![0u8; icmp_repr.buffer_len()];
        let mut icmp_pkt = icmp::IcmpPacket::new_unchecked(&mut buffer);
        icmp_repr.emit(&mut icmp_pkt);

        let datagram = IcmpDatagram {
            addr: dst,
            payload: buffer,
        };

        self.tx_queue.push_back(datagram);

        Ok(())
    }

    pub fn recv(&mut self) -> Option<IcmpDatagram> {
        self.rx_queue.pop_front()
    }

    pub(crate) fn accepts(&self, icmp_repr: &icmp::Repr<'_>) -> bool {
        match (self.endpoint, icmp_repr) {
            (IcmpEndpoint::Ident(id), icmp::Repr::EchoReply { ident, .. }) => id == *ident,
            (IcmpEndpoint::Ident(id), icmp::Repr::EchoRequest { ident, .. }) => id == *ident,
            _ => false,
        }
    }

    pub(crate) fn process(&mut self, ip: &ipv4::Repr, payload: &[u8]) {
        if self.rx_queue.len() < MAX_PACKETS {
            self.rx_queue.push_back(IcmpDatagram {
                addr: ip.src_addr,
                payload: payload.to_vec(),
            });
        }
    }

    pub(crate) fn dispatch<F>(&mut self, src_addr: Ipv4Addr, mut emit: F)
    where
        F: FnMut(ipv4::Repr, IpPayload<'_>) -> Result<(), NetError>,
    {
        while let Some(datagram) = self.tx_queue.front() {
            let ip_repr = ipv4::Repr {
                ttl: 64,
                next_hdr: 1,
                len: datagram.payload.len() as u16,
                src_addr,
                dst_addr: datagram.addr,
            };
            match emit(ip_repr, IpPayload::Raw(&datagram.payload)) {
                Ok(()) => {
                    self.tx_queue.pop_front();
                }
                Err(_) => break,
            }
        }
    }
}
