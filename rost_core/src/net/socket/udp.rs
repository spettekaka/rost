extern crate alloc;
use alloc::collections::VecDeque;

use core::net::SocketAddrV4;

use super::*;
use crate::net::udp;

#[derive(Debug)]
pub struct UdpDatagram {
    pub endpoint: SocketAddrV4,
    pub payload: Vec<u8>,
}

#[derive(Debug)]
pub struct UdpSocket {
    endpoint: Option<SocketAddrV4>,
    rx_queue: VecDeque<UdpDatagram>,
    tx_queue: VecDeque<UdpDatagram>,
    hop_limit: Option<u8>,
}

impl UdpSocket {
    pub fn new() -> Self {
        Self {
            endpoint: None,
            rx_queue: VecDeque::with_capacity(MAX_PACKETS),
            tx_queue: VecDeque::with_capacity(MAX_PACKETS),
            hop_limit: None,
        }
    }

    pub fn endpoint(&self) -> Option<SocketAddrV4> {
        self.endpoint
    }

    pub fn hop_limit(&self) -> Option<u8> {
        self.hop_limit
    }

    pub fn bind(&mut self, endpoint: SocketAddrV4) -> Result<(), NetError> {
        if self.endpoint.is_some() {
            return Err(NetError::InvalidArgument);
        }
        self.endpoint = Some(endpoint);
        Ok(())
    }

    pub fn send(&mut self, dst: SocketAddrV4, data: &[u8]) -> Result<(), NetError> {
        if self.tx_queue.len() >= MAX_PACKETS {
            return Err(NetError::ResourceExhausted);
        }
        let (src_ip, src_port) = match self.endpoint {
            Some(endpoint) => (endpoint.ip().clone(), endpoint.port()),
            None => return Err(NetError::NotInitialized),
        };

        let udp_repr = udp::Repr {
            src_port,
            dst_port: dst.port(),
            data,
        };

        let mut buffer = vec![0u8; udp_repr.buffer_len()];
        let mut udp_pkt = udp::UdpPacket::new_unchecked(&mut buffer);
        udp_repr.emit(&mut udp_pkt, &src_ip, dst.ip());

        let datagram = UdpDatagram {
            endpoint: dst,
            payload: buffer,
        };

        self.tx_queue.push_back(datagram);

        Ok(())
    }

    pub fn recv(&mut self) -> Option<UdpDatagram> {
        self.rx_queue.pop_front()
    }

    pub(crate) fn accepts(&self, udp_repr: &udp::Repr<'_>) -> bool {
        match (self.endpoint, udp_repr) {
            (Some(endpoint), udp_repr) => endpoint.port() == udp_repr.dst_port,
            _ => false,
        }
    }

    pub(crate) fn process(&mut self, endpoint: SocketAddrV4, payload: &[u8]) {
        if self.rx_queue.len() < MAX_PACKETS {
            self.rx_queue.push_back(UdpDatagram {
                endpoint,
                payload: payload.to_vec(),
            });
        }
    }

    pub(crate) fn dispatch<F>(&mut self, src_addr: Ipv4Addr, mut emit: F)
    where
        F: FnMut(ipv4::Repr, IpPayload<'_>) -> Result<(), NetError>,
    {
        let endpoint = match self.endpoint {
            Some(endpoint) => endpoint,
            None => return,
        };
        while let Some(datagram) = self.tx_queue.front() {
            let udp_repr = udp::Repr {
                src_port: endpoint.port(),
                dst_port: datagram.endpoint.port(),
                data: &datagram.payload,
            };

            let ip_repr = ipv4::Repr {
                ttl: self.hop_limit.unwrap_or(64),
                next_hdr: 17,
                len: udp_repr.buffer_len() as u16,
                src_addr,
                dst_addr: *datagram.endpoint.ip(),
            };

            match emit(ip_repr, IpPayload::Udp(udp_repr)) {
                Ok(()) => {
                    self.tx_queue.pop_front();
                }
                Err(_) => break,
            }
        }
    }
}
