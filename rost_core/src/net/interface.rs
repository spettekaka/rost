use core::net::Ipv4Addr;

use crate::{
    net::{
        arp::{
            ArpPacket,
            Operation::{self, Request},
        },
        arp_cache::{ArpCache, LookupResult},
        device::NetDevice,
        ethernet::{ETH_HDR_LEN, ETH_MAX_LEN, EthFrame},
    },
    virtio::net::{frame::RxFrame, proto::NetError},
};

use super::*;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Ipv4Config {
    pub addr: Ipv4Addr,
    pub netmask: u8,
    pub gw: Option<Ipv4Addr>,
}

pub struct Interface<const ARP_CACHE_SIZE: usize = 32> {
    mac_addr: MacAddr,
    ipv4: Option<Ipv4Config>,
    arp_cache: ArpCache<ARP_CACHE_SIZE>,
}

impl<const ARP_CACHE_SIZE: usize> Interface<ARP_CACHE_SIZE> {
    pub fn new(mac: MacAddr, ipv4: Option<Ipv4Config>, arp_ttl: u64) -> Self {
        Self {
            mac_addr: mac,
            ipv4,
            arp_cache: ArpCache::new(arp_ttl),
        }
    }

    pub fn hw_addr(&self) -> MacAddr {
        self.mac_addr
    }

    pub fn ipv4_addr(&self) -> Option<(Ipv4Addr, u8)> {
        Some((self.ipv4?.addr, self.ipv4?.netmask))
    }

    pub fn ipv4_default_gw(&self) -> Option<Ipv4Addr> {
        Some(self.ipv4?.gw?)
    }

    pub fn add_static_hw_addr(&mut self, mac: MacAddr, ip: Ipv4Addr, now: u64) {
        self.arp_cache.insert(ip, mac, now);
    }

    pub fn configure_ipv4(&mut self, ipv4: Ipv4Config) {
        self.ipv4 = Some(ipv4);
    }

    pub fn lookup_arp(&mut self, ip: Ipv4Addr, now: u64) -> LookupResult {
        self.arp_cache.lookup(ip, now)
    }

    pub fn poll<D: NetDevice>(&mut self, dev: &mut D, now: u64) {
        let mut rx = RxFrame::EMPTY;
        while dev.recv_frame(&mut rx) {
            log::debug!("RX {} bytes: {:02x?}", rx.len(), rx.as_slice());
            self.handle_frame(rx.as_slice(), dev, now);
        }
    }

    pub fn handle_frame<D: NetDevice>(&mut self, frame: &[u8], dev: &mut D, now: u64) {
        let eth_frame = match EthFrame::new_checked(frame) {
            Ok(frame) => frame,
            Err(_) => {
                log::warn!("Invalid ethernet frame received");
                return;
            }
        };

        log::debug!("{}", eth_frame);

        match eth_frame.ethertype() {
            EtherType::Arp => {
                if let Some(repr) = self.process_arp(&eth_frame, now) {
                    if let Err(e) = self.dispatch_arp(dev, repr) {
                        log::error!("Failed to send ARP reply: {:?}", e);
                    }
                }
            }
            EtherType::Ipv4 => todo!(),
            EtherType::Ipv6 => todo!(),
            EtherType::Unknown(val) => log::warn!("Unknown ethernet frame received {:x}", val),
        }
    }

    fn dispatch_frame<D: NetDevice>(
        &mut self,
        dst: MacAddr,
        ether_type: EtherType,
        dev: &mut D,
        payload_len: usize,
        emit_payload: impl FnOnce(&mut [u8]),
    ) -> Result<(), NetError> {
        let mut buffer = [0u8; ETH_MAX_LEN];
        let mut eth = EthFrame::new_unchecked(&mut buffer);
        eth.set_dst_mac(dst);
        eth.set_src_mac(self.mac_addr);
        eth.set_ethertype(ether_type);

        emit_payload(&mut eth.payload_mut()[..payload_len]);

        let total_len = ETH_HDR_LEN + payload_len;

        dev.send_frame(&buffer[..total_len])
    }

    fn dispatch_arp<D: NetDevice>(&mut self, dev: &mut D, repr: arp::Repr) -> Result<(), NetError> {
        let dst = match repr.operation {
            Operation::Request => MacAddr::BROADCAST,
            _ => repr.dst_hardware_addr,
        };

        self.dispatch_frame(
            dst,
            EtherType::Arp,
            dev,
            arp::Repr::buffer_len(),
            |buffer| {
                let mut pkt = ArpPacket::new_unchecked(buffer);
                repr.emit(&mut pkt);
            },
        )
    }

    pub fn send_arp_request<D: NetDevice>(
        &mut self,
        dev: &mut D,
        ipv4_addr: Ipv4Addr,
        now: u64,
    ) -> Result<(), NetError> {
        if !self.arp_cache.start_resolution(ipv4_addr, now) {
            return Err(NetError::RateLimited);
        }

        let src_ipv4 = self.ipv4_addr().expect("No IPv4 Address on interface");
        let repr = arp::Repr {
            operation: Request,
            src_hardware_addr: self.mac_addr,
            src_protocol_addr: src_ipv4.0,
            dst_hardware_addr: MacAddr::BROADCAST,
            dst_protocol_addr: ipv4_addr,
        };

        self.dispatch_arp(dev, repr)
    }

    fn build_arp_reply(&mut self, dst_mac: MacAddr, dst_ip: Ipv4Addr) -> arp::Repr {
        let src_ipv4 = self.ipv4_addr().expect("No IPv4 Address on interface");
        arp::Repr {
            operation: arp::Operation::Reply,
            src_hardware_addr: self.mac_addr,
            src_protocol_addr: src_ipv4.0,
            dst_hardware_addr: dst_mac,
            dst_protocol_addr: dst_ip,
        }
    }

    pub fn process_arp(&mut self, frame: &EthFrame<&[u8]>, now: u64) -> Option<arp::Repr> {
        let arp_packet = ArpPacket::new_checked(frame.payload()).ok()?;
        let arp_repr = arp::Repr::parse(&arp_packet);

        if let Some((addr, _)) = self.ipv4_addr()
            && addr != arp_repr.dst_protocol_addr
        {
            return None;
        }

        if let Operation::Unknown(_) = arp_repr.operation {
            return None;
        }

        if arp_repr.src_protocol_addr.is_unspecified()
            || arp_repr.src_protocol_addr.is_multicast()
            || arp_repr.src_protocol_addr.is_broadcast()
            || arp_repr.src_protocol_addr.is_loopback()
            || arp_repr.src_hardware_addr.is_broadcast()
            || arp_repr.src_hardware_addr.is_multicast()
        {
            return None;
        }

        // TODO check if same network

        self.arp_cache
            .insert(arp_repr.src_protocol_addr, arp_repr.src_hardware_addr, now);

        if arp_repr.operation == Operation::Request {
            return Some(
                self.build_arp_reply(arp_repr.src_hardware_addr, arp_repr.src_protocol_addr),
            );
        }

        None
    }
}
