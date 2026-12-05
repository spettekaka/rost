use core::net::Ipv4Addr;

use crate::{
    net::{arp::ArpPacket, arp_cache::ArpCache, device::NetDevice, ethernet::EthFrame},
    virtio::net::frame::RxFrame,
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

    pub fn poll<D: NetDevice>(&mut self, dev: &mut D, now: u64) {
        let mut rx = RxFrame::EMPTY;
        while dev.recv_frame(&mut rx) {
            log::debug!("RX {} bytes: {:02x?}", rx.len(), rx.as_slice());
            self.handle_frame(rx.as_slice(), dev, now);
        }
    }

    pub fn handle_frame<D: NetDevice>(&mut self, frame: &[u8], _dev: &mut D, _now: u64) {
        let eth_frame = match EthFrame::new_checked(&frame) {
            Ok(frame) => frame,
            Err(_) => {
                log::warn!("Invalid ethernet frame received");
                return;
            }
        };

        log::debug!("{}", eth_frame);

        match eth_frame.ethertype() {
            EtherType::Arp => {
                if let Ok(arp) = ArpPacket::new_checked(eth_frame.payload()) {
                    log::debug!("{}", arp);
                } else {
                    log::warn!("Invalid arp packet received");
                }
            }
            EtherType::Ipv4 => todo!(),
            EtherType::Ipv6 => todo!(),
            EtherType::Unknown(val) => log::warn!("Unknown ethernet frame received {:x}", val),
        }
    }
}
