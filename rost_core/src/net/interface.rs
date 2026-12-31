use core::net::{Ipv4Addr, SocketAddrV4};

use crate::{
    net::{
        arp::{
            ArpPacket,
            Operation::{self, Request},
        },
        arp_cache::{ArpCache, LookupResult},
        device::NetDevice,
        ethernet::{ETH_HDR_LEN, ETH_MAX_LEN, EthFrame},
        icmp::IcmpPacket,
        routing::Routes,
        socket::{
            Socket, SocketSet,
            dhcpv4::{DHCP_CLIENT_PORT, DHCP_SERVER_PORT},
        },
        udp::UdpPacket,
    },
    virtio::net::frame::RxFrame,
};

use super::*;

pub enum IpPayload<'a> {
    Icmpv4(icmp::Repr<'a>),
    Udp(udp::Repr<'a>),
    Raw(&'a [u8]),
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Ipv4Config {
    pub addr: Ipv4Addr,
    pub netmask: u8,
    pub gw: Option<Ipv4Addr>,
}

impl Display for Ipv4Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ip {}/{}", self.addr, self.netmask)?;
        if let Some(ip) = self.gw {
            write!(f, " gw {}", ip)
        } else {
            write!(f, " gw None")
        }
    }
}

pub struct Interface<const ARP_CACHE_SIZE: usize = 32> {
    mac_addr: MacAddr,
    ipv4: Option<Ipv4Network>,
    arp_cache: ArpCache<ARP_CACHE_SIZE>,
    routes: Routes,
}

impl<const ARP_CACHE_SIZE: usize> Interface<ARP_CACHE_SIZE> {
    pub fn new(mac: MacAddr, ipv4_cfg: Option<Ipv4Config>, arp_ttl: u64) -> Self {
        let ipv4 = if let Some(cfg) = ipv4_cfg {
            Some(Ipv4Network::from(cfg))
        } else {
            None
        };
        Self {
            mac_addr: mac,
            ipv4,
            arp_cache: ArpCache::new(arp_ttl),
            routes: Routes::new(),
        }
    }

    pub fn hw_addr(&self) -> MacAddr {
        self.mac_addr
    }

    pub fn ipv4_addr(&self) -> Option<Ipv4Network> {
        self.ipv4
    }

    pub fn ipv4_default_gw(&self) -> Option<Ipv4Addr> {
        self.routes.get_default_ipv4_route()
    }

    pub fn add_static_hw_addr(&mut self, mac: MacAddr, ip: Ipv4Addr, now: u64) {
        self.arp_cache.insert(ip, mac, now);
    }

    pub fn routes(&self) -> &Routes {
        &self.routes
    }

    pub fn configure_ipv4(&mut self, cfg: Ipv4Config) -> Result<(), NetError> {
        log::info!("ipv4: Configuring interface {}", cfg);
        if let Some(gw) = cfg.gw {
            self.routes.add_default_ipv4_route(gw)?;
        }
        self.ipv4 = Some(Ipv4Network::from(cfg));
        Ok(())
    }

    pub fn clear_ipv4(&mut self) {
        self.routes.remove_default_ipv4_route();
        self.ipv4 = None;
    }

    pub fn lookup_arp(&mut self, ip: Ipv4Addr, now: u64) -> LookupResult {
        self.arp_cache.lookup(ip, now)
    }

    pub fn poll<D: NetDevice>(&mut self, dev: &mut D, sockets: &mut SocketSet, now: u64) {
        let mut rx = RxFrame::EMPTY;
        while dev.recv_frame(&mut rx) {
            log::debug!("RX {} bytes: {:02x?}", rx.len(), rx.as_slice());
            self.handle_frame(rx.as_slice(), dev, sockets, now);
        }

        self.dispatch_sockets(dev, sockets, now);
    }

    fn dispatch_sockets<D: NetDevice>(&mut self, dev: &mut D, sockets: &mut SocketSet, now: u64) {
        let src_net = self
            .ipv4_addr()
            .unwrap_or(Ipv4Network::new(Ipv4Addr::UNSPECIFIED, 0));

        for socket in sockets.iter_mut() {
            socket.dispatch(src_net.addr(), now, |ip_repr, payload| {
                self.dispatch_ipv4(dev, &ip_repr, &payload, now)
            });
        }
    }

    pub fn handle_frame<D: NetDevice>(
        &mut self,
        frame: &[u8],
        dev: &mut D,
        sockets: &mut SocketSet,
        now: u64,
    ) {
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
            EtherType::Ipv4 => {
                if let Some((hdr, payload)) = self.process_ipv4(&eth_frame, sockets, now) {
                    if let Err(e) = self.dispatch_ipv4(dev, &hdr, &payload, now) {
                        log::error!("Failed to send IPv4 packet: {:?}", e);
                    }
                }
            }
            EtherType::Ipv6 => log::warn!("IPv6 packet received, discarding"),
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
            src_protocol_addr: src_ipv4.addr(),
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
            src_protocol_addr: src_ipv4.addr(),
            dst_hardware_addr: dst_mac,
            dst_protocol_addr: dst_ip,
        }
    }

    pub fn process_arp(&mut self, frame: &EthFrame<&[u8]>, now: u64) -> Option<arp::Repr> {
        let arp_packet = ArpPacket::new_checked(frame.payload()).ok()?;
        let arp_repr = arp::Repr::parse(&arp_packet);

        if let Some(net) = self.ipv4_addr()
            && net.addr() != arp_repr.dst_protocol_addr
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

    pub fn process_ipv4<'a>(
        &mut self,
        frame: &EthFrame<&'a [u8]>,
        sockets: &mut SocketSet,
        now: u64,
    ) -> Option<(ipv4::Repr, IpPayload<'a>)> {
        let ip_pkt = ipv4::Ipv4Packet::new_checked(frame.payload()).ok()?;
        let ip_repr = ipv4::Repr::parse(&ip_pkt).ok()?;

        // Fast track DHCP
        if ip_pkt.next_header() == 17 {
            let udp_pkt = udp::UdpPacket::new_checked(ip_pkt.payload()).ok()?;

            if udp_pkt.src_port() == DHCP_SERVER_PORT && udp_pkt.dst_port() == DHCP_CLIENT_PORT {
                if let Some(dhcp_socket) = sockets.iter_mut().find_map(|s| match s {
                    Socket::Dhcp(dhcp) => Some(dhcp),
                    _ => None,
                }) {
                    dhcp_socket.process(
                        udp_pkt.src_port(),
                        udp_pkt.dst_port(),
                        udp_pkt.payload(),
                        now,
                    );
                    return None;
                }
            };
        }

        // Handle non-DHCP packets
        let dst = ip_pkt.dst_addr();
        if dst != Ipv4Addr::BROADCAST && self.ipv4_addr()?.addr() != dst {
            return None;
        }

        if ip_pkt.src_addr().is_multicast()
            || ip_pkt.src_addr().is_loopback()
            || ip_pkt.src_addr().is_broadcast()
            || ip_pkt.src_addr().is_unspecified()
        {
            return None;
        }

        // TODO check if local, to update arp cache

        match ip_pkt.next_header() {
            1 => self.process_icmpv4(sockets, &ip_repr, ip_pkt.payload()),
            17 => self.process_udp(sockets, &ip_repr, ip_pkt.payload()),
            val => {
                log::error!("ipv4: Invalid next header: {}", val);
                return None;
            }
        }
    }

    fn process_icmpv4<'a>(
        &mut self,
        sockets: &mut SocketSet,
        ip: &ipv4::Repr,
        payload: &'a [u8],
    ) -> Option<(ipv4::Repr, IpPayload<'a>)> {
        let icmp_pkt = icmp::IcmpPacket::new_checked(payload).ok()?;
        let mut icmp_repr = icmp::Repr::parse(&icmp_pkt).ok()?;

        match icmp_repr {
            icmp::Repr::EchoReply { .. } => {
                if let Some(socket) = sockets
                    .iter_mut()
                    .filter_map(|s| match s {
                        Socket::Icmp(icmp) => Some(icmp),
                        _ => None,
                    })
                    .find(|s| s.accepts(&mut icmp_repr))
                {
                    socket.process(ip, payload);
                }
                return None;
            }
            icmp::Repr::EchoRequest {
                ident,
                seq_no,
                data,
            } => {
                let reply = icmp::Repr::EchoReply {
                    ident,
                    seq_no,
                    data,
                };
                let ip_reply = ipv4::Repr {
                    ttl: 64,
                    next_hdr: 1,
                    len: reply.buffer_len() as u16,
                    src_addr: ip.dst_addr,
                    dst_addr: ip.src_addr,
                };
                Some((ip_reply, IpPayload::Icmpv4(reply)))
            }
        }
    }

    fn process_udp<'a>(
        &mut self,
        sockets: &mut SocketSet,
        ip: &ipv4::Repr,
        payload: &'a [u8],
    ) -> Option<(ipv4::Repr, IpPayload<'a>)> {
        let udp_pkt = udp::UdpPacket::new_checked(payload).ok()?;
        let udp_repr = udp::Repr::parse(&udp_pkt, ip.src_addr, ip.dst_addr).ok()?;

        if let Some(socket) = sockets
            .iter_mut()
            .filter_map(|s| match s {
                Socket::Udp(udp) => Some(udp),
                _ => None,
            })
            .find(|s| s.accepts(&udp_repr))
        {
            socket.process(
                SocketAddrV4::new(ip.src_addr, udp_repr.src_port),
                udp_repr.data,
            );
        }
        return None;
    }

    fn dispatch_ipv4<D: NetDevice>(
        &mut self,
        dev: &mut D,
        ip_repr: &ipv4::Repr,
        payload: &'_ IpPayload,
        now: u64,
    ) -> Result<(), NetError> {
        let dst = ip_repr.dst_addr;

        let dst_mac = if dst == Ipv4Addr::BROADCAST {
            crate::net::MacAddr::BROADCAST
        } else {
            let next_hop = if self.ipv4.is_some_and(|net| net.contains(dst)) {
                dst
            } else {
                self.routes.lookup(dst).ok_or(NetError::NoRouteToHost)?
            };
            match self.arp_cache.lookup(next_hop, now) {
                LookupResult::Miss => {
                    self.send_arp_request(dev, next_hop, now)?;
                    return Err(NetError::WouldBlock);
                }
                LookupResult::Pending => return Err(NetError::WouldBlock),
                LookupResult::Hit(dst_mac) => dst_mac,
            }
        };

        let paylod_len = match payload {
            IpPayload::Icmpv4(repr) => repr.buffer_len(),
            IpPayload::Udp(repr) => repr.buffer_len(),
            IpPayload::Raw(buf) => buf.len(),
        };
        let ip_len = ip_repr.buffer_len() + paylod_len;

        if ETH_HDR_LEN + ip_len > ETH_MAX_LEN {
            return Err(NetError::FrameTooLarge);
        }

        self.dispatch_frame(dst_mac, EtherType::Ipv4, dev, ip_len, |buffer| {
            let mut ip_pkt = ipv4::Ipv4Packet::new_unchecked(buffer);
            ip_repr.emit(&mut ip_pkt);
            match payload {
                IpPayload::Icmpv4(icmp_repr) => {
                    let mut icmp_pkt = IcmpPacket::new_unchecked(ip_pkt.payload_mut());
                    icmp_repr.emit(&mut icmp_pkt);
                }
                IpPayload::Udp(udp_repr) => {
                    let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
                    udp_repr.emit(&mut udp_pkt, &ip_repr.src_addr, &ip_repr.dst_addr);
                }
                IpPayload::Raw(buf) => {
                    ip_pkt.payload_mut()[..buf.len()].copy_from_slice(buf);
                }
            }
        })
    }

    pub fn send_icmp_echo_request<D: NetDevice>(
        &mut self,
        dev: &mut D,
        dst: Ipv4Addr,
        ident: u16,
        seq_no: u16,
        data: &[u8],
        now: u64,
    ) -> Result<(), NetError> {
        let net = self.ipv4_addr().ok_or(NetError::NotInitialized)?;
        let icmp = icmp::Repr::EchoRequest {
            ident,
            seq_no,
            data,
        };
        let ip = ipv4::Repr {
            ttl: 64,
            next_hdr: 1,
            len: icmp.buffer_len() as u16,
            src_addr: net.addr(),
            dst_addr: dst,
        };
        self.dispatch_ipv4(dev, &ip, &IpPayload::Icmpv4(icmp), now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const IFACE_MAC: MacAddr = MacAddr([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    const IFACE_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const GW_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

    const PEER_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x99]);
    const PEER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 20);
    const OTHER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 99);

    struct MockNetDevice {
        mac: MacAddr,
        rx_queue: VecDeque<Vec<u8>>,
        tx_frames: Vec<Vec<u8>>,
        send_error: Option<NetError>,
    }

    impl MockNetDevice {
        fn new(mac: MacAddr) -> Self {
            Self {
                mac,
                rx_queue: VecDeque::new(),
                tx_frames: Vec::new(),
                send_error: None,
            }
        }

        fn push_rx(&mut self, frame: Vec<u8>) {
            self.rx_queue.push_back(frame);
        }
    }

    impl NetDevice for MockNetDevice {
        fn mac(&self) -> MacAddr {
            self.mac
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<(), NetError> {
            if let Some(err) = self.send_error {
                return Err(err);
            }
            self.tx_frames.push(frame.to_vec());
            Ok(())
        }

        fn recv_frame(&mut self, dst: &mut RxFrame) -> bool {
            let Some(frame) = self.rx_queue.pop_front() else {
                return false;
            };
            dst.write_data(&frame).is_ok()
        }
    }

    fn make_interface() -> Interface<8> {
        let cfg = Ipv4Config {
            addr: IFACE_IP,
            netmask: 24,
            gw: Some(GW_IP),
        };
        Interface::new(IFACE_MAC, Some(cfg), 10_000)
    }

    fn build_arp_eth_frame(dst_mac: MacAddr, src_mac: MacAddr, repr: arp::Repr) -> Vec<u8> {
        let mut buf = vec![0u8; ETH_HDR_LEN + arp::Repr::buffer_len()];
        let mut eth = EthFrame::new_unchecked(&mut buf[..]);
        eth.set_dst_mac(dst_mac);
        eth.set_src_mac(src_mac);
        eth.set_ethertype(EtherType::Arp);
        let mut pkt = ArpPacket::new_unchecked(eth.payload_mut());
        repr.emit(&mut pkt);
        buf
    }

    #[test]
    fn test_interface_accessors_and_configuration() {
        let mut iface = Interface::<8>::new(IFACE_MAC, None, 10_000);
        assert_eq!(iface.hw_addr(), IFACE_MAC);
        assert_eq!(iface.ipv4_addr(), None);
        assert_eq!(iface.ipv4_default_gw(), None);

        iface
            .configure_ipv4(Ipv4Config {
                addr: IFACE_IP,
                netmask: 24,
                gw: Some(GW_IP),
            })
            .unwrap();
        assert_eq!(iface.ipv4_addr(), Some(Ipv4Network::new(IFACE_IP, 24)));
        assert_eq!(iface.ipv4_default_gw(), Some(GW_IP));

        iface.add_static_hw_addr(PEER_MAC, PEER_IP, 100);
        assert_eq!(iface.lookup_arp(PEER_IP, 100), LookupResult::Hit(PEER_MAC));
    }

    #[test]
    fn test_send_arp_request_and_rate_limiting() {
        let mut iface = make_interface();
        let mut dev = MockNetDevice::new(IFACE_MAC);

        assert!(iface.send_arp_request(&mut dev, PEER_IP, 100).is_ok());
        assert_eq!(iface.lookup_arp(PEER_IP, 100), LookupResult::Pending);
        assert_eq!(dev.tx_frames.len(), 1);

        let eth = EthFrame::new_checked(dev.tx_frames[0].as_slice()).unwrap();
        assert_eq!(eth.dst_mac(), MacAddr::BROADCAST);
        assert_eq!(eth.src_mac(), IFACE_MAC);
        assert_eq!(eth.ethertype(), EtherType::Arp);

        let arp_pkt = ArpPacket::new_checked(eth.payload()).unwrap();
        let repr = arp::Repr::parse(&arp_pkt);
        assert_eq!(
            repr,
            arp::Repr {
                operation: Operation::Request,
                src_hardware_addr: IFACE_MAC,
                src_protocol_addr: IFACE_IP,
                dst_hardware_addr: MacAddr::BROADCAST,
                dst_protocol_addr: PEER_IP,
            }
        );

        // Second request while pending is rate-limited
        assert_eq!(
            iface.send_arp_request(&mut dev, PEER_IP, 200),
            Err(NetError::RateLimited)
        );
        assert_eq!(dev.tx_frames.len(), 1);
    }

    #[test]
    fn test_send_arp_request_propagates_device_error() {
        let mut iface = make_interface();
        let mut dev = MockNetDevice::new(IFACE_MAC);
        dev.send_error = Some(NetError::NoFreeBuffers);

        assert_eq!(
            iface.send_arp_request(&mut dev, PEER_IP, 100),
            Err(NetError::NoFreeBuffers)
        );
    }

    #[test]
    fn test_process_arp_request_and_reply() {
        let mut iface = make_interface();

        // ARP Request for our IP -> caches sender & returns Reply
        let req = arp::Repr {
            operation: Operation::Request,
            src_hardware_addr: PEER_MAC,
            src_protocol_addr: PEER_IP,
            dst_hardware_addr: MacAddr::EMPTY,
            dst_protocol_addr: IFACE_IP,
        };
        let frame_bytes = build_arp_eth_frame(MacAddr::BROADCAST, PEER_MAC, req);
        let eth = EthFrame::new_checked(frame_bytes.as_slice()).unwrap();

        let reply = iface.process_arp(&eth, 100);
        assert_eq!(
            reply,
            Some(arp::Repr {
                operation: Operation::Reply,
                src_hardware_addr: IFACE_MAC,
                src_protocol_addr: IFACE_IP,
                dst_hardware_addr: PEER_MAC,
                dst_protocol_addr: PEER_IP,
            })
        );
        assert_eq!(iface.lookup_arp(PEER_IP, 100), LookupResult::Hit(PEER_MAC));

        // ARP Reply for our IP -> caches sender & returns None
        let gw_mac = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        let rep = arp::Repr {
            operation: Operation::Reply,
            src_hardware_addr: gw_mac,
            src_protocol_addr: GW_IP,
            dst_hardware_addr: IFACE_MAC,
            dst_protocol_addr: IFACE_IP,
        };
        let reply_bytes = build_arp_eth_frame(IFACE_MAC, gw_mac, rep);
        let reply_eth = EthFrame::new_checked(reply_bytes.as_slice()).unwrap();

        assert_eq!(iface.process_arp(&reply_eth, 200), None);
        assert_eq!(iface.lookup_arp(GW_IP, 200), LookupResult::Hit(gw_mac));
    }

    #[test]
    fn test_process_arp_ignores_invalid_or_untargeted_packets() {
        let mut iface = make_interface();

        let cases = [
            // Targeted at another IP
            arp::Repr {
                operation: Operation::Request,
                src_hardware_addr: PEER_MAC,
                src_protocol_addr: PEER_IP,
                dst_hardware_addr: MacAddr::EMPTY,
                dst_protocol_addr: OTHER_IP,
            },
            // Unknown operation
            arp::Repr {
                operation: Operation::Unknown(9),
                src_hardware_addr: PEER_MAC,
                src_protocol_addr: PEER_IP,
                dst_hardware_addr: MacAddr::EMPTY,
                dst_protocol_addr: IFACE_IP,
            },
            // Invalid sender IP (unspecified)
            arp::Repr {
                operation: Operation::Request,
                src_hardware_addr: PEER_MAC,
                src_protocol_addr: Ipv4Addr::UNSPECIFIED,
                dst_hardware_addr: MacAddr::EMPTY,
                dst_protocol_addr: IFACE_IP,
            },
            // Invalid sender MAC (broadcast)
            arp::Repr {
                operation: Operation::Request,
                src_hardware_addr: MacAddr::BROADCAST,
                src_protocol_addr: PEER_IP,
                dst_hardware_addr: MacAddr::EMPTY,
                dst_protocol_addr: IFACE_IP,
            },
            // Invalid sender MAC (multicast)
            arp::Repr {
                operation: Operation::Request,
                src_hardware_addr: MacAddr([0x01, 0x00, 0x5e, 0x00, 0x00, 0x01]),
                src_protocol_addr: PEER_IP,
                dst_hardware_addr: MacAddr::EMPTY,
                dst_protocol_addr: IFACE_IP,
            },
        ];

        for repr in cases {
            let bytes = build_arp_eth_frame(MacAddr::BROADCAST, PEER_MAC, repr);
            let eth = EthFrame::new_checked(bytes.as_slice()).unwrap();
            assert_eq!(iface.process_arp(&eth, 100), None);
        }
        assert_eq!(iface.lookup_arp(PEER_IP, 100), LookupResult::Miss);

        // Truncated ARP payload
        let mut short_buf = vec![0u8; ETH_HDR_LEN + 10];
        let mut eth = EthFrame::new_unchecked(&mut short_buf[..]);
        eth.set_ethertype(EtherType::Arp);
        let eth_ref = EthFrame::new_checked(short_buf.as_slice()).unwrap();
        assert_eq!(iface.process_arp(&eth_ref, 100), None);
    }

    #[test]
    fn test_poll_handles_arp_request_and_ignores_malformed_frames() {
        let mut iface = make_interface();
        let mut dev = MockNetDevice::new(IFACE_MAC);

        // 1. Malformed Ethernet frame (< 14 bytes)
        dev.push_rx(vec![0u8; 5]);

        // 2. Unknown EtherType
        let mut unknown = vec![0u8; ETH_HDR_LEN + 4];
        let mut eth = EthFrame::new_unchecked(&mut unknown[..]);
        eth.set_ethertype(EtherType::Unknown(0x1234));
        dev.push_rx(unknown);

        // 3. Valid ARP Request
        let req = arp::Repr {
            operation: Operation::Request,
            src_hardware_addr: PEER_MAC,
            src_protocol_addr: PEER_IP,
            dst_hardware_addr: MacAddr::EMPTY,
            dst_protocol_addr: IFACE_IP,
        };
        dev.push_rx(build_arp_eth_frame(MacAddr::BROADCAST, PEER_MAC, req));
        let mut sockets = SocketSet::new();

        iface.poll(&mut dev, &mut sockets, 500);

        // Only the ARP Request should produce a TX reply
        assert_eq!(dev.tx_frames.len(), 1);
        assert_eq!(iface.lookup_arp(PEER_IP, 500), LookupResult::Hit(PEER_MAC));

        let tx_eth = EthFrame::new_checked(dev.tx_frames[0].as_slice()).unwrap();
        assert_eq!(tx_eth.dst_mac(), PEER_MAC);
        assert_eq!(tx_eth.src_mac(), IFACE_MAC);
        assert_eq!(tx_eth.ethertype(), EtherType::Arp);

        let tx_arp = ArpPacket::new_checked(tx_eth.payload()).unwrap();
        assert_eq!(
            arp::Repr::parse(&tx_arp),
            arp::Repr {
                operation: Operation::Reply,
                src_hardware_addr: IFACE_MAC,
                src_protocol_addr: IFACE_IP,
                dst_hardware_addr: PEER_MAC,
                dst_protocol_addr: PEER_IP,
            }
        );
    }
}
