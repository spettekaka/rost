use core::fmt;

use super::*;

use crate::{
    net::{
        MacAddr, ParserError,
        dhcpv4::{self, MessageType},
        udp,
    },
    rand::xorshift::XorShift,
};

const INITIAL_RETRY_MS: u64 = 4_000;
const MAX_RETRY_MS: u64 = 64_000;
const MAX_REQUEST_RETRIES: u8 = 4;
const DEFAULT_LEASE_DURATION: u64 = 3600;

pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lease {
    pub ip: Ipv4Addr,
    pub subnet_mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns_servers: [Option<Ipv4Addr>; 2],
    pub server_id: Ipv4Addr,
    pub acquired_at: u64,
    pub t1_ms: u64,     // Renewal time (default: 50% of lease)
    pub t2_ms: u64,     // Rebinding time (default: 87.5% of lease)
    pub expire_ms: u64, // Full lease duration
}

impl Lease {
    fn renew_at(&self) -> u64 {
        self.acquired_at.saturating_add(self.t1_ms)
    }
    fn rebind_at(&self) -> u64 {
        self.acquired_at.saturating_add(self.t2_ms)
    }
    fn expire_at(&self) -> u64 {
        self.acquired_at.saturating_add(self.expire_ms)
    }
}

impl fmt::Display for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ip={}", self.ip)?;

        if let Some(mask) = self.subnet_mask {
            write!(f, " mask={mask}")?;
        }
        if let Some(gw) = self.router {
            write!(f, " gw={gw}")?;
        }

        // Only print DNS slots that are Some(...)
        let mut wrote_dns = false;
        for dns in self.dns_servers.iter().flatten() {
            if !wrote_dns {
                write!(f, " dns={dns}")?;
                wrote_dns = true;
            } else {
                write!(f, ",{dns}")?;
            }
        }

        write!(
            f,
            " server={} lease={}s (t1={}s t2={}s)",
            self.server_id,
            self.expire_ms / 1000,
            self.t1_ms / 1000,
            self.t2_ms / 1000,
        )
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientState {
    Init,
    Selecting {
        xid: u32,
        next_retry_at: u64,
        retries: u8,
    },
    Requesting {
        xid: u32,
        offered_ip: Ipv4Addr,
        server_id: Ipv4Addr,
        next_retry_at: u64,
        retries: u8,
    },
    Bound {
        lease: Lease,
    },
    Renewing {
        lease: Lease,
        xid: u32,
        next_retry_at: u64,
    },
    Rebinding {
        lease: Lease,
        xid: u32,
        next_retry_at: u64,
    },
}

impl ClientState {
    pub const fn name(&self) -> &'static str {
        match self {
            ClientState::Init => "Init",
            ClientState::Selecting { .. } => "Selecting",
            ClientState::Requesting { .. } => "Requesting",
            ClientState::Bound { .. } => "Bound",
            ClientState::Renewing { .. } => "Renewing",
            ClientState::Rebinding { .. } => "Rebinding",
        }
    }
}

impl fmt::Display for ClientState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientState::Init => f.write_str("Init"),
            ClientState::Selecting { xid, retries, .. } => {
                write!(f, "Selecting(xid={xid:#010x}, retries={retries})")
            }
            ClientState::Requesting {
                xid,
                offered_ip,
                server_id,
                retries,
                ..
            } => {
                write!(
                    f,
                    "Requesting(xid={xid:#010x}, ip={offered_ip}, server={server_id}, retries={retries})"
                )
            }
            ClientState::Bound { lease } => {
                write!(f, "Bound(ip={}, server={})", lease.ip, lease.server_id)
            }
            ClientState::Renewing { lease, xid, .. } => {
                write!(f, "Renewing(xid={xid:#010x}, ip={})", lease.ip)
            }
            ClientState::Rebinding { lease, xid, .. } => {
                write!(f, "Rebinding(xid={xid:#010x}, ip={})", lease.ip)
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Event<'a> {
    Start,
    PacketReceived(dhcpv4::Repr<'a>),
    TimerExpired,
    LinkDown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action<'a> {
    None,
    SendBroadcast(dhcpv4::Repr<'a>),
    SendUnicast {
        to: Ipv4Addr,
        repr: dhcpv4::Repr<'a>,
    },
    Configured(Lease),
    Deconfigured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpEvent {
    Configured(Lease),
    Deconfigured,
}

#[derive(Debug, Clone, Copy)]
struct PendingTx {
    dst_ip: Ipv4Addr,
    repr: dhcpv4::Repr<'static>,
}

pub struct DhcpClient {
    pub state: ClientState,
    pub mac: MacAddr,
    next_xid: u32,
    rand: XorShift,
}

impl DhcpClient {
    pub fn new(mac: MacAddr, xid: u32) -> Self {
        Self {
            state: ClientState::Init,
            mac,
            next_xid: xid,
            rand: XorShift::from_seed(xid),
        }
    }

    /// Returns the next timestamp (ms) when `Event::TimerExpired` should fire.
    /// Wire this directly into your stack's `poll_at()`.
    pub fn poll_at(&self) -> Option<u64> {
        match self.state {
            ClientState::Init => None,
            ClientState::Selecting { next_retry_at, .. } => Some(next_retry_at),
            ClientState::Requesting { next_retry_at, .. } => Some(next_retry_at),
            ClientState::Bound { lease } => Some(lease.renew_at()),
            ClientState::Renewing {
                lease,
                next_retry_at,
                ..
            } => Some(next_retry_at.min(lease.rebind_at())),
            ClientState::Rebinding {
                lease,
                next_retry_at,
                ..
            } => Some(next_retry_at.min(lease.expire_at())),
        }
    }

    pub fn handle(&mut self, event: Event, now: u64) -> Action<'static> {
        let state = core::mem::replace(&mut self.state, ClientState::Init);

        let (next_state, action) = match (state, event) {
            // Resets
            (ClientState::Init, Event::LinkDown) => (ClientState::Init, Action::None),
            (_, Event::LinkDown) => (ClientState::Init, Action::Deconfigured),
            // Get started
            (ClientState::Init, Event::Start) => {
                let discover = self.build_discover(self.next_xid);
                (
                    ClientState::Selecting {
                        xid: self.next_xid,
                        next_retry_at: now.saturating_add(INITIAL_RETRY_MS),
                        retries: 0,
                    },
                    Action::SendBroadcast(discover),
                )
            }
            // Selecting
            (ClientState::Selecting { xid, .. }, Event::PacketReceived(pkt))
                if pkt.message_type == MessageType::Offer
                    && pkt.transaction_id == self.next_xid
                    && pkt.client_hardware_address == self.mac =>
            {
                if let Some(server_id) = pkt.server_identifier {
                    let req = self.build_request(
                        self.next_xid,
                        Ipv4Addr::UNSPECIFIED,
                        Some(pkt.your_ip),
                        Some(server_id),
                    );
                    (
                        ClientState::Requesting {
                            xid: self.next_xid,
                            offered_ip: pkt.your_ip,
                            server_id,
                            next_retry_at: now.saturating_add(INITIAL_RETRY_MS),
                            retries: 0,
                        },
                        Action::SendBroadcast(req),
                    )
                } else {
                    // Ignore malformed OFFER missing OPT_SERVER_IDENTIFIER
                    (
                        ClientState::Selecting {
                            xid,
                            next_retry_at: now.saturating_add(INITIAL_RETRY_MS),
                            retries: 0,
                        },
                        Action::None,
                    )
                }
            }
            (ClientState::Selecting { xid, retries, .. }, Event::TimerExpired) => {
                let delay = backoff_ms(retries);
                let discover = self.build_discover(xid);
                (
                    ClientState::Selecting {
                        xid,
                        next_retry_at: now.saturating_add(delay),
                        retries: retries.saturating_add(1),
                    },
                    Action::SendBroadcast(discover),
                )
            }
            // Requesting
            (ClientState::Requesting { xid, server_id, .. }, Event::PacketReceived(pkt))
                if pkt.transaction_id == xid && pkt.client_hardware_address == self.mac =>
            {
                match pkt.message_type {
                    MessageType::Ack => {
                        let lease = build_lease(pkt, server_id, now);
                        (ClientState::Bound { lease }, Action::Configured(lease))
                    }
                    MessageType::Nak => (ClientState::Init, Action::Deconfigured),
                    _ => (
                        ClientState::Requesting {
                            xid,
                            offered_ip: pkt.your_ip,
                            server_id,
                            next_retry_at: now.saturating_add(INITIAL_RETRY_MS),
                            retries: 0,
                        },
                        Action::None,
                    ),
                }
            }
            (
                ClientState::Requesting {
                    xid,
                    offered_ip,
                    server_id,
                    retries,
                    ..
                },
                Event::TimerExpired,
            ) => {
                if retries >= MAX_REQUEST_RETRIES {
                    // Give up on this server and restart discovery
                    let new_xid = self.rand.next_u32();
                    self.next_xid = new_xid;
                    let discover = self.build_discover(new_xid);
                    (
                        ClientState::Selecting {
                            xid: new_xid,
                            next_retry_at: now.saturating_add(INITIAL_RETRY_MS),
                            retries: 0,
                        },
                        Action::SendBroadcast(discover),
                    )
                } else {
                    let delay = backoff_ms(retries);
                    let req = self.build_request(
                        xid,
                        Ipv4Addr::UNSPECIFIED,
                        Some(offered_ip),
                        Some(server_id),
                    );
                    (
                        ClientState::Requesting {
                            xid,
                            offered_ip,
                            server_id,
                            next_retry_at: now.saturating_add(delay),
                            retries: retries.saturating_add(1),
                        },
                        Action::SendBroadcast(req),
                    )
                }
            }
            // Bound
            (ClientState::Bound { lease }, Event::TimerExpired) if now >= lease.renew_at() => {
                let xid = self.rand.next_u32();
                self.next_xid = xid;
                // Per RFC 2131: in Renewing, set ciaddr and omit Options 50 & 54
                let req = self.build_request(xid, lease.ip, None, None);
                let retry_at = now
                    .saturating_add(half_remaining(now, lease.rebind_at()))
                    .min(lease.rebind_at());

                (
                    ClientState::Renewing {
                        lease,
                        xid,
                        next_retry_at: retry_at,
                    },
                    Action::SendUnicast {
                        to: lease.server_id,
                        repr: req,
                    },
                )
            }
            // Renewing
            (
                ClientState::Renewing {
                    lease,
                    xid,
                    next_retry_at,
                },
                Event::PacketReceived(pkt),
            ) if pkt.transaction_id == xid && pkt.client_hardware_address == self.mac => {
                match pkt.message_type {
                    MessageType::Ack => {
                        let new_lease = build_lease(pkt, lease.server_id, now);
                        (
                            ClientState::Bound { lease: new_lease },
                            Action::Configured(new_lease),
                        )
                    }
                    MessageType::Nak => (ClientState::Init, Action::Deconfigured),
                    _ => (
                        ClientState::Renewing {
                            lease,
                            xid,
                            next_retry_at,
                        },
                        Action::None,
                    ),
                }
            }
            (ClientState::Renewing { lease, xid, .. }, Event::TimerExpired) => {
                if now >= lease.rebind_at() {
                    // T2 expired -> Rebinding (broadcast to any server)
                    let req = self.build_request(xid, lease.ip, None, None);
                    let retry_at = now
                        .saturating_add(half_remaining(now, lease.expire_at()))
                        .min(lease.expire_at());
                    (
                        ClientState::Rebinding {
                            lease,
                            xid,
                            next_retry_at: retry_at,
                        },
                        Action::SendBroadcast(req),
                    )
                } else {
                    // Retransmit unicast renewal request
                    let req = self.build_request(xid, lease.ip, None, None);
                    let retry_at = now
                        .saturating_add(half_remaining(now, lease.rebind_at()))
                        .min(lease.rebind_at());
                    (
                        ClientState::Renewing {
                            lease,
                            xid,
                            next_retry_at: retry_at,
                        },
                        Action::SendUnicast {
                            to: lease.server_id,
                            repr: req,
                        },
                    )
                }
            }
            // Rebinding
            (
                ClientState::Rebinding {
                    lease,
                    xid,
                    next_retry_at,
                },
                Event::PacketReceived(pkt),
            ) if pkt.transaction_id == xid && pkt.client_hardware_address == self.mac => {
                match pkt.message_type {
                    MessageType::Ack => {
                        let new_lease = build_lease(pkt, lease.server_id, now);
                        (
                            ClientState::Bound { lease: new_lease },
                            Action::Configured(new_lease),
                        )
                    }
                    MessageType::Nak => (ClientState::Init, Action::Deconfigured),
                    _ => (
                        ClientState::Rebinding {
                            lease,
                            xid,
                            next_retry_at,
                        },
                        Action::None,
                    ),
                }
            }
            (ClientState::Rebinding { lease, xid, .. }, Event::TimerExpired) => {
                if now >= lease.expire_at() {
                    // Lease expired -> drop IP and return to Init
                    (ClientState::Init, Action::Deconfigured)
                } else {
                    let req = self.build_request(xid, lease.ip, None, None);
                    let retry_at = now
                        .saturating_add(half_remaining(now, lease.expire_at()))
                        .min(lease.expire_at());
                    (
                        ClientState::Rebinding {
                            lease,
                            xid,
                            next_retry_at: retry_at,
                        },
                        Action::SendBroadcast(req),
                    )
                }
            }
            (current, _) => (current, Action::None),
        };

        if state.name() != next_state.name() {
            log::debug!("dhcp: {} -> {}", state.name(), &next_state);
        }

        self.state = next_state;
        action
    }

    fn build_discover(&self, xid: u32) -> dhcpv4::Repr<'static> {
        dhcpv4::Repr {
            message_type: MessageType::Discover,
            transaction_id: xid,
            secs: 0,
            client_hardware_address: self.mac,
            client_ip: Ipv4Addr::UNSPECIFIED,
            your_ip: Ipv4Addr::UNSPECIFIED,
            server_identifier: None,
            requested_ip: None,
            subnet_mask: None,
            router: None,
            dns_servers: [None, None],
            lease_duration: None,
            renewal_time: None,
            rebinding_time: None,
            server_ip: Ipv4Addr::UNSPECIFIED,
            gateway: Ipv4Addr::UNSPECIFIED,
            parameter_request_list: Some(dhcpv4::DEFAULT_PARAM_REQUEST_LIST),
        }
    }

    fn build_request(
        &self,
        xid: u32,
        client_ip: Ipv4Addr,
        requested_ip: Option<Ipv4Addr>,
        server_identifier: Option<Ipv4Addr>,
    ) -> dhcpv4::Repr<'static> {
        dhcpv4::Repr {
            message_type: MessageType::Request,
            transaction_id: xid,
            secs: 0,
            client_hardware_address: self.mac,
            client_ip,
            your_ip: Ipv4Addr::UNSPECIFIED,
            server_identifier,
            requested_ip,
            subnet_mask: None,
            router: None,
            dns_servers: [None, None],
            lease_duration: None,
            renewal_time: None,
            rebinding_time: None,
            server_ip: Ipv4Addr::UNSPECIFIED,
            gateway: Ipv4Addr::UNSPECIFIED,
            parameter_request_list: Some(dhcpv4::DEFAULT_PARAM_REQUEST_LIST),
        }
    }
}

fn build_lease(pkt: dhcpv4::Repr, fallback_server_id: Ipv4Addr, now_ms: u64) -> Lease {
    let lease_secs = pkt.lease_duration.unwrap_or(DEFAULT_LEASE_DURATION as u32) as u64;
    let t1_secs = pkt.renewal_time.map(|v| v as u64).unwrap_or(lease_secs / 2);
    let t2_secs = pkt
        .rebinding_time
        .map(|v| v as u64)
        .unwrap_or((lease_secs * 7) / 8);

    Lease {
        ip: pkt.your_ip,
        subnet_mask: pkt.subnet_mask,
        router: pkt.router,
        dns_servers: pkt.dns_servers,
        server_id: pkt.server_identifier.unwrap_or(fallback_server_id),
        acquired_at: now_ms,
        t1_ms: t1_secs.saturating_mul(1000),
        t2_ms: t2_secs.saturating_mul(1000),
        expire_ms: lease_secs.saturating_mul(1000),
    }
}

/// Exponential backoff starting at 4s, capped at 64s.
fn backoff_ms(retries: u8) -> u64 {
    let shift = retries.min(4);
    (INITIAL_RETRY_MS << shift).min(MAX_RETRY_MS)
}

/// Per RFC 2131, retry Renewing/Rebinding halfway to the next deadline (min 60s).
fn half_remaining(now_ms: u64, deadline_ms: u64) -> u64 {
    deadline_ms.saturating_sub(now_ms).div_ceil(2).max(60_000)
}

pub struct DhcpSocket {
    client: DhcpClient,
    pending_event: Option<DhcpEvent>,
    pending_tx: Option<PendingTx>,
}

impl DhcpSocket {
    pub fn new(mac: MacAddr, initial_xid: u32) -> Self {
        Self {
            client: DhcpClient::new(mac, initial_xid),
            pending_event: None,
            pending_tx: None,
        }
    }

    pub fn start(&mut self, now_ms: u64) {
        let action = self.client.handle(Event::Start, now_ms);
        self.apply_action(action);
    }

    pub fn link_down(&mut self, now_ms: u64) {
        self.pending_tx = None;
        let action = self.client.handle(Event::LinkDown, now_ms);
        self.apply_action(action);
    }

    pub fn poll(&mut self) -> Option<DhcpEvent> {
        self.pending_event.take()
    }

    pub fn poll_at(&self) -> Option<u64> {
        if self.pending_tx.is_some() {
            return Some(0); // Ready to transmit immediately
        }
        self.client.poll_at()
    }

    pub fn process<T: AsRef<[u8]> + ?Sized>(
        &mut self,
        src_port: u16,
        dst_port: u16,
        udp_payload: &T,
        now_ms: u64,
    ) {
        if src_port != DHCP_SERVER_PORT || dst_port != DHCP_CLIENT_PORT {
            return;
        }

        let Ok(packet) = dhcpv4::DhcpPacket::new_checked(udp_payload.as_ref()) else {
            return;
        };

        // Fast-path filter before walking the TLV options
        if packet.client_hardware_address() != self.client.mac {
            return;
        }

        let Ok(repr) = dhcpv4::Repr::parse(&packet) else {
            return;
        };

        log::info!("{}", repr);

        let action = self.client.handle(Event::PacketReceived(repr), now_ms);
        self.apply_action(action);
    }

    fn prepare(
        &mut self,
        tx_buf: &mut [u8],
        now_ms: u64,
    ) -> Result<Option<(Ipv4Addr, Ipv4Addr, usize)>, NetError> {
        // Drive timer transitions if due
        if self.pending_tx.is_none() {
            if let Some(deadline) = self.client.poll_at() {
                if now_ms >= deadline {
                    let action = self.client.handle(Event::TimerExpired, now_ms);
                    self.apply_action(action);
                }
            }
        }

        let Some(tx) = self.pending_tx else {
            return Ok(None);
        };

        let len = tx.repr.buffer_len();
        if tx_buf.len() < len {
            return Err(NetError::Parse(ParserError::Truncated));
        }

        let mut packet = dhcpv4::DhcpPacket::new_checked(&mut tx_buf[..len])?;
        tx.repr.emit(&mut packet)?;
        self.pending_tx = None;

        // Bound/Renewing/Rebinding use ciaddr as src_ip; Selecting/Requesting use 0.0.0.0
        let src_ip = tx.repr.client_ip;
        Ok(Some((src_ip, tx.dst_ip, len)))
    }

    pub(crate) fn dispatch<F>(&mut self, now_ms: u64, mut emit: F)
    where
        F: FnMut(ipv4::Repr, IpPayload<'_>) -> Result<(), NetError>,
    {
        let mut buf = [0u8; 576];
        let Ok(Some((src_addr, dst_addr, len))) = self.prepare(&mut buf, now_ms) else {
            return;
        };

        let udp_repr = udp::Repr {
            src_port: DHCP_CLIENT_PORT,
            dst_port: DHCP_SERVER_PORT,
            data: &buf[..len],
        };
        let ip_repr = ipv4::Repr {
            ttl: 64,
            next_hdr: 17,
            len: udp_repr.buffer_len() as u16,
            src_addr,
            dst_addr,
        };
        let _ = emit(ip_repr, IpPayload::Udp(udp_repr));
    }

    fn apply_action(&mut self, action: Action<'static>) {
        match action {
            Action::None => {}
            Action::SendBroadcast(repr) => {
                self.pending_tx = Some(PendingTx {
                    dst_ip: Ipv4Addr::BROADCAST,
                    repr,
                });
            }
            Action::SendUnicast { to, repr } => {
                self.pending_tx = Some(PendingTx { dst_ip: to, repr });
            }
            Action::Configured(lease) => {
                self.pending_event = Some(DhcpEvent::Configured(lease));
            }
            Action::Deconfigured => {
                self.pending_event = Some(DhcpEvent::Deconfigured);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddr = MacAddr([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    const OTHER_MAC: MacAddr = MacAddr([0x02, 0x00, 0x00, 0x00, 0x00, 0x99]);
    const XID: u32 = 0xabcd_1234;
    const OFFERED_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    const SUBNET_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
    const DNS1: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

    fn make_server_reply(
        message_type: MessageType,
        xid: u32,
        mac: MacAddr,
        server_id: Option<Ipv4Addr>,
    ) -> dhcpv4::Repr<'static> {
        dhcpv4::Repr {
            message_type,
            transaction_id: xid,
            secs: 0,
            client_hardware_address: mac,
            client_ip: Ipv4Addr::UNSPECIFIED,
            your_ip: OFFERED_IP,
            server_ip: SERVER_IP,
            gateway: Ipv4Addr::UNSPECIFIED,
            subnet_mask: Some(SUBNET_MASK),
            router: Some(SERVER_IP),
            dns_servers: [Some(DNS1), None],
            requested_ip: None,
            lease_duration: Some(600),
            server_identifier: server_id,
            renewal_time: None,
            rebinding_time: None,
            parameter_request_list: None,
        }
    }

    fn encode_dhcp(repr: &dhcpv4::Repr<'_>) -> Vec<u8> {
        let mut buf = vec![0u8; repr.buffer_len()];
        let mut pkt = dhcpv4::DhcpPacket::new_checked(&mut buf[..]).unwrap();
        repr.emit(&mut pkt).unwrap();
        buf
    }

    #[test]
    fn test_client_dora_happy_path_and_lease_defaults() {
        let mut client = DhcpClient::new(MAC, XID);
        assert_eq!(client.poll_at(), None);

        // Start -> Selecting, broadcast DISCOVER
        match client.handle(Event::Start, 1_000) {
            Action::SendBroadcast(repr) => {
                assert_eq!(repr.message_type, MessageType::Discover);
                assert_eq!(repr.transaction_id, XID);
                assert_eq!(repr.client_hardware_address, MAC);
            }
            other => panic!("expected SendBroadcast DISCOVER, got {:?}", other),
        }
        assert_eq!(client.poll_at(), Some(1_000 + INITIAL_RETRY_MS));

        // OFFER -> Requesting, broadcast REQUEST with requested_ip & server_id
        let offer = make_server_reply(MessageType::Offer, XID, MAC, Some(SERVER_IP));
        match client.handle(Event::PacketReceived(offer), 1_500) {
            Action::SendBroadcast(repr) => {
                assert_eq!(repr.message_type, MessageType::Request);
                assert_eq!(repr.requested_ip, Some(OFFERED_IP));
                assert_eq!(repr.server_identifier, Some(SERVER_IP));
            }
            other => panic!("expected SendBroadcast REQUEST, got {:?}", other),
        }

        // ACK -> Bound with default T1 = 50%, T2 = 87.5%
        let ack = make_server_reply(MessageType::Ack, XID, MAC, Some(SERVER_IP));
        match client.handle(Event::PacketReceived(ack), 2_000) {
            Action::Configured(lease) => {
                assert_eq!(lease.ip, OFFERED_IP);
                assert_eq!(lease.subnet_mask, Some(SUBNET_MASK));
                assert_eq!(lease.router, Some(SERVER_IP));
                assert_eq!(lease.dns_servers, [Some(DNS1), None]);
                assert_eq!(lease.server_id, SERVER_IP);
                assert_eq!(lease.acquired_at, 2_000);
                assert_eq!(lease.expire_ms, 600_000);
                assert_eq!(lease.t1_ms, 300_000);
                assert_eq!(lease.t2_ms, 525_000);
            }
            other => panic!("expected Configured, got {:?}", other),
        }
        assert_eq!(client.poll_at(), Some(302_000));
    }

    #[test]
    fn test_client_ignores_offer_without_server_id_and_nak_resets() {
        let mut client = DhcpClient::new(MAC, XID);
        client.handle(Event::Start, 0);

        let bad_offer = make_server_reply(MessageType::Offer, XID, MAC, None);
        assert_eq!(
            client.handle(Event::PacketReceived(bad_offer), 100),
            Action::None
        );
        assert!(matches!(client.state, ClientState::Selecting { .. }));

        let valid_offer = make_server_reply(MessageType::Offer, XID, MAC, Some(SERVER_IP));
        client.handle(Event::PacketReceived(valid_offer), 200);

        let nak = make_server_reply(MessageType::Nak, XID, MAC, Some(SERVER_IP));
        assert_eq!(
            client.handle(Event::PacketReceived(nak), 300),
            Action::Deconfigured
        );
        assert_eq!(client.state, ClientState::Init);
    }

    #[test]
    fn test_client_renew_rebind_expire_and_backoff() {
        assert_eq!(backoff_ms(0), 4_000);
        assert_eq!(backoff_ms(1), 8_000);
        assert_eq!(backoff_ms(4), 64_000);
        assert_eq!(backoff_ms(10), 64_000);

        let mut client = DhcpClient::new(MAC, XID);
        client.handle(Event::Start, 0);
        let offer = make_server_reply(MessageType::Offer, XID, MAC, Some(SERVER_IP));
        client.handle(Event::PacketReceived(offer), 100);
        let ack = make_server_reply(MessageType::Ack, XID, MAC, Some(SERVER_IP));
        client.handle(Event::PacketReceived(ack), 0);

        // T1 reached (300s) -> Renewing (unicast, ciaddr set, options 50/54 omitted)
        match client.handle(Event::TimerExpired, 300_000) {
            Action::SendUnicast { to, repr } => {
                assert_eq!(to, SERVER_IP);
                assert_eq!(repr.message_type, MessageType::Request);
                assert_eq!(repr.client_ip, OFFERED_IP);
                assert_eq!(repr.requested_ip, None);
                assert_eq!(repr.server_identifier, None);
            }
            other => panic!("expected SendUnicast renewal, got {:?}", other),
        }
        assert!(matches!(client.state, ClientState::Renewing { .. }));

        // T2 reached (525s) -> Rebinding (broadcast)
        match client.handle(Event::TimerExpired, 525_000) {
            Action::SendBroadcast(repr) => {
                assert_eq!(repr.message_type, MessageType::Request);
                assert_eq!(repr.client_ip, OFFERED_IP);
            }
            other => panic!("expected SendBroadcast rebind, got {:?}", other),
        }
        assert!(matches!(client.state, ClientState::Rebinding { .. }));

        // Lease expires (600s) -> Init + Deconfigured
        assert_eq!(
            client.handle(Event::TimerExpired, 600_000),
            Action::Deconfigured
        );
        assert_eq!(client.state, ClientState::Init);
    }

    #[test]
    fn test_client_requesting_retries_restart_discovery() {
        let mut client = DhcpClient::new(MAC, XID);
        client.handle(Event::Start, 0);
        let offer = make_server_reply(MessageType::Offer, XID, MAC, Some(SERVER_IP));
        client.handle(Event::PacketReceived(offer), 100);

        for _ in 0..MAX_REQUEST_RETRIES {
            match client.handle(Event::TimerExpired, 1_000) {
                Action::SendBroadcast(repr) => {
                    assert_eq!(repr.message_type, MessageType::Request);
                }
                other => panic!("expected REQUEST retry, got {:?}", other),
            }
        }

        // Next timeout restarts discovery with a fresh XID
        match client.handle(Event::TimerExpired, 2_000) {
            Action::SendBroadcast(repr) => {
                assert_eq!(repr.message_type, MessageType::Discover);
            }
            other => panic!("expected DISCOVER restart, got {:?}", other),
        }
        assert!(matches!(client.state, ClientState::Selecting { .. }));
    }

    #[test]
    fn test_socket_full_exchange_and_filtering() {
        let mut sock = DhcpSocket::new(MAC, XID);
        assert_eq!(sock.poll_at(), None);
        assert_eq!(sock.poll(), None);

        // Start queues a broadcast DISCOVER immediately
        sock.start(100);
        assert_eq!(sock.poll_at(), Some(0));

        let mut buf = [0u8; 576];
        let (src, dst, len) = sock.prepare(&mut buf, 100).unwrap().unwrap();
        assert_eq!(src, Ipv4Addr::UNSPECIFIED);
        assert_eq!(dst, Ipv4Addr::BROADCAST);
        let disc_pkt = dhcpv4::DhcpPacket::new_checked(&buf[..len]).unwrap();
        let disc_repr = dhcpv4::Repr::parse(&disc_pkt).unwrap();
        assert_eq!(disc_repr.message_type, MessageType::Discover);

        // Wrong port and wrong MAC are ignored
        let offer_bytes = encode_dhcp(&make_server_reply(
            MessageType::Offer,
            XID,
            MAC,
            Some(SERVER_IP),
        ));
        sock.process(1234, DHCP_CLIENT_PORT, &offer_bytes, 200);
        assert_eq!(sock.pending_tx.is_none(), true);

        let wrong_mac_bytes = encode_dhcp(&make_server_reply(
            MessageType::Offer,
            XID,
            OTHER_MAC,
            Some(SERVER_IP),
        ));
        sock.process(DHCP_SERVER_PORT, DHCP_CLIENT_PORT, &wrong_mac_bytes, 200);
        assert_eq!(sock.pending_tx.is_none(), true);

        // Valid OFFER queues a REQUEST
        sock.process(DHCP_SERVER_PORT, DHCP_CLIENT_PORT, &offer_bytes, 200);
        let (src, dst, len) = sock.prepare(&mut buf, 200).unwrap().unwrap();
        assert_eq!(src, Ipv4Addr::UNSPECIFIED);
        assert_eq!(dst, Ipv4Addr::BROADCAST);
        let req_pkt = dhcpv4::DhcpPacket::new_checked(&buf[..len]).unwrap();
        assert_eq!(
            dhcpv4::Repr::parse(&req_pkt).unwrap().message_type,
            MessageType::Request
        );

        // Valid ACK produces Configured event (consumed once)
        let ack_bytes = encode_dhcp(&make_server_reply(
            MessageType::Ack,
            XID,
            MAC,
            Some(SERVER_IP),
        ));
        sock.process(DHCP_SERVER_PORT, DHCP_CLIENT_PORT, &ack_bytes, 300);
        match sock.poll() {
            Some(DhcpEvent::Configured(lease)) => assert_eq!(lease.ip, OFFERED_IP),
            other => panic!("expected Configured event, got {:?}", other),
        }
        assert_eq!(sock.poll(), None);

        // Link down emits Deconfigured and clears pending TX
        sock.link_down(400);
        assert_eq!(sock.poll(), Some(DhcpEvent::Deconfigured));
        assert_eq!(sock.poll_at(), None);
    }
}
